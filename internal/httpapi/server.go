package httpapi

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/miragemar/ephem-broker/internal/audit"
	"github.com/miragemar/ephem-broker/internal/ca"
)

type Server struct {
	ca                *ca.Authority
	audit             *audit.Logger
	token             string
	allowedPrincipals map[string]struct{}
}

func NewServer(authority *ca.Authority, logger *audit.Logger, staticToken string, allowedPrincipals []string) *Server {
	allow := make(map[string]struct{}, len(allowedPrincipals))
	for _, p := range allowedPrincipals {
		p = strings.TrimSpace(p)
		if p != "" {
			allow[p] = struct{}{}
		}
	}

	return &Server{
		ca:                authority,
		audit:             logger,
		token:             staticToken,
		allowedPrincipals: allow,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/v1/ssh/sign", s.handleSign)
	return mux
}

type signRequest struct {
	Actor      string   `json:"actor"`
	PublicKey  string   `json:"public_key"`
	Principals []string `json:"principals"`
	TTL        string   `json:"ttl"`
}

type signResponse struct {
	Certificate string `json:"certificate"`
}

func (s *Server) handleSign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rawAuth := r.Header.Get("Authorization")
	if !strings.HasPrefix(rawAuth, "Bearer ") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	auth := strings.TrimPrefix(rawAuth, "Bearer ")
	if s.token == "" || subtle.ConstantTimeCompare([]byte(auth), []byte(s.token)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var req signRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	req.Actor = strings.TrimSpace(req.Actor)
	if req.Actor == "" {
		http.Error(w, "actor required", http.StatusBadRequest)
		return
	}

	ttl, err := time.ParseDuration(req.TTL)
	if err != nil {
		http.Error(w, "invalid ttl", http.StatusBadRequest)
		return
	}

	principals := make([]string, 0, len(req.Principals))
	for _, p := range req.Principals {
		p = strings.TrimSpace(p)
		if p != "" {
			principals = append(principals, p)
		}
	}
	if len(principals) == 0 {
		http.Error(w, "principals required", http.StatusBadRequest)
		return
	}

	if len(s.allowedPrincipals) > 0 {
		for _, p := range principals {
			if _, ok := s.allowedPrincipals[p]; !ok {
				http.Error(w, "principal not allowed", http.StatusForbidden)
				return
			}
		}
	}

	certLine, err := s.ca.SignUserCert(req.PublicKey, req.Actor, principals, ttl)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	target := strings.Join(principals, ",")
	if err := s.audit.Append(req.Actor, "ssh_cert_issued", target, ttl); err != nil {
		http.Error(w, "audit write failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(signResponse{Certificate: certLine})
}

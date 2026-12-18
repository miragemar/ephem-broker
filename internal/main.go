package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/miragemar/ephem-broker/internal/audit"
)

type signRequest struct {
	Actor      string   `json:"actor"`
	PublicKey  string   `json:"public_key"`
	Principals []string `json:"principals"`
	TTL        string   `json:"ttl"`
}

type signResponse struct {
	Certificate string `json:"certificate"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "ssh-cert":
		cmdSSHCert(os.Args[2:])
	case "audit-verify":
		cmdAuditVerify(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: ephemctl <ssh-cert|audit-verify> [flags]")
}

func cmdSSHCert(args []string) {
	fs := flag.NewFlagSet("ssh-cert", flag.ExitOnError)
	server := fs.String("server", "http://127.0.0.1:8080", "broker URL")
	token := fs.String("token", os.Getenv("EPHEM_TOKEN"), "bearer token")
	actor := fs.String("actor", "dev", "key id / actor")
	pubPath := fs.String("pubkey", "", "path to user .pub key")
	principalsRaw := fs.String("principals", "ubuntu", "comma-separated SSH principals")
	ttl := fs.String("ttl", "15m", "certificate TTL (e.g. 15m, 1h)")
	outPath := fs.String("out", "", "output certificate path")
	_ = fs.Parse(args)

	if *pubPath == "" || *token == "" {
		fmt.Fprintln(os.Stderr, "error: --pubkey and token (or EPHEM_TOKEN) are required")
		os.Exit(2)
	}

	pubBytes, err := os.ReadFile(*pubPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read pubkey: %v\n", err)
		os.Exit(2)
	}

	var principals []string
	for _, p := range strings.Split(*principalsRaw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			principals = append(principals, p)
		}
	}

	body, _ := json.Marshal(signRequest{
		Actor:      *actor,
		PublicKey:  strings.TrimSpace(string(pubBytes)),
		Principals: principals,
		TTL:        *ttl,
	})

	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(*server, "/")+"/v1/ssh/sign", bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(os.Stderr, "build request: %v\n", err)
		os.Exit(2)
	}
	req.Header.Set("Authorization", "Bearer "+*token)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "request failed: %v\n", err)
		os.Exit(2)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "broker error (%d): %s\n", resp.StatusCode, strings.TrimSpace(string(respBytes)))
		os.Exit(1)
	}

	var out signResponse
	if err := json.Unmarshal(respBytes, &out); err != nil {
		fmt.Fprintf(os.Stderr, "decode response: %v\n", err)
		os.Exit(2)
	}

	dest := *outPath
	if dest == "" {
		dest = strings.TrimSuffix(*pubPath, ".pub") + "-cert.pub"
	}
	if err := os.WriteFile(dest, []byte(strings.TrimSpace(out.Certificate)+"\n"), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write cert: %v\n", err)
		os.Exit(2)
	}

	fmt.Printf("wrote certificate to %s\n", dest)
}

func cmdAuditVerify(args []string) {
	fs := flag.NewFlagSet("audit-verify", flag.ExitOnError)
	file := fs.String("file", "audit.log", "path to audit.log")
	_ = fs.Parse(args)

	n, err := audit.VerifyFile(*file)
	if err != nil {
		fmt.Fprintf(os.Stderr, "AUDIT TAMPER/ERROR after %d entries: %v\n", n, err)
		os.Exit(1)
	}
	fmt.Printf("OK: verified %d audit entries\n", n)
}

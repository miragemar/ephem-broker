package ca

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
)

type Authority struct {
	signer ssh.Signer
	maxTTL time.Duration
}

func LoadFromFile(privKeyPath string, maxTTL time.Duration) (*Authority, error) {
	raw, err := os.ReadFile(privKeyPath)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return nil, err
	}
	return &Authority{signer: signer, maxTTL: maxTTL}, nil
}

func (a *Authority) PublicKeyAuthorizedLine() string {
	return string(ssh.MarshalAuthorizedKey(a.signer.PublicKey()))
}

func (a *Authority) SignUserCert(userPubAuthorized string, keyID string, principals []string, ttl time.Duration) (string, error) {
	if ttl <= 0 || ttl > a.maxTTL {
		return "", fmt.Errorf("invalid ttl: %s (max %s)", ttl, a.maxTTL)
	}
	if len(principals) == 0 {
		return "", errors.New("principals required")
	}

	userPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(userPubAuthorized))
	if err != nil {
		return "", fmt.Errorf("parse user pubkey: %w", err)
	}

	var serial uint64
	if err := binary.Read(rand.Reader, binary.BigEndian, &serial); err != nil {
		return "", err
	}

	now := time.Now().UTC()
	cert := &ssh.Certificate{
		Serial:          serial,
		Key:             userPub,
		KeyId:           keyID,
		ValidPrincipals: principals,
		ValidAfter:      uint64(now.Add(-30 * time.Second).Unix()),
		ValidBefore:     uint64(now.Add(ttl).Unix()),
		CertType:        ssh.UserCert,
		Permissions: ssh.Permissions{
			Extensions: map[string]string{
				"permit-pty":              "",
				"permit-port-forwarding":  "",
				"permit-agent-forwarding": "",
				"permit-X11-forwarding":   "",
				"permit-user-rc":          "",
			},
		},
	}

	if err := cert.SignCert(rand.Reader, a.signer); err != nil {
		return "", err
	}
	return string(ssh.MarshalAuthorizedKey(cert)), nil
}

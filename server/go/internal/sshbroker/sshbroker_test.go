package sshbroker

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestSealer(t *testing.T) {
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	keyHex := hex.EncodeToString(keyBytes)

	sealer, err := NewSealer(keyHex)
	if err != nil {
		t.Fatalf("NewSealer failed: %v", err)
	}

	plaintext := []byte("secret_ssh_password_12345")
	ad := "server-uuid-1"

	sealed, err := sealer.Seal(plaintext, ad)
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}

	opened, err := sealer.Open(sealed, ad)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if string(opened) != string(plaintext) {
		t.Fatalf("want %s, got %s", plaintext, opened)
	}

	// AD mismatch
	if _, err := sealer.Open(sealed, "other-server-uuid"); err == nil {
		t.Fatalf("expected error on AD mismatch, got nil")
	}

	// Tampered ciphertext
	sealed[len(sealed)-1] ^= 0xff
	if _, err := sealer.Open(sealed, ad); err == nil {
		t.Fatalf("expected error on corrupted ciphertext, got nil")
	}
}

func TestClampDim(t *testing.T) {
	if got := ClampDim(0, 80); got != 80 {
		t.Errorf("ClampDim(0, 80) = %d, want 80", got)
	}
	if got := ClampDim(-5, 24); got != 24 {
		t.Errorf("ClampDim(-5, 24) = %d, want 24", got)
	}
	if got := ClampDim(600, 80); got != 500 {
		t.Errorf("ClampDim(600, 80) = %d, want 500", got)
	}
	if got := ClampDim(120, 80); got != 120 {
		t.Errorf("ClampDim(120, 80) = %d, want 120", got)
	}
}

func TestValidateSecret(t *testing.T) {
	if err := ValidateSecret("password", nil); err == nil {
		t.Errorf("expected error for empty secret")
	}
	if err := ValidateSecret("password", []byte("valid-password")); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if err := ValidateSecret("private_key", []byte("not-a-private-key")); err == nil {
		t.Errorf("expected error for invalid private key")
	}
}

// Demonstration-only Ed25519 key in PKCS#8 ("BEGIN PRIVATE KEY") form.
const demoPKCS8 = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEICwPtKkOe3GTYy1UU2dMLgAOoGBBfYA1u2bV8UfjhQRy\n-----END PRIVATE KEY-----\n"

func TestParsePrivateKeyPKCS8Variants(t *testing.T) {
	cases := map[string]string{
		"canonical":   demoPKCS8,
		"blank lines": "-----BEGIN PRIVATE KEY-----\n\nMC4CAQAwBQYDK2VwBCIEICwPtKkOe3GTYy1UU2dMLgAOoGBBfYA1u2bV8UfjhQRy\n\n-----END PRIVATE KEY-----",
		"crlf":        strings.ReplaceAll(demoPKCS8, "\n", "\r\n"),
		"single line": "-----BEGIN PRIVATE KEY----- MC4CAQAwBQYDK2VwBCIEICwPtKkOe3GTYy1UU2dMLgAOoGBBfYA1u2bV8UfjhQRy -----END PRIVATE KEY-----",
		"indented":    "  -----BEGIN PRIVATE KEY-----\n    MC4CAQAwBQYDK2VwBCIEICwPtKkOe3GTYy1UU2dMLgAOoGBBfYA1u2bV8UfjhQRy\n  -----END PRIVATE KEY-----  \n",
	}
	for name, key := range cases {
		s, err := ParsePrivateKey([]byte(key))
		if err != nil {
			t.Errorf("%s: unexpected error: %v", name, err)
			continue
		}
		if s.PublicKey().Type() != ssh.KeyAlgoED25519 {
			t.Errorf("%s: got key type %s, want ed25519", name, s.PublicKey().Type())
		}
		if err := ValidateSecret("private_key", []byte(key)); err != nil {
			t.Errorf("%s: ValidateSecret: %v", name, err)
		}
	}
}

func TestParsePrivateKeyOpenSSHStillAccepted(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	openssh := string(pem.EncodeToMemory(blk))
	if !strings.HasPrefix(openssh, "-----BEGIN OPENSSH PRIVATE KEY-----") {
		t.Fatalf("unexpected header: %q", openssh[:40])
	}
	for name, key := range map[string]string{
		"canonical": openssh,
		"crlf":      strings.ReplaceAll(openssh, "\n", "\r\n"),
		"blank":     strings.Replace(openssh, "-----\n", "-----\n\n", 1),
	} {
		if _, err := ParsePrivateKey([]byte(key)); err != nil {
			t.Errorf("openssh %s: %v", name, err)
		}
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
	if _, err := ParsePrivateKey(pkcs1); err != nil {
		t.Errorf("rsa pkcs1: %v", err)
	}
}

func TestParsePrivateKeyRejects(t *testing.T) {
	for name, key := range map[string]string{
		"garbage":         "not-a-private-key",
		"mismatched tags": "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEICwPtKkOe3GTYy1UU2dMLgAOoGBBfYA1u2bV8UfjhQRy\n-----END RSA PRIVATE KEY-----",
		"public key":      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
	} {
		if _, err := ParsePrivateKey([]byte(key)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = ParsePrivateKey(pem.EncodeToMemory(blk))
	if err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Errorf("encrypted key: got %v, want encrypted error", err)
	}
}

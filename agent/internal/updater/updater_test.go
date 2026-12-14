package updater

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/elf"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func buildMinimalELF(machine elf.Machine) []byte {
	var buf [64]byte
	// e_ident: \x7fELF, ELFCLASS64(2), ELFDATA2LSB(1), EV_CURRENT(1)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint16(buf[52:54], 64) // e_ehsize
	return buf[:]
}

func currentTestMachine() elf.Machine {
	if runtime.GOARCH == "arm64" {
		return elf.EM_AARCH64
	}
	return elf.EM_X86_64
}

func signManifest(t *testing.T, priv ed25519.PrivateKey, m Manifest) []byte {
	t.Helper()
	sig := ed25519.Sign(priv, CanonicalManifestBytes(m))
	m.Signature = base64.StdEncoding.EncodeToString(sig)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return raw
}

func TestManifestValidAndInvalidSignatures(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)

	payload := buildMinimalELF(currentTestMachine())
	sum := sha256.Sum256(payload)
	m := Manifest{
		Version:   "0.6.0",
		BinaryURL: "https://github.com/mood810/hostkit/releases/latest/download/hostkit-agent-linux-amd64",
		SHA256:    hex.EncodeToString(sum[:]),
		Size:      int64(len(payload)),
	}
	raw := signManifest(t, priv, m)

	got, err := VerifyManifest(raw, pub)
	if err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	if got.Version != m.Version || got.SHA256 != m.SHA256 {
		t.Fatalf("unexpected verified manifest: %+v", got)
	}

	// Wrong public key must be rejected.
	if _, err := VerifyManifest(raw, otherPub); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature with wrong key, got %v", err)
	}

	// Corrupted signature must be rejected.
	mBad := m
	mBad.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	rawBad, _ := json.Marshal(mBad)
	if _, err := VerifyManifest(rawBad, pub); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature with zero signature, got %v", err)
	}
}

func TestTamperedManifestPayloadRejected(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	sum := sha256.Sum256([]byte("payload"))
	m := Manifest{
		Version:   "0.6.0",
		BinaryURL: "https://github.com/mood810/hostkit/releases/latest/download/agent",
		SHA256:    hex.EncodeToString(sum[:]),
		Size:      7,
	}
	raw := signManifest(t, priv, m)

	var decoded Manifest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	// Attacker modifies binary_url without re-signing.
	decoded.BinaryURL = "https://evil.example.com/backdoor"
	tampered, _ := json.Marshal(decoded)
	if _, err := VerifyManifest(tampered, pub); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered binary_url, got %v", err)
	}

	// Unknown JSON fields must fail parsing.
	if _, err := VerifyManifest([]byte(`{"version":"0.6.0","extra":"x","signature":"`+decoded.Signature+`"}`), pub); err == nil {
		t.Fatal("expected unknown manifest field to be rejected")
	}
}

func TestDownloadSHA256MismatchAndSizeEnforcement(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	validELF := buildMinimalELF(currentTestMachine())
	expectedSum := sha256.Sum256(validELF)

	corruptedELF := append([]byte(nil), validELF...)
	corruptedELF[len(corruptedELF)-1] ^= 0xff

	oversizedELF := append(append([]byte(nil), validELF...), 0x00, 0x01)

	mode := "corrupt"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "corrupt":
			_, _ = w.Write(corruptedELF)
		case "oversized":
			_, _ = w.Write(oversizedELF)
		default:
			_, _ = w.Write(validELF)
		}
	}))
	defer srv.Close()

	rawManifest := signManifest(t, priv, Manifest{
		Version:   "0.6.0",
		BinaryURL: srv.URL + "/agent",
		SHA256:    hex.EncodeToString(expectedSum[:]),
		Size:      int64(len(validELF)),
	})

	target := filepath.Join(t.TempDir(), "hostkit-agent")
	_ = os.WriteFile(target, []byte("old-binary"), 0o755)

	cfg := Config{
		PublicKey:         pub,
		HTTPClient:        srv.Client(),
		AllowLoopbackHTTP: true,
		TargetPath:        target,
	}

	// SHA-256 mismatch must fail and leave target intact.
	mode = "corrupt"
	if _, err := ApplyRawManifest(context.Background(), rawManifest, cfg); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}

	// Size overflow must be stopped cleanly by LimitReader and rejected.
	mode = "oversized"
	if _, err := ApplyRawManifest(context.Background(), rawManifest, cfg); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("expected ErrSizeMismatch, got %v", err)
	}

	// Valid payload must pass ELF + SHA verification and atomically replace target with 0755.
	mode = "valid"
	if _, err := ApplyRawManifest(context.Background(), rawManifest, cfg); err != nil {
		t.Fatalf("valid ApplyRawManifest failed: %v", err)
	}
	installed, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(installed, validELF) {
		t.Fatalf("installed binary mismatch: err=%v len=%d", err, len(installed))
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(target)
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("expected 0755 permissions on replaced binary, got %o", info.Mode().Perm())
		}
	}
}

func TestVerifyELFRejectsShellScript(t *testing.T) {
	if err := VerifyELF([]byte("#!/bin/sh\nrm -rf /\n")); !errors.Is(err, ErrInvalidBinary) {
		t.Fatalf("expected ErrInvalidBinary for shell script, got %v", err)
	}
	if err := VerifyELF(buildMinimalELF(currentTestMachine())); err != nil {
		t.Fatalf("expected valid minimal ELF to pass, got %v", err)
	}
}

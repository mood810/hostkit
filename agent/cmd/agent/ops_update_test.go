package main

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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/edgicode/edge-dhibix/agent/internal/updater"
)

func TestAgentUpdateRegistered(t *testing.T) {
	if handlers["agent.update"] == nil {
		t.Fatal("agent.update handler not registered")
	}
}

func TestValidateAgentUpdateParams(t *testing.T) {
	sum := strings.Repeat("A", 64)
	p, err := validateAgentUpdateParams(agentUpdateParams{Version: "v0.5.2", Asset: "edgicode-agent-linux-amd64", SHA256: sum})
	if err != nil || p.SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("valid params rejected: %v", err)
	}
	bad := []agentUpdateParams{
		{Version: "latest", Asset: "edgicode-agent-linux-amd64", SHA256: sum},
		{Version: "v0.5.2", Asset: "/bin/sh", SHA256: sum},
		{Version: "v0.5.2", Asset: "edgicode-agent-linux-arm64", SHA256: "abc"},
		{Version: "v0.5.2;rm", Asset: "edgicode-agent-linux-arm64", SHA256: sum},
	}
	for _, b := range bad {
		if _, err := validateAgentUpdateParams(b); err == nil {
			t.Errorf("accepted invalid params %+v", b)
		}
	}
}

func buildTestELF() []byte {
	buf := make([]byte, 128)
	copy(buf[:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	machine := uint16(elf.EM_X86_64)
	if runtime.GOARCH == "arm64" {
		machine = uint16(elf.EM_AARCH64)
	}
	binary.LittleEndian.PutUint16(buf[18:20], machine)
	binary.LittleEndian.PutUint32(buf[20:24], 1)
	return buf
}

func TestSignedManifestUpdateAtomicReplaceAndTamperRejection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := buildTestELF()
	h := sha256.Sum256(payload)
	digest := hex.EncodeToString(h[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	m := updater.Manifest{
		Version:   "0.6.0",
		BinaryURL: srv.URL + "/edgicode-agent-linux-amd64",
		SHA256:    digest,
		Size:      int64(len(payload)),
	}
	canon, err := updater.CanonicalManifestBytes(m)
	if err != nil {
		t.Fatal(err)
	}
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canon))
	rawManifest, _ := json.Marshal(m)

	dir := t.TempDir()
	targetBin := filepath.Join(dir, "edgicode-agent")
	if err := os.WriteFile(targetBin, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	ucfg := updater.Config{TargetPath: targetBin, AllowLoopbackHTTP: true}
	installed, _, err := runSignedUpdate(
		context.Background(),
		agentUpdateParams{Manifest: rawManifest},
		pub,
		targetBin,
		ucfg,
		func(int, string) {},
	)
	if err != nil {
		t.Fatalf("runSignedUpdate failed: %v", err)
	}
	if installed.Version != "0.6.0" {
		t.Fatalf("unexpected installed version: %+v", installed)
	}
	gotBytes, err := os.ReadFile(targetBin)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("target binary not replaced atomically: err=%v len=%d", err, len(gotBytes))
	}
	if st, err := os.Stat(targetBin); err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("expected 0755 binary mode, got %v err=%v", st.Mode().Perm(), err)
	}

	// Tampering manifest size must invalidate Ed25519 signature immediately.
	m.Size++
	tampered, _ := json.Marshal(m)
	if _, _, err := runSignedUpdate(
		context.Background(),
		agentUpdateParams{Manifest: tampered},
		pub,
		targetBin,
		ucfg,
		func(int, string) {},
	); err == nil {
		t.Fatal("expected tampered manifest rejection")
	}
}

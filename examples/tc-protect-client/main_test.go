package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// Public TEST ONLY pair from testdata/ccsds_tc_sm4_gcm_ordinary.txt.
func examplePair(t *testing.T) ([]byte, []byte) {
	t.Helper()
	plain, err := hex.DecodeString("2001041b07cafe0102030405060708090a0b0c0d0e0f101112136ea6")
	if err != nil {
		t.Fatal(err)
	}
	protected, err := hex.DecodeString("20010421074009160384bea2151c353040c2f3efb69f7cbb58f78df10cedccc683db")
	if err != nil {
		t.Fatal(err)
	}
	return plain, protected
}

func TestRejectInvalidProtectResponses(t *testing.T) {
	plain, protected := examplePair(t)
	field := `"protected_frame":"` + base64.StdEncoding.EncodeToString(protected) + `"`
	good := "{" + field + "}"
	for _, bad := range []string{"", "null", "[]", "{}", "{" + field, "{" + field + "," + field + "}",
		good + "{}", good + strings.Repeat(" ", 4096), strings.ToUpper(good),
		`{"extra":0,` + field + "}", "{" + field + `,"extra":0}`, `{"protected_frame":1}`,
		`{"protected_frame":"%%%"}`, `{"protected_frame":"AA=="}`,
		strings.Replace(good, `:"`, `:"\n`, 1)} {
		if got, err := decodeProtected(strings.NewReader(bad), plain); err == nil || got != nil {
			t.Fatal("accepted malformed response")
		}
	}
}

func TestProtectClient(t *testing.T) {
	plain, protected := examplePair(t)
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	expected := base64.StdEncoding.EncodeToString(plain)
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req protectRequest
		if r.Method != "POST" || r.URL.Path != "/api/v1/tc:protect" || r.TLS.Version != tls.VersionTLS13 ||
			r.Header.Get("Authorization") != "Bearer "+token || json.NewDecoder(r.Body).Decode(&req) != nil ||
			req.Frame != expected {
			t.Error("invalid client request")
			w.WriteHeader(400)
			return
		}
		fmt.Fprintf(w, `{"protected_frame":"%s"}`, base64.StdEncoding.EncodeToString(protected))
	}))
	defer srv.Close()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ca := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	in := write("tc.bin", plain)
	out := filepath.Join(dir, "out.bin")
	args := []string{"--addr", srv.URL, "--ca-file", ca, "--token-file", write("token", []byte(token)), "--frame-file", in, "--output-file", out}
	if err := run(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), args); err == nil {
		t.Fatal("accepted existing destination")
	}
	if got, err := os.ReadFile(out); err != nil || !bytes.Equal(got, protected) {
		t.Fatal("unexpected output")
	}
	args[len(args)-1] = filepath.Join(dir, "unused.bin")
	plain[5] ^= 1
	write("tc.bin", plain)
	if err := run(t.Context(), args); err == nil || calls.Load() != 1 {
		t.Fatal("local rejection must not request another IV")
	}
}

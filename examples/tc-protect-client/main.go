// Command tc-protect-client demonstrates the complete Data-plane client
// contract: pinned TLS 1.3, a protected fixed Data token, and a complete TC
// plaintext frame in / protected frame out.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/kvlt/key-vault/internal/auth/access"
	"github.com/kvlt/key-vault/internal/protocol/ccsds"
)

type protectRequest struct {
	Frame string `json:"frame"`
}

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("tc-protect-client", flag.ContinueOnError)
	addr := flags.String("addr", "", "Data-plane HTTPS origin")
	caFile := flags.String("ca-file", "", "pinned server certificate or CA")
	tokenFile := flags.String("token-file", "", "0600 Data token file")
	frameFile := flags.String("frame-file", "", "complete plaintext TC frame")
	outputFile := flags.String("output-file", "", "new protected TC frame file")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("usage: tc-protect-client --addr https://HOST:PORT --ca-file CERT --token-file FILE --frame-file FILE --output-file FILE")
	}
	origin, err := url.Parse(*addr)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil || origin.Path != "" || strings.ContainsAny(*addr, "?#") {
		return errors.New("--addr must be one HTTPS origin without credentials, path, query, or fragment")
	}
	if *frameFile == "" || *outputFile == "" {
		return errors.New("--frame-file and --output-file are required")
	}
	// Avoid consuming an IV for a known output conflict. O_EXCL also covers races.
	if _, err := os.Lstat(*outputFile); !errors.Is(err, os.ErrNotExist) {
		return errors.New("output path already exists or cannot be checked")
	}
	token, err := readToken(*tokenFile)
	if err != nil {
		return err
	}
	roots, err := readRoots(*caFile)
	if err != nil {
		return err
	}
	input, err := os.Open(*frameFile)
	if err != nil {
		return errors.New("open TC frame failed")
	}
	frame, err := io.ReadAll(io.LimitReader(input, ccsds.TCMaxFrameLength+1))
	input.Close()
	defer clear(frame)
	if err != nil || ccsds.ValidatePlainTCFrame(frame) != nil {
		return errors.New("invalid complete plaintext TC frame")
	}
	body, err := json.Marshal(protectRequest{Frame: base64.StdEncoding.EncodeToString(frame)})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, *addr+"/api/v1/tc:protect", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
	client := &http.Client{Timeout: 15 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil {
		return errors.New("protect request failed, check outcome before resubmitting")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return fmt.Errorf("protect request returned HTTP %d", response.StatusCode)
	}
	protected, err := decodeProtected(response.Body, frame)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(*outputFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create output file: %w", err)
	}
	if _, err = file.Write(protected); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		_ = os.Remove(*outputFile)
		return fmt.Errorf("write output file: %w", err)
	}
	if closeErr != nil {
		_ = os.Remove(*outputFile)
		return fmt.Errorf("close output file: %w", closeErr)
	}
	return nil
}

func decodeProtected(body io.Reader, plain []byte) ([]byte, error) {
	// One 1024-byte frame encodes to at most 1368 Base64 bytes.
	const limit = 4096
	invalid := errors.New("invalid protect response")
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil || len(raw) > limit {
		return nil, invalid
	}
	// Require exactly one field, including its spelling and multiplicity.
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, invalid
	}
	if tok, err := dec.Token(); err != nil || tok != "protected_frame" {
		return nil, invalid
	}
	var encoded string
	if dec.Decode(&encoded) != nil || dec.More() {
		return nil, invalid
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, invalid
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalid
	}
	protected, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || strings.ContainsAny(encoded, "\r\n") || ccsds.ValidateTCProtectionResult(plain, protected) != nil {
		return nil, invalid
	}
	return protected, nil
}

func readToken(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", errors.New("token file must be a readable regular non-symlink file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("token file permissions must be 0600 or stricter")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("read token file failed")
	}
	token := strings.TrimSuffix(string(raw), "\n")
	if strings.ContainsAny(token, " \t\r\n") || access.ValidateToken(token) != nil {
		return "", errors.New("token file must contain one canonical 256-bit base64url token")
	}
	return token, nil
}

func readRoots(path string) (*x509.CertPool, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("CA file must be a readable regular non-symlink file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("read CA file failed")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return nil, errors.New("CA file contains no valid certificate")
	}
	return roots, nil
}

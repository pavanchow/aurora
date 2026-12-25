// Tiny TLS 1.3 HTTP server used only by the QEMU OCSP gate. Go's tls.Certificate
// exposes OCSPStaple, including in the TLS 1.3 CertificateEntry extension that
// openssl s_server cannot exercise with a SHA-256 CertID.
package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
)

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: ocsp-test-server.go <port> <leaf+chain.pem> <leaf.key> <ocsp.der>")
		os.Exit(2)
	}
	port, certFile, keyFile, stapleFile := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	staple, err := os.ReadFile(stapleFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cert.OCSPStaple = staple
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	listener, err := tls.Listen("tcp", "127.0.0.1:"+port, cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "OCSP-OK-Zx9Q\n")
	})
	if err := http.Serve(listener, handler); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

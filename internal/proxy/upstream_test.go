package proxy

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func startHTTPServer(t *testing.T) (addr string, cleanup func()) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin", "true")
		fmt.Fprint(w, "OK from origin")
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	return ln.Addr().String(), func() { srv.Close() }
}

func startHTTPProxy(t *testing.T) (addr string, gotConnect *bool, gotPlain *bool, cleanup func()) {
	t.Helper()
	connect := false
	plain := false

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleProxyConn(conn, &connect, &plain)
		}
	}()

	return ln.Addr().String(), &connect, &plain, func() { ln.Close() }
}

func handleProxyConn(conn net.Conn, gotConnect, gotPlain *bool) {
	defer conn.Close()

	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if req.Method == "CONNECT" {
		*gotConnect = true
		conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

		targetConn, err := net.DialTimeout("tcp", req.Host, 5*time.Second)
		if err != nil {
			return
		}
		defer targetConn.Close()

		done := make(chan struct{}, 2)
		go func() { io.Copy(targetConn, br); done <- struct{}{} }()
		go func() { io.Copy(conn, targetConn); done <- struct{}{} }()
		<-done
		return
	}

	*gotPlain = true
	targetURL := req.URL.String()
	if !req.URL.IsAbs() {
		targetURL = "http://" + req.Host + req.URL.String()
	}
	proxyReq, err := http.NewRequest(req.Method, targetURL, req.Body)
	if err != nil {
		conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	proxyReq.Header = req.Header
	resp, err := http.DefaultTransport.RoundTrip(proxyReq)
	if err != nil {
		conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	resp.Write(conn)
}

// Case 1: HTTP CONNECT tunnel — dial through upstream proxy to a plain HTTP origin.
func TestHTTPConnectDialFunc(t *testing.T) {
	originAddr, closeOrigin := startHTTPServer(t)
	defer closeOrigin()

	proxyAddr, gotConnect, _, closeProxy := startHTTPProxy(t)
	defer closeProxy()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	dial := newHTTPConnectDialFunc(proxyURL)

	conn, err := dial("tcp", originAddr)
	if err != nil {
		t.Fatalf("dial via HTTP proxy failed: %v", err)
	}
	defer conn.Close()

	req := fmt.Sprintf("GET /test HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", originAddr)
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if string(body) != "OK from origin" {
		t.Fatalf("expected 'OK from origin', got %q", body)
	}
	if !*gotConnect {
		t.Fatal("upstream proxy did not receive CONNECT request")
	}
}

// Case 2: http.Transport with Proxy for plain HTTP forwarding.
func TestHTTPTransportViaUpstreamProxy(t *testing.T) {
	originAddr, closeOrigin := startHTTPServer(t)
	defer closeOrigin()

	proxyAddr, _, gotPlain, closeProxy := startHTTPProxy(t)
	defer closeProxy()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	transport := &http.Transport{
		DisableKeepAlives: true,
		Proxy:             http.ProxyURL(proxyURL),
	}

	targetURL, _ := url.Parse("http://" + originAddr + "/test")
	resp, err := transport.RoundTrip(&http.Request{
		Method: "GET",
		URL:    targetURL,
		Host:   originAddr,
		Header: make(http.Header),
	})
	if err != nil {
		t.Fatalf("RoundTrip via proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if string(body) != "OK from origin" {
		t.Fatalf("expected 'OK from origin', got %q", body)
	}
	if !*gotPlain {
		t.Fatal("upstream proxy did not receive plain HTTP request")
	}
}

// Case 3: CONNECT tunnel then TLS — simulates HTTPS MITM upstream path.
func TestHTTPConnectThenTLS(t *testing.T) {
	cert := generateTestCert(t)

	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				resp := &http.Response{
					StatusCode:    200,
					Proto:         "HTTP/1.1",
					ProtoMajor:    1,
					ProtoMinor:    1,
					Header:        http.Header{"Content-Type": {"text/plain"}},
					Body:          io.NopCloser(strings.NewReader("TLS OK")),
					ContentLength: 6,
				}
				resp.Write(c)
			}(conn)
		}
	}()
	defer tlsLn.Close()

	proxyAddr, gotConnect, _, closeProxy := startHTTPProxy(t)
	defer closeProxy()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	dial := newHTTPConnectDialFunc(proxyURL)

	rawConn, err := dial("tcp", tlsLn.Addr().String())
	if err != nil {
		t.Fatalf("dial via proxy: %v", err)
	}

	tlsConn := tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake through tunnel: %v", err)
	}
	defer tlsConn.Close()

	reqStr := fmt.Sprintf("GET /secure HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", tlsLn.Addr().String())
	tlsConn.Write([]byte(reqStr))

	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatalf("read TLS response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != 200 || string(body) != "TLS OK" {
		t.Fatalf("unexpected TLS response: %d %q", resp.StatusCode, body)
	}
	if !*gotConnect {
		t.Fatal("proxy did not receive CONNECT for TLS")
	}
}

// Case 4: No upstream proxy — direct dial works.
func TestDefaultDialFuncNoProxy(t *testing.T) {
	originAddr, closeOrigin := startHTTPServer(t)
	defer closeOrigin()

	conn, err := defaultDialFunc("tcp", originAddr)
	if err != nil {
		t.Fatalf("default dial failed: %v", err)
	}
	defer conn.Close()

	req := fmt.Sprintf("GET /test HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", originAddr)
	conn.Write([]byte(req))

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != 200 || string(body) != "OK from origin" {
		t.Fatalf("unexpected: %d %q", resp.StatusCode, body)
	}
}

// Case 5: Invalid proxy scheme returns error.
func TestInvalidProxyScheme(t *testing.T) {
	u, _ := url.Parse("ftp://127.0.0.1:1234")
	dial := newUpstreamDialFunc(u)
	_, err := dial("tcp", "127.0.0.1:80")
	if err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("expected unsupported scheme error, got: %v", err)
	}
}

// Case 6: Connection refused to proxy is reported.
func TestProxyConnectionRefused(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	dial := newHTTPConnectDialFunc(u)
	_, err := dial("tcp", "127.0.0.1:80")
	if err == nil {
		t.Fatal("expected connection refused error")
	}
}

// Case 7: proxyHostPort adds default port per scheme.
func TestProxyHostPort(t *testing.T) {
	tests := []struct {
		raw    string
		expect string
	}{
		{"http://proxy.example.com", "proxy.example.com:80"},
		{"https://proxy.example.com", "proxy.example.com:443"},
		{"socks5://proxy.example.com", "proxy.example.com:1080"},
		{"http://proxy.example.com:8080", "proxy.example.com:8080"},
	}
	for _, tt := range tests {
		u, _ := url.Parse(tt.raw)
		got := proxyHostPort(u)
		if got != tt.expect {
			t.Errorf("proxyHostPort(%s) = %s, want %s", tt.raw, got, tt.expect)
		}
	}
}

func generateTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	certDER, err := x509.CreateCertificate(crand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}
}

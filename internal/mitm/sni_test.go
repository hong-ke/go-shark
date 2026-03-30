package mitm

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"net"
	"testing"
)

func TestExtractSNI(t *testing.T) {
	clientHello := buildClientHello(t, "test.example.com")
	reader := bufio.NewReader(bytes.NewReader(clientHello))

	sni, err := extractSNI(reader)
	if err != nil {
		t.Fatalf("extractSNI: %v", err)
	}
	if sni != "test.example.com" {
		t.Fatalf("expected test.example.com, got %s", sni)
	}
}

func TestExtractSNI_NotTLS(t *testing.T) {
	data := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	reader := bufio.NewReader(bytes.NewReader(data))

	_, err := extractSNI(reader)
	if err == nil {
		t.Fatal("expected error for non-TLS data")
	}
}

func buildClientHello(t *testing.T, serverName string) []byte {
	t.Helper()

	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()

	done := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		n, _ := serverConn.Read(buf)
		done <- buf[:n]
		serverConn.Close()
	}()

	go func() {
		tlsConn := tls.Client(clientConn, &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true,
		})
		tlsConn.Handshake()
		clientConn.Close()
	}()

	data := <-done
	return data
}

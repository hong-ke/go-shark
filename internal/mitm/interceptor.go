package mitm

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/user/go-shark/internal/ca"
	"github.com/user/go-shark/internal/capture"
	"github.com/user/go-shark/pkg/model"
)

type Interceptor struct {
	ca         *ca.CA
	pipeline   *capture.Pipeline
	keyLogFile string
	keyLog     io.Writer
	keyLogMu   sync.Mutex
	dialFunc   func(network, addr string) (net.Conn, error)
}

func NewInterceptor(caManager *ca.CA, pipeline *capture.Pipeline, keyLogFile string, dialFunc func(network, addr string) (net.Conn, error)) *Interceptor {
	i := &Interceptor{
		ca:         caManager,
		pipeline:   pipeline,
		keyLogFile: keyLogFile,
		dialFunc:   dialFunc,
	}
	if keyLogFile != "" {
		f, err := os.OpenFile(keyLogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			log.Printf("[go-shark] warning: cannot open keylog file %s: %v", keyLogFile, err)
		} else {
			i.keyLog = &syncWriter{f: f}
		}
	}
	return i
}

type syncWriter struct {
	mu sync.Mutex
	f  *os.File
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Write(p)
}

func (i *Interceptor) Intercept(clientConn net.Conn, br *bufio.Reader, hostname, targetAddr string) error {
	firstByte, err := br.Peek(1)
	if err != nil {
		return nil
	}

	if firstByte[0] != 0x16 {
		return i.relayPlain(clientConn, br, targetAddr)
	}

	sni, err := extractSNI(br)
	if err != nil {
		sni = hostname
	}
	if sni == "" {
		sni = hostname
	}

	cert, err := i.ca.GetCertificate(sni)
	if err != nil {
		return fmt.Errorf("get certificate for %s: %w", sni, err)
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{*cert},
		NextProtos:   []string{"http/1.1"},
	}
	if i.keyLog != nil {
		tlsConfig.KeyLogWriter = i.keyLog
	}

	tlsClientConn := tls.Server(newBufferedConn(clientConn, br), tlsConfig)
	if err := tlsClientConn.Handshake(); err != nil {
		if isTransientError(err) {
			log.Printf("[go-shark] [WARN] client TLS handshake for %s: %v", sni, err)
			return nil
		}
		return fmt.Errorf("client TLS handshake for %s: %w", sni, err)
	}
	defer tlsClientConn.Close()

	serverTLSConfig := &tls.Config{
		ServerName:         sni,
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: true,
	}
	if i.keyLog != nil {
		serverTLSConfig.KeyLogWriter = i.keyLog
	}

	serverConn, err := i.dialFunc("tcp", targetAddr)
	if err != nil {
		if isTransientError(err) {
			log.Printf("[go-shark] [WARN] dial server %s: %v", targetAddr, err)
			return nil
		}
		return fmt.Errorf("dial server %s: %w", targetAddr, err)
	}

	tlsServerConn := tls.Client(serverConn, serverTLSConfig)
	if err := tlsServerConn.Handshake(); err != nil {
		serverConn.Close()
		if isTransientError(err) {
			log.Printf("[go-shark] [WARN] server TLS handshake for %s: %v", sni, err)
			return nil
		}
		return fmt.Errorf("server TLS handshake for %s: %w", sni, err)
	}
	defer tlsServerConn.Close()

	i.relayHTTP(tlsClientConn, tlsServerConn, sni)
	return nil
}

func (i *Interceptor) relayPlain(clientConn net.Conn, br *bufio.Reader, targetAddr string) error {
	serverConn, err := i.dialFunc("tcp", targetAddr)
	if err != nil {
		return nil
	}
	defer serverConn.Close()

	done := make(chan struct{}, 2)
	go func() {
		io.Copy(serverConn, br)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(clientConn, serverConn)
		done <- struct{}{}
	}()
	<-done
	return nil
}

func isTransientError(err error) bool {
	s := err.Error()
	return strings.Contains(s, "connection reset by peer") ||
		strings.Contains(s, "connection refused") ||
		strings.Contains(s, "broken pipe") ||
		strings.Contains(s, "use of closed network connection") ||
		strings.Contains(s, "i/o timeout")
}

func (i *Interceptor) relayHTTP(clientConn, serverConn net.Conn, host string) {
	clientReader := bufio.NewReader(clientConn)
	serverReader := bufio.NewReader(serverConn)

	for {
		clientConn.SetReadDeadline(time.Now().Add(60 * time.Second))

		req, err := http.ReadRequest(clientReader)
		if err != nil {
			if err != io.EOF && !isTransientError(err) {
				log.Printf("[go-shark] read request from client: %v", err)
			}
			return
		}

		start := time.Now()

		var reqBody []byte
		if req.Body != nil && req.Body != http.NoBody {
			reqBody, _ = io.ReadAll(io.LimitReader(req.Body, i.pipeline.MaxBodySize()))
			req.Body.Close()
		}

		outReq, _ := http.NewRequest(req.Method, req.URL.String(), bytes.NewReader(reqBody))
		outReq.Header = req.Header.Clone()
		outReq.Host = req.Host
		outReq.Header.Del("Accept-Encoding")
		outReq.Header.Del("Transfer-Encoding")

		if err := outReq.Write(serverConn); err != nil {
			log.Printf("[go-shark] [WARN] write to server %s: %v", host, err)
			return
		}

		resp, err := http.ReadResponse(serverReader, outReq)
		if err != nil {
			log.Printf("[go-shark] [WARN] read response from server %s: %v", host, err)
			return
		}

		// 101 WebSocket 升级：必须在读取 body 之前处理，
		// 否则 io.ReadAll(resp.Body) 会阻塞/消耗 WebSocket 帧数据
		if isWebSocketUpgrade(req, resp) {
			resp.Body = io.NopCloser(bytes.NewReader(nil))
			resp.ContentLength = 0
			if err := resp.Write(clientConn); err != nil {
				log.Printf("[go-shark] [WARN] write 101 response to client %s: %v", host, err)
				return
			}

			duration := time.Since(start)
			record := capture.BuildRecord(req, reqBody, resp, nil, duration, "https")
			record.Host = host
			record.URL = "https://" + host + req.URL.String()
			record.TLSVersion = tlsVersionString(clientConn)
			record.IsWebSocket = true
			record.Protocol = "wss"
			i.pipeline.Submit(record)

			i.relayWebSocket(clientReader, clientConn, serverReader, serverConn, host, req.URL.String(), record.ID)
			return
		}

		var respBody []byte
		if resp.Body != nil {
			respBody, _ = io.ReadAll(io.LimitReader(resp.Body, i.pipeline.MaxBodySize()))
			resp.Body.Close()
		}

		respBody = decompressResponse(resp, respBody)

		duration := time.Since(start)

		resp.Body = io.NopCloser(bytes.NewReader(respBody))
		resp.ContentLength = int64(len(respBody))
		resp.Header.Del("Transfer-Encoding")
		if err := resp.Write(clientConn); err != nil {
			log.Printf("[go-shark] [WARN] write response to client %s: %v", host, err)
			return
		}

		record := capture.BuildRecord(req, reqBody, resp, respBody, duration, "https")
		record.Host = host
		record.URL = "https://" + host + req.URL.String()
		record.TLSVersion = tlsVersionString(clientConn)

		i.pipeline.Submit(record)
	}
}

func isWebSocketUpgrade(req *http.Request, resp *http.Response) bool {
	return resp.StatusCode == 101 &&
		strings.EqualFold(req.Header.Get("Upgrade"), "websocket") &&
		strings.EqualFold(resp.Header.Get("Upgrade"), "websocket")
}

func (i *Interceptor) relayWebSocket(clientReader *bufio.Reader, clientConn net.Conn, serverReader *bufio.Reader, serverConn net.Conn, host, path, recordID string) {
	done := make(chan struct{}, 2)

	relayFrames := func(dst net.Conn, reader *bufio.Reader, src net.Conn, direction string) {
		defer func() { done <- struct{}{} }()
		for {
			src.SetReadDeadline(time.Now().Add(120 * time.Second))
			payload, opcode, raw, err := readWSFrame(reader)
			if err != nil {
				if !isTransientError(err) && err != io.EOF {
					log.Printf("[go-shark] [WARN] WS %s frame read for %s: %v", direction, host, err)
				}
				return
			}

			if _, werr := dst.Write(raw); werr != nil {
				if !isTransientError(werr) {
					log.Printf("[go-shark] [WARN] WS %s frame write for %s: %v", direction, host, werr)
				}
				return
			}

			isBinary := opcode == 2
			payloadStr := string(payload)
			if isBinary {
				payloadStr = fmt.Sprintf("[二进制数据 %d 字节]", len(payload))
			}

			frame := model.WSFrame{
				Timestamp: time.Now(),
				Direction: direction,
				Opcode:    int(opcode),
				Payload:   payloadStr,
				Size:      len(payload),
				IsBinary:  isBinary,
			}
			i.pipeline.SubmitWSFrame(recordID, frame)
		}
	}

	go relayFrames(serverConn, clientReader, clientConn, "send")
	go relayFrames(clientConn, serverReader, serverConn, "recv")

	<-done
}

// readWSFrame reads a complete WebSocket frame, returns decoded payload, opcode, and raw bytes for forwarding.
func readWSFrame(r *bufio.Reader) (payload []byte, opcode byte, raw []byte, err error) {
	header := make([]byte, 2)
	if _, err = io.ReadFull(r, header); err != nil {
		return nil, 0, nil, err
	}

	opcode = header[0] & 0x0F
	masked := header[1]&0x80 != 0
	length := uint64(header[1] & 0x7F)

	var rawBuf bytes.Buffer
	rawBuf.Write(header)

	switch {
	case length == 126:
		ext := make([]byte, 2)
		if _, err = io.ReadFull(r, ext); err != nil {
			return nil, 0, nil, err
		}
		rawBuf.Write(ext)
		length = uint64(binary.BigEndian.Uint16(ext))
	case length == 127:
		ext := make([]byte, 8)
		if _, err = io.ReadFull(r, ext); err != nil {
			return nil, 0, nil, err
		}
		rawBuf.Write(ext)
		length = binary.BigEndian.Uint64(ext)
	}

	if length > 16*1024*1024 {
		return nil, 0, nil, fmt.Errorf("ws frame too large: %d", length)
	}

	var maskKey []byte
	if masked {
		maskKey = make([]byte, 4)
		if _, err = io.ReadFull(r, maskKey); err != nil {
			return nil, 0, nil, err
		}
		rawBuf.Write(maskKey)
	}

	payloadData := make([]byte, length)
	if length > 0 {
		if _, err = io.ReadFull(r, payloadData); err != nil {
			return nil, 0, nil, err
		}
	}
	rawBuf.Write(payloadData)

	decoded := make([]byte, length)
	copy(decoded, payloadData)
	if masked {
		for idx := range decoded {
			decoded[idx] ^= maskKey[idx%4]
		}
	}

	return decoded, opcode, rawBuf.Bytes(), nil
}

func tlsVersionString(conn net.Conn) string {
	if tc, ok := conn.(*tls.Conn); ok {
		switch tc.ConnectionState().Version {
		case tls.VersionTLS10:
			return "TLS 1.0"
		case tls.VersionTLS11:
			return "TLS 1.1"
		case tls.VersionTLS12:
			return "TLS 1.2"
		case tls.VersionTLS13:
			return "TLS 1.3"
		}
	}
	return ""
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func newBufferedConn(conn net.Conn, br *bufio.Reader) *bufferedConn {
	return &bufferedConn{Conn: conn, br: br}
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.br.Read(b)
}

func decompressResponse(resp *http.Response, body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	enc := strings.ToLower(resp.Header.Get("Content-Encoding"))
	if enc == "" {
		return body
	}

	var reader io.ReadCloser
	var err error

	switch enc {
	case "gzip":
		reader, err = gzip.NewReader(bytes.NewReader(body))
	case "deflate":
		reader = flate.NewReader(bytes.NewReader(body))
	default:
		return body
	}

	if err != nil {
		return body
	}
	defer reader.Close()

	decompressed, err := io.ReadAll(reader)
	if err != nil {
		return body
	}

	resp.Header.Del("Content-Encoding")
	return decompressed
}

package proxy

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/user/go-shark/internal/ca"
	"github.com/user/go-shark/internal/capture"
	"github.com/user/go-shark/internal/mitm"
	"github.com/user/go-shark/internal/web"
)

type Server struct {
	config      Config
	ca          *ca.CA
	interceptor *mitm.Interceptor
	pipeline    *capture.Pipeline
	upstreamURL *url.URL
}

func NewServer(cfg Config, caManager *ca.CA) *Server {
	return &Server{
		config: cfg,
		ca:     caManager,
	}
}

func (s *Server) Run() error {
	pipeline, err := capture.NewPipeline(capture.PipelineConfig{
		OutputFile:  s.config.OutputFile,
		HARFile:     s.config.HARFile,
		MaxBodySize: s.config.MaxBodySize,
		Verbose:     s.config.Verbose,
	})
	if err != nil {
		return fmt.Errorf("init pipeline: %w", err)
	}
	s.pipeline = pipeline
	defer pipeline.Close()

	dialFunc := defaultDialFunc
	if s.config.UpstreamProxy != "" {
		u, err := url.Parse(s.config.UpstreamProxy)
		if err != nil {
			return fmt.Errorf("parse upstream proxy URL: %w", err)
		}
		switch u.Scheme {
		case "http", "https", "socks5":
		default:
			return fmt.Errorf("unsupported upstream proxy scheme %q (use http/https/socks5)", u.Scheme)
		}
		s.upstreamURL = u
		dialFunc = newUpstreamDialFunc(u)
		fmt.Printf("[go-shark] Upstream proxy: %s\n", s.config.UpstreamProxy)
	}

	s.interceptor = mitm.NewInterceptor(s.ca, s.pipeline, s.config.KeyLogFile, dialFunc)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	if s.config.WebPort > 0 {
		webSrv := web.NewServer(s.config.WebPort, s.pipeline)
		go webSrv.Start(ctx)
	}

	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", s.config.Port))
	if err != nil {
		return fmt.Errorf("listen on port %d: %w", s.config.Port, err)
	}

	go func() {
		<-sigCh
		fmt.Println("\n[go-shark] Shutting down...")
		cancel()
		listener.Close()
	}()

	fmt.Printf("[go-shark] Proxy listening on :%d\n", s.config.Port)
	fmt.Printf("[go-shark] Configure your client to use HTTP proxy 127.0.0.1:%d\n", s.config.Port)
	if s.config.OutputFile != "" {
		fmt.Printf("[go-shark] JSON Lines output: %s\n", s.config.OutputFile)
	}
	if s.config.HARFile != "" {
		fmt.Printf("[go-shark] HAR output: %s\n", s.config.HARFile)
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				log.Printf("[go-shark] accept error: %v", err)
				continue
			}
		}
		go s.handleConnection(conn)
	}
}

func (s *Server) handleConnection(conn net.Conn) {
	defer conn.Close()

	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		log.Printf("[go-shark] read request error: %v", err)
		return
	}

	if req.Method == http.MethodConnect {
		s.handleHTTPS(conn, br, req)
	} else {
		s.handleHTTP(conn, req, br)
	}
}

func (s *Server) handleHTTPS(clientConn net.Conn, br *bufio.Reader, req *http.Request) {
	host := req.Host
	if !strings.Contains(host, ":") {
		host = host + ":443"
	}

	_, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if err != nil {
		log.Printf("[go-shark] write CONNECT response error: %v", err)
		return
	}

	hostname := strings.Split(host, ":")[0]
	if err := s.interceptor.Intercept(clientConn, br, hostname, host); err != nil {
		if s.config.Verbose {
			log.Printf("[go-shark] MITM intercept error for %s: %v", hostname, err)
		}
	}
}

func (s *Server) handleHTTP(clientConn net.Conn, req *http.Request, br *bufio.Reader) {
	start := time.Now()

	targetURL := req.URL.String()
	if !req.URL.IsAbs() {
		targetURL = "http://" + req.Host + req.URL.String()
	}

	var bodyBytes []byte
	if req.Body != nil && req.Body != http.NoBody {
		bodyBytes, _ = io.ReadAll(io.LimitReader(req.Body, s.config.MaxBodySize))
		req.Body.Close()
	}

	proxyReq, err := http.NewRequest(req.Method, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		log.Printf("[go-shark] create proxy request error: %v", err)
		writeErrorResponse(clientConn, 502, "Bad Gateway")
		return
	}

	for k, vv := range req.Header {
		for _, v := range vv {
			proxyReq.Header.Add(k, v)
		}
	}
	proxyReq.Header.Del("Proxy-Connection")
	proxyReq.Header.Del("Accept-Encoding")

	transport := &http.Transport{
		DisableKeepAlives: true,
	}
	if s.upstreamURL != nil {
		transport.Proxy = http.ProxyURL(s.upstreamURL)
	}
	resp, err := transport.RoundTrip(proxyReq)
	if err != nil {
		log.Printf("[go-shark] upstream request error: %v", err)
		writeErrorResponse(clientConn, 502, "Bad Gateway")
		return
	}

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, s.config.MaxBodySize))
	resp.Body.Close()

	respBody = decompressHTTPResponse(resp, respBody)

	duration := time.Since(start)

	resp.Body = io.NopCloser(bytes.NewReader(respBody))
	resp.ContentLength = int64(len(respBody))
	resp.Header.Del("Transfer-Encoding")
	if err := resp.Write(clientConn); err != nil {
		log.Printf("[go-shark] write response to client: %v", err)
	}

	record := capture.BuildRecord(req, bodyBytes, resp, respBody, duration, "http")
	s.pipeline.Submit(record)
}

func writeErrorResponse(conn net.Conn, code int, msg string) {
	resp := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, msg, len(msg), msg)
	conn.Write([]byte(resp))
}

func decompressHTTPResponse(resp *http.Response, body []byte) []byte {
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

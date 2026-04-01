package proxy

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const upstreamDialTimeout = 10 * time.Second

func defaultDialFunc(network, addr string) (net.Conn, error) {
	return net.DialTimeout(network, addr, upstreamDialTimeout)
}

func newUpstreamDialFunc(proxyURL *url.URL) func(network, addr string) (net.Conn, error) {
	switch proxyURL.Scheme {
	case "http", "https":
		return newHTTPConnectDialFunc(proxyURL)
	case "socks5":
		return newSOCKS5DialFunc(proxyURL)
	default:
		return func(_, _ string) (net.Conn, error) {
			return nil, fmt.Errorf("unsupported upstream proxy scheme: %s", proxyURL.Scheme)
		}
	}
}

func proxyHostPort(proxyURL *url.URL) string {
	host := proxyURL.Host
	if strings.Contains(host, ":") {
		return host
	}
	switch proxyURL.Scheme {
	case "http":
		return host + ":80"
	case "https":
		return host + ":443"
	case "socks5":
		return host + ":1080"
	default:
		return host
	}
}

// --- HTTP CONNECT tunnel ---

func newHTTPConnectDialFunc(proxyURL *url.URL) func(network, addr string) (net.Conn, error) {
	proxyAddr := proxyHostPort(proxyURL)

	return func(_, addr string) (net.Conn, error) {
		conn, err := net.DialTimeout("tcp", proxyAddr, upstreamDialTimeout)
		if err != nil {
			return nil, fmt.Errorf("dial upstream proxy %s: %w", proxyAddr, err)
		}

		header := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
		if proxyURL.User != nil {
			password, _ := proxyURL.User.Password()
			cred := proxyURL.User.Username() + ":" + password
			header += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(cred)) + "\r\n"
		}
		header += "\r\n"

		if _, err := conn.Write([]byte(header)); err != nil {
			conn.Close()
			return nil, fmt.Errorf("send CONNECT to upstream proxy: %w", err)
		}

		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("upstream proxy CONNECT response: %w", err)
		}
		if resp.StatusCode != 200 {
			conn.Close()
			return nil, fmt.Errorf("upstream proxy CONNECT rejected: %s", resp.Status)
		}

		if br.Buffered() > 0 {
			return &proxyBufferedConn{Conn: conn, br: br}, nil
		}
		return conn, nil
	}
}

type proxyBufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *proxyBufferedConn) Read(b []byte) (int, error) {
	return c.br.Read(b)
}

// --- SOCKS5 ---

func newSOCKS5DialFunc(proxyURL *url.URL) func(network, addr string) (net.Conn, error) {
	proxyAddr := proxyHostPort(proxyURL)

	return func(_, addr string) (net.Conn, error) {
		conn, err := net.DialTimeout("tcp", proxyAddr, upstreamDialTimeout)
		if err != nil {
			return nil, fmt.Errorf("dial SOCKS5 proxy %s: %w", proxyAddr, err)
		}
		if err := socks5Connect(conn, addr, proxyURL.User); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, nil
	}
}

func socks5Connect(conn net.Conn, targetAddr string, user *url.Userinfo) error {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return fmt.Errorf("invalid target address %s: %w", targetAddr, err)
	}
	port, err := net.LookupPort("tcp", portStr)
	if err != nil {
		return fmt.Errorf("invalid port %s: %w", portStr, err)
	}

	hasAuth := user != nil
	if hasAuth {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return fmt.Errorf("SOCKS5 auth negotiation: %w", err)
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return fmt.Errorf("SOCKS5 auth negotiation: %w", err)
		}
	}

	authResp := make([]byte, 2)
	if _, err := io.ReadFull(conn, authResp); err != nil {
		return fmt.Errorf("SOCKS5 auth response: %w", err)
	}
	if authResp[0] != 0x05 {
		return fmt.Errorf("SOCKS5 unexpected version: %d", authResp[0])
	}

	switch authResp[1] {
	case 0x00:
		// no auth required
	case 0x02:
		if !hasAuth {
			return fmt.Errorf("SOCKS5 proxy requires auth but no credentials provided")
		}
		if err := socks5UserPassAuth(conn, user); err != nil {
			return err
		}
	case 0xFF:
		return fmt.Errorf("SOCKS5 no acceptable auth method")
	default:
		return fmt.Errorf("SOCKS5 unsupported auth method: %d", authResp[1])
	}

	buf := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	buf = append(buf, []byte(host)...)
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(port))
	buf = append(buf, portBuf...)

	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("SOCKS5 connect request: %w", err)
	}

	resp := make([]byte, 4)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("SOCKS5 connect response: %w", err)
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("SOCKS5 connect failed (reply=%d)", resp[1])
	}

	switch resp[3] {
	case 0x01:
		io.ReadFull(conn, make([]byte, 4+2))
	case 0x03:
		lenBuf := make([]byte, 1)
		io.ReadFull(conn, lenBuf)
		io.ReadFull(conn, make([]byte, int(lenBuf[0])+2))
	case 0x04:
		io.ReadFull(conn, make([]byte, 16+2))
	}

	return nil
}

func socks5UserPassAuth(conn net.Conn, user *url.Userinfo) error {
	username := user.Username()
	password, _ := user.Password()

	buf := []byte{0x01, byte(len(username))}
	buf = append(buf, []byte(username)...)
	buf = append(buf, byte(len(password)))
	buf = append(buf, []byte(password)...)

	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("SOCKS5 user/pass auth: %w", err)
	}

	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("SOCKS5 auth response: %w", err)
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("SOCKS5 auth rejected (status=%d)", resp[1])
	}
	return nil
}

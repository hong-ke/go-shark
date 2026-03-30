package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type CA struct {
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	certCache sync.Map
	dataDir   string
}

func New(dataDir string) *CA {
	return &CA{dataDir: dataDir}
}

func (c *CA) CertPath() string {
	return filepath.Join(c.dataDir, "ca.crt")
}

func (c *CA) KeyPath() string {
	return filepath.Join(c.dataDir, "ca.key")
}

func (c *CA) Generate() error {
	if err := os.MkdirAll(c.dataDir, 0700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate CA key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("generate serial: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"Go-Shark"},
			CommonName:   "Go-Shark CA",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create CA certificate: %w", err)
	}

	certFile, err := os.Create(c.CertPath())
	if err != nil {
		return fmt.Errorf("create cert file: %w", err)
	}
	defer certFile.Close()
	if err := pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: certDER}); err != nil {
		return fmt.Errorf("encode cert: %w", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}
	keyFile, err := os.OpenFile(c.KeyPath(), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create key file: %w", err)
	}
	defer keyFile.Close()
	if err := pem.Encode(keyFile, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}); err != nil {
		return fmt.Errorf("encode key: %w", err)
	}

	c.caCert = template
	c.caKey = key
	return nil
}

func (c *CA) Load() error {
	certPEM, err := os.ReadFile(c.CertPath())
	if err != nil {
		return fmt.Errorf("read CA cert: %w", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("failed to decode CA cert PEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA cert: %w", err)
	}

	keyPEM, err := os.ReadFile(c.KeyPath())
	if err != nil {
		return fmt.Errorf("read CA key: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return fmt.Errorf("failed to decode CA key PEM")
	}
	caKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA key: %w", err)
	}

	c.caCert = caCert
	c.caKey = caKey
	return nil
}

func (c *CA) LoadOrGenerate() error {
	if _, err := os.Stat(c.CertPath()); err == nil {
		return c.Load()
	}
	fmt.Println("[go-shark] CA certificate not found, generating...")
	if err := c.Generate(); err != nil {
		return err
	}
	fmt.Printf("[go-shark] CA certificate generated at %s\n", c.CertPath())
	fmt.Println("[go-shark] Run 'go-shark ca install' to trust the CA in your system.")
	return nil
}

func (c *CA) GetCertificate(host string) (*tls.Certificate, error) {
	if cert, ok := c.certCache.Load(host); ok {
		return cert.(*tls.Certificate), nil
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		DNSNames:  []string{host},
		NotBefore: time.Now().Add(-1 * time.Hour),
		NotAfter:  time.Now().AddDate(1, 0, 0),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, c.caCert, &key.PublicKey, c.caKey)
	if err != nil {
		return nil, fmt.Errorf("sign certificate for %s: %w", host, err)
	}

	cert := &tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}
	c.certCache.Store(host, cert)
	return cert, nil
}

func (c *CA) ExportCert(outputPath string) error {
	data, err := os.ReadFile(c.CertPath())
	if err != nil {
		return fmt.Errorf("read CA cert: %w", err)
	}
	if err := os.WriteFile(outputPath, data, 0644); err != nil {
		return fmt.Errorf("write exported cert: %w", err)
	}
	return nil
}

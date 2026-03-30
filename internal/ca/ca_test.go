package ca

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateAndLoad(t *testing.T) {
	dir := t.TempDir()
	c := New(dir)

	if err := c.Generate(); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if _, err := os.Stat(c.CertPath()); err != nil {
		t.Fatalf("cert file not created: %v", err)
	}
	if _, err := os.Stat(c.KeyPath()); err != nil {
		t.Fatalf("key file not created: %v", err)
	}

	c2 := New(dir)
	if err := c2.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}

	if c2.caCert == nil || c2.caKey == nil {
		t.Fatal("loaded CA cert/key is nil")
	}
}

func TestGetCertificate(t *testing.T) {
	dir := t.TempDir()
	c := New(dir)
	if err := c.Generate(); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	cert, err := c.GetCertificate("example.com")
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if cert == nil {
		t.Fatal("cert is nil")
	}

	cert2, err := c.GetCertificate("example.com")
	if err != nil {
		t.Fatalf("GetCertificate (cached): %v", err)
	}
	if cert != cert2 {
		t.Fatal("expected cached certificate")
	}

	cert3, err := c.GetCertificate("other.com")
	if err != nil {
		t.Fatalf("GetCertificate (other): %v", err)
	}
	if cert3 == cert {
		t.Fatal("different hosts should get different certs")
	}
}

func TestExportCert(t *testing.T) {
	dir := t.TempDir()
	c := New(dir)
	if err := c.Generate(); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	exportPath := filepath.Join(dir, "exported.crt")
	if err := c.ExportCert(exportPath); err != nil {
		t.Fatalf("ExportCert: %v", err)
	}

	original, _ := os.ReadFile(c.CertPath())
	exported, _ := os.ReadFile(exportPath)
	if string(original) != string(exported) {
		t.Fatal("exported cert differs from original")
	}
}

func TestLoadOrGenerate(t *testing.T) {
	dir := t.TempDir()
	c := New(dir)

	if err := c.LoadOrGenerate(); err != nil {
		t.Fatalf("first LoadOrGenerate: %v", err)
	}

	c2 := New(dir)
	if err := c2.LoadOrGenerate(); err != nil {
		t.Fatalf("second LoadOrGenerate (should load): %v", err)
	}
}

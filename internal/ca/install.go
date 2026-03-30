package ca

import (
	"fmt"
	"os/exec"
	"runtime"
)

func (c *CA) Install() error {
	certPath := c.CertPath()

	switch runtime.GOOS {
	case "darwin":
		cmd := exec.Command("security", "add-trusted-cert", "-d", "-r", "trustRoot",
			"-k", "/Library/Keychains/System.keychain", certPath)
		output, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("install CA on macOS (may need sudo): %s: %w", string(output), err)
		}
		fmt.Println("[go-shark] CA certificate installed to macOS System Keychain.")

	case "linux":
		targets := []struct {
			dir string
			cmd string
		}{
			{"/usr/local/share/ca-certificates/", "update-ca-certificates"},
			{"/etc/pki/ca-trust/source/anchors/", "update-ca-trust"},
		}
		installed := false
		for _, t := range targets {
			cpCmd := exec.Command("cp", certPath, t.dir+"go-shark-ca.crt")
			if out, err := cpCmd.CombinedOutput(); err != nil {
				continue
			} else {
				_ = out
			}
			updateCmd := exec.Command(t.cmd)
			if out, err := updateCmd.CombinedOutput(); err != nil {
				continue
			} else {
				_ = out
			}
			installed = true
			break
		}
		if !installed {
			return fmt.Errorf("failed to install CA on Linux. Try manually:\n  sudo cp %s /usr/local/share/ca-certificates/go-shark-ca.crt\n  sudo update-ca-certificates", certPath)
		}
		fmt.Println("[go-shark] CA certificate installed to system trust store.")

	case "windows":
		cmd := exec.Command("certutil", "-addstore", "Root", certPath)
		output, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("install CA on Windows (may need admin): %s: %w", string(output), err)
		}
		fmt.Println("[go-shark] CA certificate installed to Windows Trusted Root store.")

	default:
		return fmt.Errorf("unsupported OS: %s. Please manually install %s", runtime.GOOS, certPath)
	}

	return nil
}

func (c *CA) Uninstall() error {
	switch runtime.GOOS {
	case "darwin":
		cmd := exec.Command("security", "remove-trusted-cert", "-d", c.CertPath())
		output, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("uninstall CA on macOS: %s: %w", string(output), err)
		}
		fmt.Println("[go-shark] CA certificate removed from macOS System Keychain.")

	case "linux":
		for _, path := range []string{
			"/usr/local/share/ca-certificates/go-shark-ca.crt",
			"/etc/pki/ca-trust/source/anchors/go-shark-ca.crt",
		} {
			exec.Command("rm", "-f", path).Run()
		}
		exec.Command("update-ca-certificates").Run()
		exec.Command("update-ca-trust").Run()
		fmt.Println("[go-shark] CA certificate removed from system trust store.")

	case "windows":
		cmd := exec.Command("certutil", "-delstore", "Root", "Go-Shark CA")
		output, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("uninstall CA on Windows: %s: %w", string(output), err)
		}
		fmt.Println("[go-shark] CA certificate removed from Windows Trusted Root store.")

	default:
		return fmt.Errorf("unsupported OS: %s", runtime.GOOS)
	}
	return nil
}

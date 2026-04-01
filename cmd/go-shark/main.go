package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/user/go-shark/internal/ca"
	"github.com/user/go-shark/internal/proxy"
)

var defaultDataDir = defaultDataDirPath()

func defaultDataDirPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".go-shark"
	}
	return home + "/.go-shark"
}

func main() {
	rootCmd := &cobra.Command{
		Use:   "go-shark",
		Short: "HTTP/HTTPS MITM capture & analysis tool",
	}

	rootCmd.AddCommand(newStartCmd())
	rootCmd.AddCommand(newCACmd())

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func newStartCmd() *cobra.Command {
	var cfg proxy.Config

	cmd := &cobra.Command{
		Use:   "start",
		Short: "Start the MITM proxy and capture traffic",
		RunE: func(cmd *cobra.Command, args []string) error {
			if cfg.DataDir == "" {
				cfg.DataDir = defaultDataDir
			}
			caManager := ca.New(cfg.DataDir)
			if err := caManager.LoadOrGenerate(); err != nil {
				return fmt.Errorf("CA init: %w", err)
			}
			srv := proxy.NewServer(cfg, caManager)
			return srv.Run()
		},
	}

	cmd.Flags().IntVarP(&cfg.Port, "port", "p", 18080, "Proxy listen port")
	cmd.Flags().StringVarP(&cfg.OutputFile, "output", "o", "", "JSON Lines output file path")
	cmd.Flags().StringVar(&cfg.HARFile, "har", "", "HAR output file path")
	cmd.Flags().StringVar(&cfg.KeyLogFile, "keylog", "", "TLS Key Log file path")
	cmd.Flags().BoolVarP(&cfg.Verbose, "verbose", "v", false, "Verbose output mode")
	cmd.Flags().Int64Var(&cfg.MaxBodySize, "max-body", 10*1024*1024, "Max body size to record (bytes)")
	cmd.Flags().StringVar(&cfg.DataDir, "data-dir", defaultDataDir, "Data directory for CA certs and config")
	cmd.Flags().IntVar(&cfg.WebPort, "web-port", 19090, "Web UI port")
	cmd.Flags().StringVar(&cfg.UpstreamProxy, "upstream-proxy", "", "Upstream proxy URL (http://host:port or socks5://host:port)")

	return cmd
}

func newCACmd() *cobra.Command {
	var dataDir string

	caCmd := &cobra.Command{
		Use:   "ca",
		Short: "Manage CA certificate for HTTPS decryption",
	}

	caCmd.PersistentFlags().StringVar(&dataDir, "data-dir", defaultDataDir, "Data directory for CA certs")

	caCmd.AddCommand(&cobra.Command{
		Use:   "generate",
		Short: "Generate a new CA certificate",
		RunE: func(cmd *cobra.Command, args []string) error {
			caManager := ca.New(dataDir)
			if err := caManager.Generate(); err != nil {
				return err
			}
			fmt.Printf("CA certificate generated at %s\n", caManager.CertPath())
			return nil
		},
	})

	caCmd.AddCommand(&cobra.Command{
		Use:   "install",
		Short: "Install CA certificate to system trust store",
		RunE: func(cmd *cobra.Command, args []string) error {
			caManager := ca.New(dataDir)
			if err := caManager.Load(); err != nil {
				return fmt.Errorf("load CA: %w (run 'go-shark ca generate' first)", err)
			}
			return caManager.Install()
		},
	})

	caCmd.AddCommand(&cobra.Command{
		Use:   "uninstall",
		Short: "Remove CA certificate from system trust store",
		RunE: func(cmd *cobra.Command, args []string) error {
			caManager := ca.New(dataDir)
			return caManager.Uninstall()
		},
	})

	var exportOutput string
	exportCmd := &cobra.Command{
		Use:   "export",
		Short: "Export CA certificate to a file",
		RunE: func(cmd *cobra.Command, args []string) error {
			caManager := ca.New(dataDir)
			if err := caManager.ExportCert(exportOutput); err != nil {
				return err
			}
			fmt.Printf("CA certificate exported to %s\n", exportOutput)
			return nil
		},
	}
	exportCmd.Flags().StringVarP(&exportOutput, "output", "o", "go-shark-ca.crt", "Output file path")
	caCmd.AddCommand(exportCmd)

	return caCmd
}

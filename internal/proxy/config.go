package proxy

type Config struct {
	Port          int
	OutputFile    string
	HARFile       string
	KeyLogFile    string
	Verbose       bool
	MaxBodySize   int64
	DataDir       string
	WebPort       int
	UpstreamProxy string // http://host:port or socks5://host:port
}

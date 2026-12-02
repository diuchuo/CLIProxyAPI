// cli-proxy-bridge exposes one TURN or SSTP node as an authenticated loopback SOCKS5 proxy.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/MoeForge/moego/json"
)

type config struct {
	Scheme     string `json:"scheme"`
	Server     string `json:"server"`
	Port       int    `json:"server_port"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	ServerName string `json:"tls_server_name"`
	CAFile     string `json:"ca_file"`
	Insecure   bool   `json:"insecure"`
	Realm      string `json:"realm"`
	MTU        int    `json:"mtu"`
	SOCKSKey   string `json:"socks_key"`
}

type dialFunc func(context.Context, string) (net.Conn, error)

type protocolError struct {
	code  string
	cause error
}

// Peer-supplied error text can contain credentials. Expose only the local code.
func (e protocolError) Error() string { return e.code }
func (e protocolError) Unwrap() error { return e.cause }

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("cli-proxy-bridge 1 (TURN RFC 6062, SSTP MS-CHAPv2)")
		return
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if errRun := run(ctx, os.Stdin, os.Stdout); errRun != nil {
		fmt.Fprintln(os.Stdout, "error", errRun)
		os.Exit(1)
	}
}

func run(ctx context.Context, input io.Reader, output io.Writer) error {
	reader := bufio.NewReaderSize(input, 65536)
	data, errRead := reader.ReadSlice('\n')
	var cfg config
	if errRead != nil || json.Unmarshal(data, &cfg) != nil ||
		cfg.Server == "" || cfg.Port < 1 || cfg.Port > 65535 ||
		len(cfg.SOCKSKey) < 20 || len(cfg.SOCKSKey) > 255 {
		return errors.New("invalid_config")
	}
	switch cfg.Scheme {
	case "turn", "turns":
	case "sstp":
		if cfg.Username == "" || cfg.Password == "" || cfg.MTU < 576 || cfg.MTU > 1400 {
			return errors.New("invalid_config")
		}
	default:
		return errors.New("unsupported_protocol")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		// The parent holds the pipe open for the entire bridge lifetime.
		_, _ = io.Copy(io.Discard, reader)
		cancel()
	}()

	listener, errListen := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if errListen != nil {
		return errors.New("listen_failed")
	}
	defer listener.Close()

	var dial dialFunc
	switch cfg.Scheme {
	case "turn", "turns":
		tlsConfig, errTLS := cfg.tlsConfig()
		if errTLS != nil {
			return errTLS
		}
		mode, errProbe := detectTURNMode(ctx, cfg, tlsConfig)
		if errProbe != nil {
			code := dialFailureCode(errProbe)
			if code == "" {
				code = "turn_probe_interrupted"
			}
			return errors.New(code)
		}
		if mode == "pion" && (cfg.Username == "" || cfg.Password == "") {
			return errors.New("turn_authentication_required")
		}
		dial = func(dialCtx context.Context, target string) (net.Conn, error) {
			return dialResolved(dialCtx, target, false, func(targetCtx context.Context, addr *net.TCPAddr) (net.Conn, error) {
				if mode == "anonymous" {
					return cfg.dialTURNAnonymous(targetCtx, addr, tlsConfig)
				}
				return cfg.dialTURN(targetCtx, addr, tlsConfig)
			})
		}
	case "sstp":
		var closeTunnel func()
		var errSSTP error
		dial, closeTunnel, errSSTP = cfg.startSSTP(ctx, cancel)
		if errSSTP != nil {
			return errSSTP
		}
		defer closeTunnel()
	}

	if _, errWrite := fmt.Fprintln(output, "ready-v1", listener.Addr().(*net.TCPAddr).Port); errWrite != nil {
		return errors.New("ready_write_failed")
	}
	return serveSOCKS(ctx, listener, cfg.SOCKSKey, dial)
}

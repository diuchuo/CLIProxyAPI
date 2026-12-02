package proxyutil

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"golang.org/x/net/proxy"
)

const (
	tunnelBridgeName           = "cli-proxy-bridge"
	tunnelBridgeStartupTimeout = 40 * time.Second
	tunnelBridgeIdleTimeout    = 5 * time.Minute
	maxTunnelBridges           = 64
)

type tunnelDialer struct {
	config tunnelConfig
}

func (d tunnelDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d tunnelDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if errContext := ctx.Err(); errContext != nil {
		return nil, errContext
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("%s proxy only supports TCP", d.config.Scheme)
	}

	bridge, errAcquire := tunnelBridges.acquire(d.config)
	if errAcquire != nil {
		return nil, errAcquire
	}
	select {
	case <-ctx.Done():
		tunnelBridges.release(d.config, bridge)
		return nil, ctx.Err()
	case <-bridge.ready:
	}

	if bridge.err != nil {
		tunnelBridges.release(d.config, bridge)
		return nil, bridge.err
	}
	conn, errDial := bridge.dialer.DialContext(ctx, "tcp", address)
	if errDial != nil {
		tunnelBridges.release(d.config, bridge)
		return nil, fmt.Errorf("%s proxy TCP connection failed: %w", d.config.Scheme, errDial)
	}

	return &tunnelConn{Conn: conn, release: func() { tunnelBridges.release(d.config, bridge) }}, nil
}

type tunnelConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *tunnelConn) Close() error {
	errClose := c.Conn.Close()
	c.once.Do(c.release)
	return errClose
}

type tunnelBridge struct {
	ready  chan struct{}
	dialer proxy.ContextDialer // Published by closing ready.
	err    error

	// Protected by the pool mutex.
	refs int
	idle *time.Timer
	stop context.CancelFunc
}

type tunnelBridgePool struct {
	mu      sync.Mutex
	entries map[tunnelConfig]*tunnelBridge
}

var tunnelBridges = tunnelBridgePool{entries: make(map[tunnelConfig]*tunnelBridge)}

func (p *tunnelBridgePool) acquire(config tunnelConfig) (*tunnelBridge, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	bridge := p.entries[config]
	if bridge == nil {
		if len(p.entries) >= maxTunnelBridges {
			// A configuration change can claim the slot of an unused helper.
			for idleConfig, idleBridge := range p.entries {
				if idleBridge.refs == 0 {
					idleBridge.idle.Stop()
					delete(p.entries, idleConfig)
					idleBridge.stop()
					break
				}
			}
			if len(p.entries) >= maxTunnelBridges {
				return nil, errors.New("too many active TURN/SSTP proxy bridges")
			}
		}
		ctx, stop := context.WithCancel(context.Background())
		bridge = &tunnelBridge{ready: make(chan struct{}), stop: stop}
		p.entries[config] = bridge
		go p.run(ctx, config, bridge)
	}
	if bridge.idle != nil {
		bridge.idle.Stop()
		bridge.idle = nil
	}
	bridge.refs++
	return bridge, nil
}

func (p *tunnelBridgePool) release(config tunnelConfig, bridge *tunnelBridge) {
	p.mu.Lock()
	defer p.mu.Unlock()
	bridge.refs--
	if bridge.refs != 0 || p.entries[config] != bridge {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(tunnelBridgeIdleTimeout, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.entries[config] == bridge && bridge.idle == timer {
			delete(p.entries, config)
			bridge.stop()
		}
	})
	bridge.idle = timer
}

func (p *tunnelBridgePool) run(ctx context.Context, config tunnelConfig, bridge *tunnelBridge) {
	defer bridge.stop()
	dialer, cmd, input, errStart := startTunnelBridge(ctx, bridge.stop, config)
	if errStart == nil {
		bridge.dialer = dialer
		close(bridge.ready)
		_ = cmd.Wait()
		_ = input.Close()
	}

	p.mu.Lock()
	if p.entries[config] == bridge {
		delete(p.entries, config)
	}
	if bridge.idle != nil {
		bridge.idle.Stop()
	}
	p.mu.Unlock()
	if errStart != nil {
		bridge.err = errStart
		close(bridge.ready)
	}
}

func tunnelBridgePath() (string, error) {
	if configured := os.Getenv("CLIPROXY_PROXY_BRIDGE"); configured != "" {
		return exec.LookPath(configured)
	}
	if executable, errExecutable := os.Executable(); errExecutable == nil {
		name := tunnelBridgeName
		if strings.HasSuffix(strings.ToLower(executable), ".exe") {
			name += ".exe"
		}
		if sibling, errSibling := exec.LookPath(filepath.Join(filepath.Dir(executable), name)); errSibling == nil {
			return sibling, nil
		}
	}
	return exec.LookPath(tunnelBridgeName)
}

func startTunnelBridge(ctx context.Context, stop context.CancelFunc, config tunnelConfig) (proxy.ContextDialer, *exec.Cmd, *os.File, error) {
	path, errPath := tunnelBridgePath()
	if errPath != nil {
		return nil, nil, nil, errors.New("cli-proxy-bridge is unavailable: install it or set CLIPROXY_PROXY_BRIDGE")
	}
	inputReader, inputWriter, errInput := os.Pipe()
	if errInput != nil {
		return nil, nil, nil, fmt.Errorf("create proxy bridge input: %w", errInput)
	}
	defer inputReader.Close()
	started := false
	defer func() {
		if !started {
			_ = inputWriter.Close()
		}
	}()

	outputReader, outputWriter, errOutput := os.Pipe()
	if errOutput != nil {
		return nil, nil, nil, fmt.Errorf("create proxy bridge output: %w", errOutput)
	}
	defer outputReader.Close()
	defer outputWriter.Close()

	cmd := exec.CommandContext(ctx, path)
	cmd.Stdin = inputReader
	cmd.Stdout = outputWriter
	if errStart := cmd.Start(); errStart != nil {
		return nil, nil, nil, fmt.Errorf("start cli-proxy-bridge: %w", errStart)
	}
	_ = inputReader.Close()
	_ = outputWriter.Close()
	defer func() {
		if !started {
			stop()
			_ = cmd.Wait()
		}
	}()

	timer := time.AfterFunc(tunnelBridgeStartupTimeout, stop)
	defer timer.Stop()
	config.SOCKSKey = rand.Text()
	data, errEncode := json.Marshal(config)
	if errEncode != nil || len(data) >= 65536 {
		return nil, nil, nil, errors.New("invalid or oversized proxy bridge configuration")
	}
	if _, errWrite := inputWriter.Write(append(data, '\n')); errWrite != nil {
		return nil, nil, nil, errors.New("could not send configuration to cli-proxy-bridge")
	}
	response, errRead := bufio.NewReaderSize(outputReader, 128).ReadSlice('\n')
	if !timer.Stop() {
		return nil, nil, nil, fmt.Errorf("%s proxy bridge startup timed out", config.Scheme)
	}
	if errRead != nil {
		return nil, nil, nil, fmt.Errorf("%s proxy bridge exited before it was ready", config.Scheme)
	}
	status, value, _ := strings.Cut(strings.TrimSuffix(string(response), "\n"), " ")
	if status == "error" {
		if value != "" && strings.Trim(value, "abcdefghijklmnopqrstuvwxyz0123456789_") == "" {
			return nil, nil, nil, fmt.Errorf("%s proxy bridge startup failed (%s)", config.Scheme, value)
		}
	}
	port, errPort := strconv.Atoi(value)
	if status != "ready-v1" || errPort != nil || port < 1 || port > 65535 {
		return nil, nil, nil, errors.New("invalid startup response from cli-proxy-bridge")
	}

	endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	auth := &proxy.Auth{User: "cliproxy", Password: config.SOCKSKey}
	dialer, errSOCKS := proxy.SOCKS5("tcp", endpoint, auth, socksForwardDialer())
	if errSOCKS != nil {
		return nil, nil, nil, fmt.Errorf("create proxy bridge dialer: %w", errSOCKS)
	}
	started = true
	return dialer.(proxy.ContextDialer), cmd, inputWriter, nil
}

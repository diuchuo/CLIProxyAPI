package proxyutil

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// IsTunnelProxyURL identifies an explicit tunnel even when the rest of the URL
// is malformed. Callers must never treat one of these as an inherited proxy.
func IsTunnelProxyURL(raw string) bool {
	scheme, _, found := strings.Cut(strings.TrimSpace(raw), ":")
	return found && IsTunnelProxyScheme(strings.ToLower(strings.TrimSpace(scheme)))
}

type rejectedTunnelDialer struct {
	err error
}

// RejectInvalidTunnel supplies a dialer that returns the validation error for
// explicit tunnels. It returns nil when the caller's legacy fallback applies.
func RejectInvalidTunnel(raw string, err error) *rejectedTunnelDialer {
	if err == nil || !IsTunnelProxyURL(raw) {
		return nil
	}
	return &rejectedTunnelDialer{err: fmt.Errorf("invalid tunnel proxy configuration: %w", err)}
}

func (d *rejectedTunnelDialer) Dial(string, string) (net.Conn, error) {
	return nil, d.err
}

func (d *rejectedTunnelDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, d.err
}

// RejectInvalidTunnelTransport preserves an explicit tunnel failure for callers
// that return an HTTP client and have no separate error return.
func RejectInvalidTunnelTransport(raw string, err error) *http.Transport {
	dialer := RejectInvalidTunnel(raw, err)
	if dialer == nil {
		return nil
	}
	return &http.Transport{DialContext: dialer.DialContext}
}

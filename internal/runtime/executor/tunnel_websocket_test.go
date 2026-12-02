package executor

import (
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestTunnelProxyInvalidCodexWebsocketConfigurationFailsClosed(t *testing.T) {
	cfg := &config.Config{}
	cfg.ProxyURL = "turn://relay.example?transport=udp"
	dialer := newProxyAwareWebsocketDialer(t.Context(), cfg, nil)
	if dialer.Proxy != nil || dialer.NetDialContext == nil {
		t.Fatal("invalid tunnel retained the default WebSocket route")
	}
	if _, errDial := dialer.NetDialContext(t.Context(), "tcp", "origin.invalid:443"); errDial == nil ||
		!strings.Contains(errDial.Error(), "invalid tunnel proxy configuration") {
		t.Fatalf("dial returned %v, want the tunnel configuration error", errDial)
	}
}

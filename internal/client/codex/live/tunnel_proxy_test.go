package live

import (
	"strings"
	"testing"
)

func TestTunnelProxyInvalidSidebandConfigurationFailsClosed(t *testing.T) {
	dialer := newSidebandDialer("sstp://vpn.example")
	if dialer.Proxy != nil || dialer.NetDialContext == nil {
		t.Fatal("invalid tunnel retained the default WebSocket route")
	}
	if _, errDial := dialer.NetDialContext(t.Context(), "tcp", "origin.invalid:443"); errDial == nil ||
		!strings.Contains(errDial.Error(), "invalid tunnel proxy configuration") {
		t.Fatalf("dial returned %v, want the tunnel configuration error", errDial)
	}
}

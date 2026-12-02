package auth

import "testing"

func TestTunnelProxyInfoUsesOnlyScheme(t *testing.T) {
	for _, raw := range []string{
		"turn://fixture-user:fixture-password@relay.example",
		"turn:relay.example?username=fixture-user&password=fixture-password&realm=service://relay",
	} {
		if got := (&Auth{ProxyURL: raw}).ProxyInfo(); got != "via turn proxy" {
			t.Errorf("unexpected proxy log description %q", got)
		}
	}
}

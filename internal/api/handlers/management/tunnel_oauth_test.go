package management

import "testing"

func TestTunnelProxyOAuthSessionOptions(t *testing.T) {
	for _, test := range []struct {
		raw       string
		wantError bool
	}{
		{"turns://proxy.example", false},
		{"sstp://user:pass@proxy.example", false},
		{"turns://proxy.example?sni=proxy.example", false},
		{"sstp://user:pass@proxy.example?mtu=1280", false},
		{"turn:proxy.example?transport=tcp&username=user&password=pass", false},
		{"turn:proxy.example?transport=udp", true},
		{"turns://proxy.example?ca=%2Foperator%2Froots.pem", true},
		{"https://proxy.example?unused=x", true},
	} {
		_, err := validateOAuthSessionProxyURL(test.raw)
		if (err != nil) != test.wantError {
			t.Errorf("validate %q = %v", test.raw, err)
		}
	}
}

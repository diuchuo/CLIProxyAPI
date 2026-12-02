package proxyutil

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/transport/v4/stdnet"
	"github.com/pion/turn/v5"
)

func TestTunnelProxyURLs(t *testing.T) {
	for _, test := range []struct {
		raw      string
		want     tunnelConfig
		override bool
	}{
		{
			"turn://relay.example",
			tunnelConfig{Scheme: "turn", Server: "relay.example", Port: 3478},
			true,
		},
		{
			"turn:relay.example:3479?transport=tcp&username=user&password=p%40ss",
			tunnelConfig{Scheme: "turn", Server: "relay.example", Port: 3479, Username: "user", Password: "p@ss"},
			true,
		},
		{
			"turns://u:p@[::1]?sni=relay.example&realm=example",
			tunnelConfig{Scheme: "turns", Server: "::1", Port: 5349, Username: "u", Password: "p", ServerName: "relay.example", Realm: "example"},
			true,
		},
		{
			"sstp://u:p@vpn.example?ca=%2Ftrusted%2Froots.pem&mtu=1280",
			tunnelConfig{Scheme: "sstp", Server: "vpn.example", Port: 443, Username: "u", Password: "p", ServerName: "vpn.example", CAFile: "/trusted/roots.pem", MTU: 1280},
			false,
		},
	} {
		setting, errParse := Parse(test.raw)
		if errParse != nil || setting.Mode != ModeProxy {
			t.Fatalf("Parse(%q) = %v, %v", test.raw, setting.Mode, errParse)
		}
		config, errConfig := parseTunnelConfig(setting.URL)
		if errConfig != nil || config != test.want {
			t.Fatalf("parseTunnelConfig(%q) = %+v, %v", test.raw, config, errConfig)
		}
		if ValidRequestProxy(test.raw) != test.override {
			t.Fatalf("unexpected request override validation for %q", test.raw)
		}
	}

	for _, raw := range []string{
		"turn:",
		"turn://relay.example:0",
		"turn://relay.example:",
		"turn://relay.example?transport=udp",
		"turn://relay.example?username=u",
		"turn://relay.example?sni=invalid",
		"turns://relay.example?realm=x&realm=y",
		"turns://u:p@relay.example?password=other",
		"sstp://vpn.example",
		"sstp://u:p@vpn.example?mtu=1401",
	} {
		if setting, errParse := Parse(raw); errParse == nil || setting.Mode != ModeInvalid {
			t.Errorf("Parse(%q) = %v, %v", raw, setting.Mode, errParse)
		}
	}

	if redacted := Redact("turns:relay.example?username=user&password=p%40ss#label"); redacted != "turns://relay.example" {
		t.Errorf("unexpected redaction %q", redacted)
	}
}

func TestTunnelProxyUnavailableFailsClosed(t *testing.T) {
	t.Setenv("CLIPROXY_PROXY_BRIDGE", filepath.Join(t.TempDir(), "missing"))
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("request reached target without a proxy")
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer target.Close()

	for _, raw := range []string{"turn://relay.example", "turns://relay.example", "sstp://u:p@vpn.example"} {
		transport, mode, errBuild := BuildHTTPTransport(raw)
		if errBuild != nil || mode != ModeProxy {
			t.Fatalf("BuildHTTPTransport(%q) = %v, %v", raw, mode, errBuild)
		}
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		response, errGet := client.Get(target.URL)
		if response != nil {
			_ = response.Body.Close()
		}
		if errGet == nil || !strings.Contains(errGet.Error(), "cli-proxy-bridge is unavailable") {
			t.Fatalf("expected a missing bridge error, got %v", errGet)
		}
	}
}

func TestTunnelProxyHTTPThroughTURNBridge(t *testing.T) {
	binary := os.Getenv("CLIPROXY_PROXY_BRIDGE_TEST")
	if binary == "" {
		t.Skip("set CLIPROXY_PROXY_BRIDGE_TEST to a built cli-proxy-bridge")
	}
	t.Setenv("CLIPROXY_PROXY_BRIDGE", binary)

	listener, errListen := net.Listen("tcp4", "127.0.0.1:0")
	if errListen != nil {
		t.Fatal(errListen)
	}
	defer listener.Close()
	authenticated := make(chan struct{}, 1)
	logger := logging.NewDefaultLoggerFactory()
	logger.DefaultLogLevel = logging.LogLevelDisabled
	server, errServer := turn.NewServer(turn.ServerConfig{
		Realm:         "fixture",
		LoggerFactory: logger,
		AuthHandler: func(request *turn.RequestAttributes) (string, []byte, bool) {
			select {
			case authenticated <- struct{}{}:
			default:
			}
			return request.Username, turn.GenerateAuthKey("user", "fixture", "pass"), request.Username == "user"
		},
		ListenerConfigs: []turn.ListenerConfig{{
			Listener: listener,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.IPv4(127, 0, 0, 1),
				Address:      "127.0.0.1",
				Net:          &stdnet.Net{},
			},
		}},
	})
	if errServer != nil {
		t.Fatal(errServer)
	}
	defer server.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "through TURN")
	}))
	defer target.Close()
	raw := "turn://user:pass@" + listener.Addr().String()
	transport, mode, errBuild := BuildHTTPTransport(raw)
	if errBuild != nil || mode != ModeProxy {
		t.Fatalf("BuildHTTPTransport = %v, %v", mode, errBuild)
	}
	defer transport.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	request, errRequest := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil)
	if errRequest != nil {
		t.Fatal(errRequest)
	}
	response, errGet := (&http.Client{Transport: transport}).Do(request)
	if errGet != nil {
		t.Fatal(errGet)
	}
	defer response.Body.Close()
	body, errBody := io.ReadAll(response.Body)
	if errBody != nil || string(body) != "through TURN" {
		t.Fatalf("received %q, %v", body, errBody)
	}
	select {
	case <-authenticated:
	default:
		t.Fatal("request did not authenticate with the TURN server")
	}
}

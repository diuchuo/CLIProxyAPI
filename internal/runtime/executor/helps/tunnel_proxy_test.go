package helps

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/transport/v4/stdnet"
	"github.com/pion/turn/v5"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"golang.org/x/net/proxy"
)

func TestTunnelProxyRejectsInvalidConfiguredURL(t *testing.T) {
	cfg := &config.Config{}
	cfg.ProxyURL = "sstp://vpn.example"
	req, errRequest := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://origin.invalid", nil)
	if errRequest != nil {
		t.Fatal(errRequest)
	}
	ctx := context.WithValue(t.Context(), "cliproxy.roundtripper", &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			t.Error("invalid tunnel used a fallback dialer")
			return nil, errors.New("fallback dial")
		},
	})
	client := NewProxyAwareHTTPClient(ctx, cfg, nil, 0)
	resp, errRequest := client.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if errRequest == nil || !strings.Contains(errRequest.Error(), "invalid tunnel proxy configuration") {
		t.Fatalf("got %v, want the tunnel configuration error", errRequest)
	}

	for _, dialer := range []proxy.Dialer{
		newUtlsRoundTripper(cfg.ProxyURL).dialer,
		claudeCodeDialer(cfg.ProxyURL),
	} {
		if _, errDial := dialer.Dial("tcp", "origin.invalid:80"); errDial == nil ||
			!strings.Contains(errDial.Error(), "invalid tunnel proxy configuration") {
			t.Fatalf("uTLS dial returned %v, want the tunnel configuration error", errDial)
		}
	}
}

func TestTunnelProxyUnpooledRequestsReleaseSlots(t *testing.T) {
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
	logger := logging.NewDefaultLoggerFactory()
	logger.DefaultLogLevel = logging.LogLevelDisabled
	server, errServer := turn.NewServer(turn.ServerConfig{
		Realm:         "fixture",
		LoggerFactory: logger,
		AuthHandler: func(request *turn.RequestAttributes) (string, []byte, bool) {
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

	cfg := &config.Config{}
	cfg.ProxyURL = raw
	for i := 1; i <= 150; i++ {
		client := NewProxyAwareHTTPClient(t.Context(), cfg, nil, 5*time.Second)
		resp, errGet := client.Get(target.URL)
		if errGet != nil {
			t.Fatalf("request %d failed: %v", i, errGet)
		}
		_, errRead := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if errRead != nil {
			t.Fatalf("read request %d body: %v", i, errRead)
		}
	}
}

func TestTunnelProxyUnpooledDialFollowsExecutionCancellation(t *testing.T) {
	owner, cancel := context.WithCancel(t.Context())
	defer cancel()

	started := make(chan struct{})
	done := make(chan error, 1)
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			close(started)
			<-ctx.Done()
			done <- ctx.Err()
			return nil, ctx.Err()
		},
	}
	scopeTunnelDial(transport, owner)
	req, errRequest := http.NewRequestWithContext(owner, http.MethodGet, "http://origin.invalid", nil)
	if errRequest != nil {
		t.Fatal(errRequest)
	}
	requestDone := make(chan error, 1)
	go func() {
		_, errRoundTrip := transport.RoundTrip(req)
		requestDone <- errRoundTrip
	}()
	<-started
	cancel()
	if errRoundTrip := <-requestDone; !errors.Is(errRoundTrip, context.Canceled) {
		t.Fatalf("request returned %v, want cancellation", errRoundTrip)
	}
	select {
	case errDial := <-done:
		if !errors.Is(errDial, context.Canceled) {
			t.Fatalf("dial returned %v, want cancellation", errDial)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled request left its one-off dial running")
	}
}

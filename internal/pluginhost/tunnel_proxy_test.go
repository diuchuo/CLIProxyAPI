package pluginhost

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestTunnelProxyWireProfilesPreserveRequestOverride(t *testing.T) {
	t.Setenv("CLIPROXY_PROXY_BRIDGE", filepath.Join(t.TempDir(), "missing"))
	pluginClient := &hostHTTPClient{requestProxyURL: "turn://relay.invalid"}
	cfg := &config.Config{}
	cfg.ProxyURL = "sstp://invalid-global.example"

	for _, profile := range []*pluginapi.HTTPWireProfile{
		{HTTP1Only: true},
		{HeaderProfile: []string{"X-Test"}},
	} {
		ctx := context.WithValue(t.Context(), "cliproxy.roundtripper", &http.Transport{
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				t.Error("selected tunnel was bypassed by the caller's TLS dialer")
				return nil, errors.New("caller dialer invoked")
			},
		})
		req, errRequest := http.NewRequestWithContext(ctx, http.MethodGet, "https://origin.invalid", nil)
		if errRequest != nil {
			t.Fatal(errRequest)
		}
		client, cleanup, errBuild := pluginClient.newHTTPClientForRequest(ctx, cfg, pluginapi.HTTPRequest{WireProfile: profile}, req)
		if errBuild != nil {
			t.Fatal(errBuild)
		}
		if cleanup != nil {
			t.Cleanup(cleanup)
		}
		response, errDo := client.Do(req)
		if response != nil {
			response.Body.Close()
		}
		if errDo == nil || !strings.Contains(errDo.Error(), "cli-proxy-bridge is unavailable") {
			t.Fatalf("got %v, want the selected tunnel's startup error", errDo)
		}
	}
}

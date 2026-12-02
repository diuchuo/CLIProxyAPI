package proxyutil

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/transport/v4/stdnet"
	"github.com/pion/turn/v5"
	"golang.org/x/net/proxy"
)

func newTunnelTestCertificate(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	cert := newTestCertificate(t)
	path := filepath.Join(t.TempDir(), "ca.pem")
	if errWrite := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Certificate[0],
	}), 0600); errWrite != nil {
		t.Fatal(errWrite)
	}
	return cert, path
}

func TestTunnelProxyTURNSSamePathCARotation(t *testing.T) {
	binary := os.Getenv("CLIPROXY_PROXY_BRIDGE_TEST")
	if binary == "" {
		t.Skip("set CLIPROXY_PROXY_BRIDGE_TEST to a built cli-proxy-bridge")
	}
	t.Setenv("CLIPROXY_PROXY_BRIDGE", binary)
	first, ca := newTunnelTestCertificate(t)
	second, replacement := newTunnelTestCertificate(t)
	var current atomic.Pointer[tls.Certificate]
	current.Store(&first)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	logger := logging.NewDefaultLoggerFactory()
	logger.DefaultLogLevel = logging.LogLevelDisabled
	server, err := turn.NewServer(turn.ServerConfig{
		Realm:         "fixture",
		LoggerFactory: logger,
		AuthHandler: func(request *turn.RequestAttributes) (string, []byte, bool) {
			return request.Username, turn.GenerateAuthKey("user", "fixture", "pass"), request.Username == "user"
		},
		ListenerConfigs: []turn.ListenerConfig{{
			Listener: tls.NewListener(listener, &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) { return current.Load(), nil },
			}),
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.IPv4(127, 0, 0, 1),
				Address:      "127.0.0.1",
				Net:          &stdnet.Net{},
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	query := url.Values{"ca": {ca}}
	u := &url.URL{
		Scheme:   "turns",
		Host:     listener.Addr().String(),
		User:     url.UserPassword("user", "pass"),
		RawQuery: query.Encode(),
	}
	dial := func() (net.Conn, error) {
		dialer, _, err := BuildDialer(u.String())
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		return dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", target.Listener.Addr().String())
	}
	conn, err := dial()
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	defer conn.Close()
	newCA, err := os.ReadFile(replacement)
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(filepath.Dir(ca), "replacement.pem")
	if err := os.WriteFile(tmp, newCA, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, ca); err != nil {
		t.Fatal(err)
	}
	current.Store(&second)

	rotated, errDial := dial()
	if errDial != nil {
		t.Fatalf("dial with replacement CA at the same path: %v", errDial)
	}
	rotated.Close()
}

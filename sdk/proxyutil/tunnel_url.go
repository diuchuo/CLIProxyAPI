package proxyutil

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// tunnelConfig is the startup message sent to the separate proxy bridge.
type tunnelConfig struct {
	Scheme     string `json:"scheme"`
	Server     string `json:"server"`
	Port       int    `json:"server_port"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	ServerName string `json:"tls_server_name"`
	CAFile     string `json:"ca_file"`
	Insecure   bool   `json:"insecure"`
	Realm      string `json:"realm"`
	MTU        int    `json:"mtu"`
	SOCKSKey   string `json:"socks_key"`
}

// IsTunnelProxyScheme reports whether the proxy uses the TURN/SSTP bridge.
func IsTunnelProxyScheme(scheme string) bool {
	switch scheme {
	case "turn", "turns", "sstp":
		return true
	default:
		return false
	}
}

func parseProxyURL(raw string) (*url.URL, error) {
	parsed, errParse := url.Parse(raw)
	if errParse == nil && parsed.Opaque != "" && (parsed.Scheme == "turn" || parsed.Scheme == "turns") {
		// RFC 7065 uses turn:host and turns:host without the authority slashes.
		_, authority, _ := strings.Cut(raw, ":")
		return url.Parse(parsed.Scheme + "://" + authority)
	}
	return parsed, errParse
}

func parseTunnelConfig(u *url.URL) (tunnelConfig, error) {
	cfg := tunnelConfig{Scheme: u.Scheme, Server: u.Hostname()}
	if cfg.Server == "" || strings.HasSuffix(u.Host, ":") || (u.Path != "" && u.Path != "/") {
		return cfg, fmt.Errorf("invalid %s proxy host or path", cfg.Scheme)
	}

	isTURN := cfg.Scheme == "turn" || cfg.Scheme == "turns"
	isTLS := cfg.Scheme == "turns" || cfg.Scheme == "sstp"
	switch cfg.Scheme {
	case "turn":
		cfg.Port = 3478
	case "turns":
		cfg.Port = 5349
	case "sstp":
		cfg.Port = 443
		cfg.MTU = 1400
	}
	if port := u.Port(); port != "" {
		number, errPort := strconv.Atoi(port)
		if errPort != nil || number < 1 || number > 65535 {
			return cfg, fmt.Errorf("invalid %s proxy port", cfg.Scheme)
		}
		cfg.Port = number
	}
	if isTLS {
		cfg.ServerName = cfg.Server
	}

	query, errQuery := url.ParseQuery(u.RawQuery)
	if errQuery != nil {
		return cfg, fmt.Errorf("invalid %s proxy query", cfg.Scheme)
	}
	for key, values := range query {
		if len(values) != 1 || values[0] == "" {
			return cfg, fmt.Errorf("invalid or repeated %s proxy parameter", cfg.Scheme)
		}
		value := values[0]
		switch {
		case isTURN && key == "transport" && value == "tcp":
		case isTURN && key == "transport":
			return cfg, fmt.Errorf("%s proxy requires transport=tcp", cfg.Scheme)
		case isTURN && key == "realm":
			cfg.Realm = value
		case isTURN && u.User == nil && key == "username":
			cfg.Username = value
		case isTURN && u.User == nil && key == "password":
			cfg.Password = value
		case isTLS && key == "sni":
			cfg.ServerName = value
		case isTLS && key == "ca":
			cfg.CAFile = value
		case isTLS && key == "insecure" && (value == "true" || value == "false"):
			cfg.Insecure = value == "true"
		case cfg.Scheme == "sstp" && key == "mtu":
			mtu, errMTU := strconv.Atoi(value)
			if errMTU != nil || mtu < 576 || mtu > 1400 {
				return cfg, fmt.Errorf("SSTP proxy MTU must be between 576 and 1400")
			}
			cfg.MTU = mtu
		default:
			return cfg, fmt.Errorf("unsupported %s proxy parameter or value", cfg.Scheme)
		}
	}
	if u.User != nil {
		cfg.Username = u.User.Username()
		cfg.Password, _ = u.User.Password()
	}
	if (isTURN && u.User == nil && query.Has("username") != query.Has("password")) ||
		((!isTURN || u.User != nil) && (cfg.Username == "" || cfg.Password == "")) {
		return cfg, fmt.Errorf("%s proxy requires both username and password when using credentials", cfg.Scheme)
	}
	return cfg, nil
}

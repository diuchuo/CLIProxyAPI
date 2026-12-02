package proxyutil

import (
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

// os/exec serializes writes to this stream. Only fixed diagnostic codes from
// the bridge may reach the application log.
type tunnelDiagnostics struct {
	scheme string
	last   map[string]time.Time
}

func (d *tunnelDiagnostics) Write(data []byte) (int, error) {
	for line := range strings.SplitSeq(string(data), "\n") {
		switch line {
		case "bridge_overloaded", "target_dns_failed", "target_address_family_unsupported",
			"server_connect_failed", "server_tls_failed_check_ca_sni", "turn_address_family_unsupported",
			"turn_allocate_failed_check_credentials_and_rfc6062", "turn_connect_failed_check_peer_policy",
			"sstp_target_connect_failed", "target_dial_timeout", "target_dial_failed":
			now := time.Now()
			if now.Sub(d.last[line]) < 30*time.Second {
				continue
			}
			if d.last == nil {
				d.last = make(map[string]time.Time)
			}
			d.last[line] = now
			log.WithFields(log.Fields{"scheme": d.scheme, "reason": line}).Warn("outbound proxy bridge dial failed")
		}
	}
	return len(data), nil
}

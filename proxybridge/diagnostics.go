package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
)

func dialFailureCode(err error) string {
	if errors.Is(err, context.Canceled) {
		return ""
	}
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
		return "target_dial_timeout"
	}
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		switch cause.Error() {
		case "target_dns_failed", "target_address_family_unsupported", "turn_address_family_unsupported",
			"server_connect_failed", "server_tls_failed_check_ca_sni",
			"turn_allocate_failed_check_credentials_and_rfc6062", "turn_connect_failed_check_peer_policy":
			return cause.Error()
		}
	}
	var failure protocolError
	if errors.As(err, &failure) && failure.code == "sstp_target_connect_failed" {
		return failure.code
	}
	return "target_dial_failed"
}

func reportDialFailure(code string) {
	if code != "" {
		fmt.Fprintln(os.Stderr, code)
	}
}

func socksDialFailureReply(code string) byte {
	switch code {
	case "server_connect_failed":
		return 3
	case "target_dns_failed":
		return 4
	case "target_address_family_unsupported", "turn_address_family_unsupported":
		return 8
	default:
		return 1
	}
}

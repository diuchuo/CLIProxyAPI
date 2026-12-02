package main

import (
	"net"
	"testing"

	"github.com/pion/stun/v4"
)

func TestTURNProbeTriesIPv6WhenIPv4AllocationsAreUnsupported(t *testing.T) {
	listener, errListen := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if errListen != nil {
		t.Fatal(errListen)
	}
	defer listener.Close()

	families := make(chan byte, 2)
	go func() {
		defer close(families)
		for range 2 {
			conn, errAccept := listener.AcceptTCP()
			if errAccept != nil {
				return
			}
			func() {
				defer conn.Close()
				request, errRead := readSTUNRaw(conn)
				if errRead != nil {
					return
				}
				family, errFamily := request.Get(stun.AttrRequestedAddressFamily)
				if errFamily != nil || len(family) != 4 {
					return
				}
				families <- family[0]
				if family[0] == 1 {
					_ = writeSTUNRaw(conn, errorReply(request, stun.CodeAddrFamilyNotSupported))
					return
				}
				_ = writeSTUNRaw(conn, successReply(request))
				if refresh, errRefresh := readSTUNRaw(conn); errRefresh == nil {
					_ = writeSTUNRaw(conn, successReply(refresh))
				}
			}()
		}
	}()

	mode, errProbe := detectTURNMode(t.Context(), config{
		Scheme: "turn", Server: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port,
	}, nil)
	if errProbe != nil || mode != "anonymous" {
		t.Fatalf("mode = %q, %v, want anonymous IPv6", mode, errProbe)
	}
	if first, second := <-families, <-families; first != 1 || second != 2 {
		t.Fatalf("probed families %d and %d, want IPv4 then IPv6", first, second)
	}
}

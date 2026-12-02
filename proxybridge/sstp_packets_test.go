package main

//
//

import (
	"errors"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/wireguard"
)

func newTestTun(t *testing.T) *wireguard.LightweightNetTun {
	t.Helper()
	network, err := wireguard.CreateLightweightNetTUN(
		[]netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, 1400)
	if err != nil {
		t.Fatalf("create lightweight tun: %v", err)
	}
	t.Cleanup(func() { _ = network.Close() })
	return network
}

func TestSSTPPacketsAwaitBlocksUntilAttach(t *testing.T) {
	p := newSSTPPackets()
	ready := make(chan *wireguard.LightweightNetTun, 1)
	go func() {
		network, err := p.await()
		if err != nil {
			close(ready)
			return
		}
		ready <- network
	}()
	select {
	case <-ready:
		t.Fatal("await returned before attach")
	case <-time.After(50 * time.Millisecond):
	}
	network := newTestTun(t)
	p.attach(network)
	select {
	case got := <-ready:
		if got != network {
			t.Fatal("await returned a different network instance")
		}
	case <-time.After(time.Second):
		t.Fatal("await did not return after attach")
	}
}

func TestSSTPPacketsCloseBeforeAttachFailsEveryOp(t *testing.T) {
	p := newSSTPPackets()
	if err := p.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := p.await(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("await after close = %v, want io.ErrClosedPipe", err)
	}
	if _, err := p.Read(make([]byte, 128)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("read after close = %v, want io.ErrClosedPipe", err)
	}
	if _, err := p.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write after close = %v, want io.ErrClosedPipe", err)
	}
	if p.sent.Load() != 0 || p.received.Load() != 0 {
		t.Fatalf("counters moved on closed packets: sent=%d received=%d",
			p.sent.Load(), p.received.Load())
	}
}

func TestSSTPPacketsAttachAfterCloseClosesTun(t *testing.T) {
	p := newSSTPPackets()
	p.Close()
	network := newTestTun(t)
	p.attach(network)

	done := make(chan error, 1)
	go func() {
		_, err := p.Read(make([]byte, 128))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read on close-then-attach must fail (either ErrClosedPipe or net.ErrClosed)")
		}
	case <-time.After(time.Second):
		t.Fatal("read hung after close-then-attach")
	}
}

func TestSSTPPacketsCloseIsIdempotentAndConcurrent(t *testing.T) {
	p := newSSTPPackets()
	p.attach(newTestTun(t))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = p.Close() // Concurrent close must be safe.
		}()
	}
	wg.Wait()
	_ = p.Close()
	if _, err := p.await(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("await after repeated close = %v, want io.ErrClosedPipe", err)
	}
}

func TestSSTPPacketsCloseUnblocksPendingRead(t *testing.T) {
	p := newSSTPPackets()
	p.attach(newTestTun(t))
	done := make(chan error, 1)
	go func() {
		_, err := p.Read(make([]byte, 1500))
		done <- err
	}()
	select {
	case <-done:
		t.Fatal("read returned before any packet existed")
	case <-time.After(50 * time.Millisecond):
	}
	if err := p.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("pending read must fail after close, not return empty")
		}
	case <-time.After(time.Second):
		t.Fatal("close did not unblock the pending read")
	}
}

func TestSSTPPacketsPacketRoundtripAndCounters(t *testing.T) {
	p := newSSTPPackets()
	network := newTestTun(t)
	p.attach(network)

	buf := make([]byte, 1500)
	readDone := make(chan int, 1)
	go func() {
		n, err := p.Read(buf)
		if err != nil {
			readDone <- -1
			return
		}
		readDone <- n
	}()
	if _, err := network.Stack().WriteUDP(
		netip.MustParseAddrPort("192.0.2.1:1000"),
		netip.MustParseAddrPort("192.0.2.2:2000"),
		[]byte("hello-roundtrip")); err != nil {
		t.Fatalf("stack WriteUDP: %v", err)
	}
	select {
	case n := <-readDone:
		if n <= 0 {
			t.Fatal("engine did not hand the routed packet to Read")
		}
	case <-time.After(time.Second):
		t.Fatal("routed packet never reached Read")
	}
	if p.sent.Load() != 1 {
		t.Fatalf("sent counter = %d, want 1", p.sent.Load())
	}
	if _, err := p.Write(buf[:20]); err != nil {
		t.Fatalf("write back into the stack: %v", err)
	}
	if p.received.Load() != 1 {
		t.Fatalf("received counter = %d, want 1", p.received.Load())
	}
}

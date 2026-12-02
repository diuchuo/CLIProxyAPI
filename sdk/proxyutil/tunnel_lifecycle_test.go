package proxyutil

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestTunnelProxyCanceledLastWaiterStopsStartup(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	key := tunnelBridgeKey{config: tunnelConfig{Scheme: "turn"}}
	bridge := &tunnelBridge{ready: make(chan struct{}), refs: 2, stop: stop}
	pool := tunnelBridgePool{entries: map[tunnelBridgeKey]*tunnelBridge{key: bridge}}
	pool.release(key, bridge)
	if ctx.Err() != nil {
		t.Fatal("the second waiter still owns startup")
	}
	pool.release(key, bridge)
	if ctx.Err() != context.Canceled || len(pool.entries) != 0 {
		t.Fatal("abandoned startup was not canceled and removed")
	}
}

func TestTunnelProxyStartupBackoffExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := tunnelBridgeKey{config: tunnelConfig{Scheme: "turn"}}
		errStartup := errors.New("fixture startup failure")
		bridge := &tunnelBridge{
			ready: make(chan struct{}), refs: 1, stop: func() {},
			err: errStartup, retryAt: time.Now().Add(tunnelBridgeStartupBackoff),
		}
		close(bridge.ready)
		pool := tunnelBridgePool{entries: map[tunnelBridgeKey]*tunnelBridge{key: bridge}}
		pool.release(key, bridge)
		if _, errAcquire := pool.acquire(key, nil); !errors.Is(errAcquire, errStartup) {
			t.Fatalf("acquire during backoff returned %v", errAcquire)
		}
		time.Sleep(tunnelBridgeStartupBackoff) // Advances the synctest clock.
		synctest.Wait()
		if len(pool.entries) != 0 {
			t.Fatal("startup failure outlived its retry window")
		}
	})
}

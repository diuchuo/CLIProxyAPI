package main

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
)

func TestSOCKSCloseCancelsUpstreamSetup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, helper := net.Pipe()
		defer client.Close()
		defer helper.Close()
		dialStarted := make(chan struct{})
		dialCanceled := make(chan error, 1)
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			connectSOCKSTarget(t.Context(), helper, "127.0.0.1:443", func(ctx context.Context, _ string) (net.Conn, error) {
				close(dialStarted)
				<-ctx.Done()
				dialCanceled <- ctx.Err()
				return nil, ctx.Err()
			})
		}()
		<-dialStarted
		client.Close()
		synctest.Wait()
		select {
		case errDial := <-dialCanceled:
			if !errors.Is(errDial, context.Canceled) {
				t.Fatalf("dial returned %v, want cancellation", errDial)
			}
		default:
			t.Fatal("client closed without canceling the pending upstream dial")
		}
		<-finished
	})
}

func TestSOCKSPreservesBufferedDataAfterUpstreamSetup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, helper := net.Pipe()
		defer client.Close()
		defer helper.Close()
		upstream, peer := net.Pipe()
		defer upstream.Close()
		defer peer.Close()
		proceed := make(chan struct{})
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			connectSOCKSTarget(t.Context(), helper, "127.0.0.1:443", func(context.Context, string) (net.Conn, error) {
				<-proceed
				return upstream, nil
			})
		}()

		payload := []byte("first bytes")
		if _, errWrite := client.Write(payload); errWrite != nil {
			t.Fatal(errWrite)
		}
		close(proceed)
		var reply [10]byte
		if _, errRead := io.ReadFull(client, reply[:]); errRead != nil || reply[1] != 0 {
			t.Fatalf("SOCKS reply = %v, %v", reply, errRead)
		}
		got := make([]byte, len(payload))
		if _, errRead := io.ReadFull(peer, got); errRead != nil || string(got) != string(payload) {
			t.Fatalf("upstream got %q, %v", got, errRead)
		}
		client.Close()
		peer.Close()
		<-finished
	})
}

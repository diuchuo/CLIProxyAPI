package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"
)

func serveSOCKS(ctx context.Context, listener net.Listener, key string, dial dialFunc) error {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		_ = listener.Close()
		workers.Wait()
	}()
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()

	slots := make(chan struct{}, 128)
	retries := 0
	for {
		conn, errAccept := listener.Accept()
		if errAccept != nil {
			if ctx.Err() != nil {
				return nil
			}
			if retries < 10 && (errors.Is(errAccept, syscall.EINTR) || errors.Is(errAccept, syscall.ECONNABORTED) ||
				errors.Is(errAccept, syscall.EMFILE) || errors.Is(errAccept, syscall.ENFILE)) {
				retries++
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(100 * time.Millisecond):
				}
				continue
			}
			return errors.New("accept_failed")
		}
		retries = 0

		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() {
					_ = conn.Close()
					<-slots
				}()
				stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stopConn()
				handleSOCKS(ctx, conn, key, dial)
			})
		default:
			_ = conn.Close()
		}
	}
}

func socksReply(conn net.Conn, code byte) error {
	_, errWrite := conn.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return errWrite
}

func authenticateSOCKS(conn net.Conn, key string) bool {
	var header [2]byte
	if _, errRead := io.ReadFull(conn, header[:]); errRead != nil || header[0] != 5 || header[1] == 0 {
		return false
	}
	methods := make([]byte, int(header[1]))
	if _, errRead := io.ReadFull(conn, methods); errRead != nil {
		return false
	}
	if !slices.Contains(methods, 2) {
		_, _ = conn.Write([]byte{5, 255})
		return false
	}
	if _, errWrite := conn.Write([]byte{5, 2}); errWrite != nil {
		return false
	}
	if _, errRead := io.ReadFull(conn, header[:]); errRead != nil || header[0] != 1 || header[1] == 0 {
		return false
	}
	user := make([]byte, int(header[1]))
	if _, errRead := io.ReadFull(conn, user); errRead != nil {
		return false
	}
	var length [1]byte
	if _, errRead := io.ReadFull(conn, length[:]); errRead != nil {
		return false
	}
	password := make([]byte, int(length[0]))
	if _, errRead := io.ReadFull(conn, password); errRead != nil {
		return false
	}
	if string(user) != "cliproxy" || subtle.ConstantTimeCompare(password, []byte(key)) != 1 {
		_, _ = conn.Write([]byte{1, 1})
		return false
	}
	_, errWrite := conn.Write([]byte{1, 0})
	return errWrite == nil
}

func handleSOCKS(ctx context.Context, conn net.Conn, key string, dial dialFunc) {
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if !authenticateSOCKS(conn, key) {
		return
	}

	var request [4]byte
	if _, errRead := io.ReadFull(conn, request[:]); errRead != nil || request[0] != 5 || request[2] != 0 {
		return
	}
	if request[1] != 1 {
		_ = socksReply(conn, 7) // CONNECT is the only supported command.
		return
	}
	var host string
	switch request[3] {
	case 1, 4:
		size := net.IPv4len
		if request[3] == 4 {
			size = net.IPv6len
		}
		addr := make(net.IP, size)
		if _, errRead := io.ReadFull(conn, addr); errRead != nil {
			return
		}
		host = addr.String()
	case 3:
		var length [1]byte
		if _, errRead := io.ReadFull(conn, length[:]); errRead != nil || length[0] == 0 {
			return
		}
		addr := make([]byte, int(length[0]))
		if _, errRead := io.ReadFull(conn, addr); errRead != nil {
			return
		}
		host = string(addr)
	default:
		_ = socksReply(conn, 8)
		return
	}
	var port [2]byte
	if _, errRead := io.ReadFull(conn, port[:]); errRead != nil {
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	upstream, errDial := dial(dialCtx, net.JoinHostPort(host, strconv.Itoa(int(port[0])<<8|int(port[1]))))
	cancel()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if errDial != nil {
		_ = socksReply(conn, 1)
		return
	}
	defer upstream.Close()
	stopUpstream := context.AfterFunc(ctx, func() { _ = upstream.Close() })
	defer stopUpstream()
	if errReply := socksReply(conn, 0); errReply != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	relay(conn, upstream)
}

func relay(a, b net.Conn) {
	done := make(chan error, 2)
	copyTo := func(dst, src net.Conn) {
		_, errCopy := io.Copy(dst, src)
		if errCopy == nil {
			if closer, ok := dst.(interface{ CloseWrite() error }); ok {
				errCopy = closer.CloseWrite()
			} else {
				errCopy = dst.Close()
			}
		}
		done <- errCopy
	}
	go copyTo(a, b)
	go copyTo(b, a)
	if errCopy := <-done; errCopy != nil {
		_ = a.Close()
		_ = b.Close()
	}
	<-done
}

package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"os"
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

	handshakes := make(chan struct{}, 128)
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
		case handshakes <- struct{}{}:
			workers.Go(func() {
				defer conn.Close()
				stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stopConn()

				target, ok := readSOCKSTarget(conn, key)
				<-handshakes
				if !ok {
					return
				}
				select {
				case slots <- struct{}{}:
					defer func() { <-slots }()
					connectSOCKSTarget(ctx, conn, target, dial)
				default:
					reportDialFailure("bridge_overloaded")
					_ = socksReply(conn, 1)
				}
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

func readSOCKSTarget(conn net.Conn, key string) (string, bool) {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if !authenticateSOCKS(conn, key) {
		return "", false
	}

	var request [4]byte
	if _, errRead := io.ReadFull(conn, request[:]); errRead != nil || request[0] != 5 || request[2] != 0 {
		return "", false
	}
	if request[1] != 1 {
		_ = socksReply(conn, 7) // CONNECT is the only supported command.
		return "", false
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
			return "", false
		}
		host = addr.String()
	case 3:
		var length [1]byte
		if _, errRead := io.ReadFull(conn, length[:]); errRead != nil || length[0] == 0 {
			return "", false
		}
		addr := make([]byte, int(length[0]))
		if _, errRead := io.ReadFull(conn, addr); errRead != nil {
			return "", false
		}
		host = string(addr)
	default:
		_ = socksReply(conn, 8)
		return "", false
	}
	var port [2]byte
	if _, errRead := io.ReadFull(conn, port[:]); errRead != nil {
		return "", false
	}

	return net.JoinHostPort(host, strconv.Itoa(int(port[0])<<8|int(port[1]))), true
}

func connectSOCKSTarget(ctx context.Context, conn net.Conn, target string, dial dialFunc) {
	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	// Refresh the SOCKS read deadline for the upstream setup phase.
	_ = conn.SetReadDeadline(time.Time{})
	// The parent waits for a successful CONNECT reply before sending its
	// payload. Observe an abandoned client while the upstream dial runs.
	// Keep any early data buffered so the stream still starts at byte zero.
	reader := bufio.NewReader(conn)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		if _, errRead := reader.Peek(1); errRead != nil && !errors.Is(errRead, os.ErrDeadlineExceeded) {
			cancel()
		}
	}()

	upstream, errDial := dial(dialCtx, target)
	// Interrupt and join the observer before handing the stream to relay.
	if errDeadline := conn.SetReadDeadline(time.Now()); errDeadline != nil {
		_ = conn.Close()
	}
	<-readDone
	if errContext := dialCtx.Err(); errContext != nil {
		if upstream != nil {
			_ = upstream.Close()
		}
		errDial = errContext
	}
	cancel()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if errDial != nil {
		code := dialFailureCode(errDial)
		if code != "" {
			reportDialFailure(code)
			_ = socksReply(conn, socksDialFailureReply(code))
		}
		return
	}
	defer upstream.Close()
	stopUpstream := context.AfterFunc(ctx, func() { _ = upstream.Close() })
	defer stopUpstream()
	if errReply := socksReply(conn, 0); errReply != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if reader.Buffered() != 0 {
		conn = &bufferedSOCKSConn{Conn: conn, reader: reader}
	}
	relay(conn, upstream)
}

type bufferedSOCKSConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedSOCKSConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *bufferedSOCKSConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return c.Conn.Close()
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

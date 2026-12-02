package helps

import (
	"context"
	"net"
	"net/http"
)

// net/http disconnects a pending dial from request cancellation so a pooled
// connection can outlive the requesting call. A one-off tunnel transport has
// no future owner, so bind its dial to the execution context.
func scopeTunnelDial(transport *http.Transport, owner context.Context) {
	if owner == nil || owner.Done() == nil || transport.DialContext == nil {
		return
	}
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if errOwner := owner.Err(); errOwner != nil {
			return nil, errOwner
		}
		dialCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(owner, cancel)
		defer stop()
		return dial(dialCtx, network, addr)
	}
}

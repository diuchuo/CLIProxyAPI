# TURN and SSTP outbound proxies

Use the existing global `requests.proxy-url` or a credential's `proxy-url`.
The same URLs work in the SDK transport and dialer, including for upstream
HTTP, HTTPS, and WebSocket connections.

```yaml
requests:
  proxy-url: "turns://alice:example-password@relay.example.com"
```

| URL example | Requirements |
| --- | --- |
| `turn://alice:password@relay.example.com:3478` | RFC 6062 TCP allocations and permission to connect to the target |
| `turns://alice:password@relay.example.com:5349?sni=relay.example.com` | RFC 6062 TCP allocations over TLS |
| `sstp://alice:password@vpn.example.com:443?mtu=1400` | SSTP with MS-CHAPv2 and an IPv4 PPP address |

The displayed ports are defaults. Percent-encode reserved characters in
credentials. TURN and TURNS can omit credentials if the server accepts anonymous
allocations. They also accept RFC 7065 URLs such as
`turn:relay.example.com?transport=tcp&username=alice&password=example-password`.
The relay must support TCP allocations even when it already accepts TURN over
TCP. The bridge resolves target hostnames on the machine running CLIProxyAPI and
forwards TCP connections through the configured node. SSTP forwards IPv4.

Supported query parameters

- TURN and TURNS accept `transport=tcp` and an optional `realm`.
- TURNS and SSTP verify the server certificate using its hostname by default.
  `sni` overrides the name. An operator can add `ca=/path/to/roots.pem` in
  configuration. Use a PEM file up to 4 MiB. Replace it atomically to make
  new connections use the updated roots while existing connections drain.
  SSTP custom roots require Linux. For a test server,
  `insecure=true` explicitly disables verification.
- SSTP accepts `mtu` from 576 to 1400 and defaults to 1400.

## Deployment

The project's Dockerfile includes the bridge. The **Fork Docker image**
workflow publishes a Linux amd64 image to this repository's GitHub Container
Registry using the full commit hash in its tag.

For a native Linux deployment, use Go 1.27.4 or newer to build the separate
bridge module. Place the resulting binary beside the CLIProxyAPI executable
or on its PATH.

```sh
cd proxybridge
CGO_ENABLED=0 go build -trimpath -o /path/to/cli-proxy-bridge .
```

Set `CLIPROXY_PROXY_BRIDGE` to an executable path to choose a different
location. CLIProxyAPI starts the helper on demand and shares it between
connections using the same node settings. The parent sends node credentials
through stdin and authenticates to the helper's dynamic loopback SOCKS5 port
with a generated key. It retires a helper five minutes after its last
connection closes. Explicit tunnel configuration errors and connection
failures are returned to the caller. A failed bridge startup is cached
briefly to prevent repeated handshakes during an outage.

One-off executor transports close their idle tunnel connections. Configure
the existing per-credential connection pool to reuse connections between
requests. The bridge retains up to 128 simultaneous established or dialing
TCP connections per node and records rate-limited diagnostic codes when a
connection fails. Closing the SOCKS client during setup interrupts the
upstream dial. One-off executor transports propagate execution cancellation
to that connection.

SSTP runs its network stack in user space and requires no TUN device or
network administration privileges.

The bridge is adapted from [vertex2openai at 49111ef](https://github.com/zhu748/vertex2openai/tree/49111efe8ca01d31137b76d3a093615b485154b0/proxybridge).
Its license and dependency notices are in [proxybridge](../proxybridge/).

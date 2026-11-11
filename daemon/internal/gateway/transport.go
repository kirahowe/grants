package gateway

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// NewTransport returns the transport to providers: HTTPS on port 443 with
// the system's certificate checks, no proxy, and no compression, so bytes
// pass through as the provider sent them. It refuses to connect to an
// address on this machine or its networks. lookup resolves a host, and nil
// means the system resolver.
//
// The transport never follows a redirect and keeps no cookies. Those
// belong to http.Client, which the gateway doesn't use.
func NewTransport(lookup func(ctx context.Context, host string) ([]netip.Addr, error)) *http.Transport {
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	return newTransport(guardedDial(lookup))
}

// newTransport is NewTransport with the dialing left to the caller. Tests
// use it to reach a local server with the rest of the configuration
// unchanged.
func newTransport(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Transport {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	return &http.Transport{
		Proxy:               nil,
		DialContext:         dial,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second,
		DisableCompression:  true,
		IdleConnTimeout:     90 * time.Second,
		Protocols:           &protocols,
	}
}

// guardedDial resolves the host and connects to the first address that
// isn't refused. The dialer's Control hook checks the address again,
// because that is the address actually connected to.
func guardedDial(lookup func(ctx context.Context, host string) ([]netip.Addr, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 30 * time.Second, Control: checkConnect}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if port != "443" {
			return nil, fmt.Errorf("port %s refused: the gateway connects to providers on port 443 only", port)
		}
		addrs, err := lookup(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("looking up %s: %w", host, err)
		}
		last := fmt.Errorf("%s has no address", host)
		for _, a := range addrs {
			if why := refusedAddr(a); why != "" {
				last = &refusedError{host: host, addr: a, why: why}
				continue
			}
			conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(a, 443).String())
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
}

// checkConnect is the dialer's Control hook. It runs on the address the
// socket is about to connect to.
func checkConnect(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("refusing to connect to %s: %w", address, err)
	}
	if ap.Port() != 443 {
		return fmt.Errorf("refusing to connect to %s: the gateway connects on port 443 only", address)
	}
	if why := refusedAddr(ap.Addr()); why != "" {
		return &refusedError{addr: ap.Addr(), why: why}
	}
	return nil
}

type refusedError struct {
	host string
	addr netip.Addr
	why  string
}

func (e *refusedError) Error() string {
	if e.host == "" {
		return fmt.Sprintf("refusing to connect to %s, %s", e.addr, e.why)
	}
	return fmt.Sprintf("%s resolves to %s, %s, and the gateway doesn't connect there", e.host, e.addr, e.why)
}

// Ranges refused beyond what netip's own predicates cover.
var refusedPrefixes = []struct {
	prefix netip.Prefix
	why    string
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "an address for this network"},
	{netip.MustParsePrefix("100.64.0.0/10"), "a shared address, used for carrier-grade NAT and by VPNs such as Tailscale"},
	{netip.MustParsePrefix("240.0.0.0/4"), "a reserved address"},
	{netip.MustParsePrefix("::/96"), "an IPv6 address that embeds an IPv4 one"},
	{netip.MustParsePrefix("64:ff9b::/96"), "a NAT64 address that embeds an IPv4 one"},
	{netip.MustParsePrefix("64:ff9b:1::/48"), "a NAT64 address that embeds an IPv4 one"},
	{netip.MustParsePrefix("2002::/16"), "a 6to4 address that embeds an IPv4 one"},
	{netip.MustParsePrefix("2001::/32"), "a Teredo address that embeds an IPv4 one"},
	{netip.MustParsePrefix("fec0::/10"), "a site-local address"},
}

// refusedAddr says why the gateway won't connect to an address, or returns
// "" when it will.
func refusedAddr(a netip.Addr) string {
	// A zone would stop the prefixes below from matching.
	a = a.WithZone("")
	switch {
	case !a.IsValid():
		return "not a valid address"
	case a.Is4In6():
		return "an IPv4-mapped IPv6 address"
	case a.IsLoopback():
		return "a loopback address"
	case a.IsPrivate():
		return "a private address"
	case a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast():
		return "a link-local address"
	case a.IsUnspecified():
		return "the unspecified address"
	case a.IsMulticast():
		return "a multicast address"
	}
	for _, p := range refusedPrefixes {
		if p.prefix.Contains(a) {
			return p.why
		}
	}
	return ""
}

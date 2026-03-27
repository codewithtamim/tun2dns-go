package tun2dns

import (
	"context"
	"fmt"
	"net"
	"sync"
)

// / Protocol selects the upstream DNS transport
type Protocol string

const (
	ProtocolDoH  Protocol = "doh"  /// DNS-OVER-HTTP (HTTP/2 default)
	ProtocolDoH3 Protocol = "doh3" /// DNS-OVER-HTTPS (HTTP/3, QUIC)
	ProtocolDoT  Protocol = "dot"  /// DNS-OVER-TLS
	ProtocolDoQ  Protocol = "doq"  /// DNS-over-QUIC
)

// / UpstreamConfig describes one upstream DNS server.
type UpstreamConfig struct {
	Address  string
	Protocol Protocol

	ForceHTTP3 bool

	// plain dns for resolving upstream hostname itself
	Bootstrap []string
}

type Config struct {
	MTU int

	ListenAddr string

	Upstreams []UpstreamConfig

	Fallbacks []UpstreamConfig

	ProtectSocket func(fd uintptr) error

	Logger func(level, msg string)
}

type Tun2DNSInstance struct {
	cfg    Config
	ctx    context.Context
	cancel context.CancelFunc
	ns     *netstack
	res    *resolver
	wg     sync.WaitGroup
}

func New(cfg Config) (*Tun2DNSInstance, error) {
	if len(cfg.Upstreams) == 0 {
		return nil, fmt.Errorf("tun2dns: at least one upstream required")
	}

	if cfg.MTU == 0 {
		//set a default if empty
		cfg.MTU = 1500
	}

	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:5353"
	}

	if cfg.Logger == nil {
		cfg.Logger = func(_, _ string) {}
	}

	ctx, cancel := context.WithCancel(context.Background())

	t := &Tun2DNSInstance{
		cfg:    cfg,
		ctx:    ctx,
		cancel: cancel,
	}

	return t, nil

}

func (t *Tun2DNSInstance) Start(fd uintptr) error {

	t.cfg.Logger("info", fmt.Sprintf("tun2dns: starting on fd=%d mtu=%d", fd, t.cfg.MTU))

	/// start the proxy resolver first
	res, err := newResolver(t.ctx, t.cfg)

	if err != nil {
		return fmt.Errorf("tun2dns: resolver: %w", err)
	}
	t.res = res

	// start gvisor netstack
	ns, err := newNetstack(t.cfg, res)
	if err != nil {
		res.stop()
		return fmt.Errorf("tun2dns: netstack: %w", err)
	}

	t.ns = ns

	if err := startTunLoops(t.ctx, &t.wg, fd, ns, t.cfg); err != nil {
		ns.close()
		res.stop()
		return fmt.Errorf("tun2dns: tun loops: %w", err)
	}

	t.cfg.Logger("info", "tun2dns: running")

	<-t.ctx.Done()

	t.wg.Wait()
	ns.close()
	res.stop()

	t.cfg.Logger("info", "tun2dns: stopped")

	return nil
}

func (t *Tun2DNSInstance) Stop() {
	t.cfg.Logger("info", "tun2dns: stopping")
	t.cancel()
}

func (t *Tun2DNSInstance) ListenAddr() net.Addr {
	if t.res == nil {
		return nil
	}
	return t.res.listenAddr()
}

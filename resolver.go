package tun2dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
)

type resolver struct {
	proxy *proxy.Proxy
	addr  net.Addr
}

func newResolver(ctx context.Context, cfg Config) (*resolver, error) {
	upstreams, err := buildUpstreams(cfg.Upstreams, cfg.ProtectSocket)
	if err != nil {
		return nil, err
	}

	fallbacks, err := buildUpstreams(cfg.Fallbacks, cfg.ProtectSocket)
	if err != nil {
		return nil, err
	}

	var fallbackCfg *proxy.UpstreamConfig
	if len(fallbacks) > 0 {
		fallbackCfg = &proxy.UpstreamConfig{Upstreams: fallbacks}
	}

	listenAddr, err := net.ResolveUDPAddr("udp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid listen addr: %w", err)
	}

	proxyCfg := &proxy.Config{
		UDPListenAddr: []*net.UDPAddr{listenAddr},
		TCPListenAddr: []*net.TCPAddr{
			{
				IP:   listenAddr.IP,
				Port: listenAddr.Port,
			},
		},
		UpstreamConfig: &proxy.UpstreamConfig{
			Upstreams: upstreams,
		},
		Fallbacks:              fallbackCfg,
		EnableEDNSClientSubnet: false,
		MaxGoroutines:          300,
		CacheEnabled:           true,
		CacheSizeBytes:         4 * 1024 * 1024,
	}

	p := &proxy.Proxy{
		Config: *proxyCfg,
	}

	if err := p.Start(ctx); err != nil {
		return nil, fmt.Errorf("dnsproxy start: %w", err)
	}

	return &resolver{proxy: p, addr: listenAddr}, nil
}

func buildBootstrapResolver(addrs []string, shared *upstream.Options) (upstream.Resolver, error) {
	if len(addrs) == 0 {
		return nil, nil
	}
	bootOpts := &upstream.Options{
		Timeout:            shared.Timeout,
		InsecureSkipVerify: shared.InsecureSkipVerify,
	}
	var list []upstream.Resolver
	for i, b := range addrs {
		ur, err := upstream.NewUpstreamResolver(b, bootOpts)
		if err != nil {
			return nil, fmt.Errorf("bootstrap resolver %d: %w", i, err)
		}
		list = append(list, upstream.NewCachingResolver(ur))
	}
	if len(list) == 1 {
		return list[0], nil
	}
	return upstream.ParallelResolver(list), nil
}

func buildUpstreams(cfgs []UpstreamConfig, protect func(uintptr) error) ([]upstream.Upstream, error) {
	_ = protect
	// dnsproxy v0.81 does not expose socket protection hooks on upstream.Options.
	var result []upstream.Upstream
	for _, u := range cfgs {
		addr := resolveAddress(u)
		opts := &upstream.Options{
			Timeout:            10 * time.Second,
			InsecureSkipVerify: false,
		}
		boot, err := buildBootstrapResolver(u.Bootstrap, opts)
		if err != nil {
			return nil, err
		}
		opts.Bootstrap = boot
		ups, err := upstream.AddressToUpstream(addr, opts)
		if err != nil {
			return nil, fmt.Errorf("upstream %q: %w", addr, err)
		}
		result = append(result, ups)
	}
	return result, nil
}

func resolveAddress(u UpstreamConfig) string {
	if u.Protocol == ProtocolDoH3 || u.ForceHTTP3 {
		addr := u.Address
		if strings.HasPrefix(addr, "https://") {
			addr = "h3://" + addr[len("https://"):]
		}
		return addr
	}

	return u.Address
}

func (r *resolver) stop() {
	_ = r.proxy.Shutdown(context.Background())
}

func (r *resolver) listenAddr() net.Addr {
	return r.addr
}

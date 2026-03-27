package tun2dns

import (
	"context"
	"fmt"
	"net"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type netstack struct {
	stack    *stack.Stack
	chanEp   *channel.Endpoint
	outbound chan []byte
	ctx      context.Context
	cancel   context.CancelFunc
	res      *resolver
	cfg      Config
}

func newNetstack(cfg Config, res *resolver) (*netstack, error) {
	ctx, cancel := context.WithCancel(context.Background())

	chanEp := channel.New(512, uint32(cfg.MTU), "")

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			udp.NewProtocol,
			tcp.NewProtocol,
		},
	})

	const nicID tcpip.NICID = 1
	if err := s.CreateNIC(nicID, chanEp); err != nil {
		cancel()
		return nil, fmt.Errorf("create NIC: %v", err)
	}

	s.SetPromiscuousMode(nicID, true)
	s.SetSpoofing(nicID, true)

	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	ns := &netstack{
		stack:    s,
		chanEp:   chanEp,
		outbound: make(chan []byte, 512),
		ctx:      ctx,
		cancel:   cancel,
		res:      res,
		cfg:      cfg,
	}

	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		go ns.handleUDP(r)
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	tcpFwd := tcp.NewForwarder(s, 0, 512, func(r *tcp.ForwarderRequest) {
		go ns.handleTCP(r)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	go func() {
		for {
			pkt := chanEp.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			buf := make([]byte, view.Size())
			view.Read(buf)
			pkt.DecRef()
			select {
			case ns.outbound <- buf:
			case <-ctx.Done():
				return
			}
		}
	}()

	return ns, nil
}

func (ns *netstack) InjectInbound(pkt []byte) {
	proto := ipv4.ProtocolNumber
	if len(pkt) > 0 && pkt[0]>>4 == 6 {
		proto = ipv6.ProtocolNumber
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pkt),
	})
	ns.chanEp.InjectInbound(proto, pkb)
	pkb.DecRef()
}

func (ns *netstack) Outbound() <-chan []byte {
	return ns.outbound
}

func (ns *netstack) close() {
	ns.cancel()
	ns.stack.Close()
}

func (ns *netstack) handleUDP(r *udp.ForwarderRequest) {
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		return
	}
	defer ep.Close()

	conn := gonet.NewUDPConn(&wq, ep)
	defer conn.Close()

	buf := make([]byte, 4096)
	n, addr, err := conn.ReadFrom(buf)
	if err != nil {
		return
	}

	upstream, err := net.Dial("udp", ns.res.addr.String())
	if err != nil {
		ns.cfg.Logger("error", "udp dial dnsproxy: "+err.Error())
		return
	}
	defer upstream.Close()

	if _, err := upstream.Write(buf[:n]); err != nil {
		return
	}

	resp := make([]byte, 4096)
	rn, err := upstream.Read(resp)
	if err != nil {
		return
	}

	_, _ = conn.WriteTo(resp[:rn], addr)
}

func (ns *netstack) handleTCP(r *tcp.ForwarderRequest) {
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	defer ep.Close()

	conn := gonet.NewTCPConn(&wq, ep)
	defer conn.Close()

	upstream, err := net.Dial("tcp", ns.res.addr.String())
	if err != nil {
		ns.cfg.Logger("error", "tcp dial dnsproxy: "+err.Error())
		return
	}
	defer upstream.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				upstream.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 4096)
	for {
		n, err := upstream.Read(buf)
		if n > 0 {
			conn.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	<-done
}

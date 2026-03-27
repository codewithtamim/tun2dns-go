package tun2dns

import (
	"context"
	"encoding/binary"
	"os"
	"sync"
)

func startTunLoops(
	ctx context.Context,
	wg *sync.WaitGroup,
	fd uintptr,
	ns *netstack,
	cfg Config,
) error {
	file := os.NewFile(fd, "tun")

	// Read loop: raw IP packets from TUN fd -> filter -> gVisor
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, cfg.MTU+4)
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			n, err := file.Read(buf)
			if err != nil || n == 0 {
				if ctx.Err() != nil {
					return
				}
				if err != nil {
					cfg.Logger("error", "tun read: "+err.Error())
				}
				continue
			}

			pkt := buf[:n]

			// On some platforms (macOS utun) there is a 4-byte
			// AF header prepended. Strip it if present.
			pkt = stripAFHeader(pkt)

			if len(pkt) == 0 {
				continue
			}

			// Only inject DNS packets into gVisor.
			// Non-DNS packets are not our concern — they go to
			// whatever VPN backend owns the rest of the traffic.
			if isDNSPacket(pkt) {
				pktCopy := make([]byte, len(pkt))
				copy(pktCopy, pkt)
				ns.InjectInbound(pktCopy)
			}
		}
	}()

	// Write loop: DNS response packets from gVisor → TUN fd
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case pkt, ok := <-ns.Outbound():
				if !ok {
					return
				}
				// Re-add AF header if platform needs it
				pkt = addAFHeader(pkt)
				if _, err := file.Write(pkt); err != nil {
					if ctx.Err() != nil {
						return
					}
					cfg.Logger("error", "tun write: "+err.Error())
				}
			}
		}
	}()

	return nil
}

// isDNSPacket returns true if pkt is a UDP or TCP packet to port 53.
func isDNSPacket(pkt []byte) bool {
	if len(pkt) < 28 {
		return false
	}
	version := pkt[0] >> 4
	switch version {
	case 4: // IPv4
		proto := pkt[9]
		if proto != 6 && proto != 17 { // TCP=6 UDP=17
			return false
		}
		ihl := int(pkt[0]&0xF) * 4
		if len(pkt) < ihl+4 {
			return false
		}
		dstPort := binary.BigEndian.Uint16(pkt[ihl+2:])
		return dstPort == 53
	case 6: // IPv6
		nextHdr := pkt[6]
		if nextHdr != 6 && nextHdr != 17 {
			return false
		}
		if len(pkt) < 44 {
			return false
		}
		dstPort := binary.BigEndian.Uint16(pkt[42:])
		return dstPort == 53
	}
	return false
}

// stripAFHeader removes the 4-byte address-family prefix used by
// macOS/BSD utun devices. Linux TUN devices don't have this.
func stripAFHeader(pkt []byte) []byte {
	if len(pkt) < 4 {
		return pkt
	}
	af := binary.BigEndian.Uint32(pkt[:4])
	if af == 2 || af == 30 {
		return pkt[4:]
	}
	return pkt
}

func addAFHeader(pkt []byte) []byte {
	if len(pkt) == 0 {
		return pkt
	}
	if needsAFHeader() {
		header := make([]byte, 4+len(pkt))
		version := pkt[0] >> 4
		if version == 6 {
			binary.BigEndian.PutUint32(header[:4], 30) // AF_INET6
		} else {
			binary.BigEndian.PutUint32(header[:4], 2) // AF_INET
		}
		copy(header[4:], pkt)
		return header
	}
	return pkt
}

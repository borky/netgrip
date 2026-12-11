//go:build linux

package modules

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
)

// castCapture sends some UDP payloads from the router's address on a
// network (to SSDP's and mDNS's multicast groups) and returns the UDP
// packets that come back for the next few seconds: those to the sending
// port (answers), and mDNS answers to 5353.
//
// They are read from a packet socket bound to the network's device, below
// the firewall: an answer is a new UDP packet that a zone rejecting input
// drops before the sending socket could see it. Only the seconds of the
// search, and nothing but IPv4/UDP is kept.
func castCapture(dev string, local net.IP, wait time.Duration, payloads [][]byte) ([]castPacket, error) {
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		return nil, err
	}
	proto := castHtons(syscall.ETH_P_IP)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM, int(proto))
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: proto, Ifindex: ifi.Index}); err != nil {
		return nil, fmt.Errorf("bind %s: %w", dev, err)
	}
	tv := syscall.NsecToTimeval(int64(200 * time.Millisecond))
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: local})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	pc := ipv4.NewPacketConn(conn)
	_ = pc.SetMulticastInterface(ifi)
	_ = pc.SetMulticastTTL(2)
	_ = pc.SetMulticastLoopback(false)
	port := conn.LocalAddr().(*net.UDPAddr).Port
	dests := []*net.UDPAddr{
		{IP: net.IPv4(239, 255, 255, 250), Port: 1900},
		{IP: net.IPv4(224, 0, 0, 251), Port: 5353},
	}
	for i, p := range payloads {
		if i < len(dests) {
			_, _ = conn.WriteToUDP(p, dests[i])
		}
	}

	var out []castPacket
	buf := make([]byte, 9216)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) && len(out) < 512 {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				continue
			}
			break
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
			continue
		}
		if p, ok := castParseUDP(buf[:n], port); ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func castHtons(v uint16) uint16 { return v<<8 | v>>8 }

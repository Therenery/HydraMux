//go:build windows

package mux

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"hydramux/internal/domain"
)

const (
	// Win32 ws2ipdef.h constants for interface-level outbound binding.
	ipUnicastIF   = 31 // IPPROTO_IP: requires network byte order (Big-Endian / htonl)
	ipv6UnicastIF = 31 // IPPROTO_IPV6: requires host byte order
)

// EncodeIPv4UnicastIF encodes an interface index in network byte order (Big-Endian) for IP_UNICAST_IF.
func EncodeIPv4UnicastIF(ifIndex uint32) [4]byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], ifIndex)
	return buf
}

// EncodeIPv6UnicastIF encodes an interface index in host byte order for IPV6_UNICAST_IF.
func EncodeIPv6UnicastIF(ifIndex uint32) [4]byte {
	var buf [4]byte
	binary.NativeEndian.PutUint32(buf[:], ifIndex)
	return buf
}

// BindControl returns a net.Dialer / net.ListenConfig Control callback that forces
// outbound packets onto ifIndex using IP_UNICAST_IF (IPv4) or IPV6_UNICAST_IF (IPv6).
func BindControl(ifIndex uint32, isIPv6 bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if ifIndex == 0 {
			return fmt.Errorf("invalid interface index 0")
		}

		useV6 := isIPv6 || strings.HasSuffix(network, "6")
		var sockErr error
		err := c.Control(func(fd uintptr) {
			if useV6 {
				val := EncodeIPv6UnicastIF(ifIndex)
				sockErr = windows.Setsockopt(
					windows.Handle(fd),
					windows.IPPROTO_IPV6,
					ipv6UnicastIF,
					&val[0],
					int32(len(val)),
				)
				return
			}
			val := EncodeIPv4UnicastIF(ifIndex)
			sockErr = windows.Setsockopt(
				windows.Handle(fd),
				windows.IPPROTO_IP,
				ipUnicastIF,
				&val[0],
				int32(len(val)),
			)
		})
		if err != nil {
			return err
		}
		if sockErr != nil {
			return fmt.Errorf("setsockopt UNICAST_IF (ifIndex=%d, v6=%v): %w", ifIndex, useV6, sockErr)
		}
		return nil
	}
}

// WindowsDialer establishes TCP and UDP sockets dual-bound to a NIC's source IP and IfIndex.
type WindowsDialer struct {
	Timeout time.Duration
}

// NewWindowsDialer creates a WindowsDialer with the given dial timeout.
func NewWindowsDialer(timeout time.Duration) *WindowsDialer {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &WindowsDialer{Timeout: timeout}
}

// DialContext dials address through nic by binding both LocalAddr and IP_UNICAST_IF.
func (d *WindowsDialer) DialContext(ctx context.Context, nic *domain.NICInfo, network, address string) (net.Conn, error) {
	if nic == nil {
		return nil, fmt.Errorf("nil NIC")
	}

	isV6 := strings.HasSuffix(network, "6")
	var localAddr net.Addr
	if isV6 {
		if nic.IPv6 == nil {
			return nil, fmt.Errorf("NIC %s (ifIndex=%d) has no IPv6 address", nic.Alias, nic.IfIndex)
		}
		if strings.HasPrefix(network, "udp") {
			localAddr = &net.UDPAddr{IP: nic.IPv6, Port: 0}
		} else {
			localAddr = &net.TCPAddr{IP: nic.IPv6, Port: 0}
		}
	} else {
		if nic.IPv4 == nil {
			return nil, fmt.Errorf("NIC %s (ifIndex=%d) has no IPv4 address", nic.Alias, nic.IfIndex)
		}
		if strings.HasPrefix(network, "udp") {
			localAddr = &net.UDPAddr{IP: nic.IPv4, Port: 0}
		} else {
			localAddr = &net.TCPAddr{IP: nic.IPv4, Port: 0}
		}
		// Force IPv4 socket family when binding an IPv4 source address so dual-stack
		// dials don't mismatch AF_INET6 with an IPv4 LocalAddr.
		if network == "tcp" {
			network = "tcp4"
		} else if network == "udp" {
			network = "udp4"
		}
	}

	dialer := &net.Dialer{
		Timeout:   d.Timeout,
		LocalAddr: localAddr,
		Control:   BindControl(nic.IfIndex, isV6),
	}
	return dialer.DialContext(ctx, network, address)
}

// ListenPacket opens an unconnected UDP socket bound to nic's source IP and IfIndex.
func (d *WindowsDialer) ListenPacket(ctx context.Context, nic *domain.NICInfo, network string) (net.PacketConn, error) {
	if nic == nil {
		return nil, fmt.Errorf("nil NIC")
	}

	isV6 := strings.HasSuffix(network, "6")
	var bindIP net.IP
	if isV6 {
		if nic.IPv6 == nil {
			return nil, fmt.Errorf("NIC %s (ifIndex=%d) has no IPv6 address", nic.Alias, nic.IfIndex)
		}
		bindIP = nic.IPv6
	} else {
		if nic.IPv4 == nil {
			return nil, fmt.Errorf("NIC %s (ifIndex=%d) has no IPv4 address", nic.Alias, nic.IfIndex)
		}
		bindIP = nic.IPv4
		if network == "udp" {
			network = "udp4"
		}
	}

	lc := net.ListenConfig{
		Control: BindControl(nic.IfIndex, isV6),
	}
	return lc.ListenPacket(ctx, network, net.JoinHostPort(bindIP.String(), "0"))
}

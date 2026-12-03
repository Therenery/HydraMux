//go:build !windows

package mux

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"time"

	"hydramux/internal/domain"
)

func EncodeIPv4UnicastIF(ifIndex uint32) [4]byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], ifIndex)
	return buf
}

func EncodeIPv6UnicastIF(ifIndex uint32) [4]byte {
	var buf [4]byte
	binary.NativeEndian.PutUint32(buf[:], ifIndex)
	return buf
}

func BindControl(ifIndex uint32, isIPv6 bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		return fmt.Errorf("IP_UNICAST_IF binding is only supported on Windows")
	}
}

type WindowsDialer struct {
	Timeout time.Duration
}

func NewWindowsDialer(timeout time.Duration) *WindowsDialer {
	return &WindowsDialer{Timeout: timeout}
}

func (d *WindowsDialer) DialContext(ctx context.Context, nic *domain.NICInfo, network, address string) (net.Conn, error) {
	return nil, fmt.Errorf("WindowsDialer is only supported on Windows")
}

func (d *WindowsDialer) ListenPacket(ctx context.Context, nic *domain.NICInfo, network string) (net.PacketConn, error) {
	return nil, fmt.Errorf("WindowsDialer is only supported on Windows")
}

package domain

import (
	"context"
	"net"
)

// RouteAction defines how a matched destination should be routed.
type RouteAction string

const (
	RouteActionMux       RouteAction = "mux"
	RouteActionPinNIC    RouteAction = "pin_nic"
	RouteActionDirect    RouteAction = "direct"
)

// RouteRule pins specific domains or CIDRs to a chosen NIC or routing policy.
type RouteRule struct {
	ID          string      `json:"id"`
	Pattern     string      `json:"pattern"` // Domain suffix (e.g. ".edu.cn") or CIDR (e.g. "10.0.0.0/8")
	Action      RouteAction `json:"action"`
	TargetIndex uint32      `json:"targetIndex,omitempty"`
}

// MuxConfig configures the local SOCKS5/HTTP aggregation engine.
type MuxConfig struct {
	SOCKS5Addr string      `json:"socks5Addr"` // Default "127.0.0.1:10800"
	HTTPAddr   string      `json:"httpAddr"`   // Default "127.0.0.1:10801"
	Rules      []RouteRule `json:"rules,omitempty"`
}

// Scheduler selects an outbound NIC for a given target host/network.
type Scheduler interface {
	SelectNIC(network, targetHost string) (*NICInfo, error)
	ReportSuccess(ifIndex uint32, targetHost string, rttMs int64)
	ReportFailure(ifIndex uint32, targetHost string, err error)
}

// OutboundDialer establishes TCP/UDP connections bound to a specific NIC.
type OutboundDialer interface {
	DialContext(ctx context.Context, nic *NICInfo, network, address string) (net.Conn, error)
	ListenPacket(ctx context.Context, nic *NICInfo, network string) (net.PacketConn, error)
}

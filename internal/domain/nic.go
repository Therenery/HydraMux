package domain

import (
	"context"
	"net"
	"time"
)

// NICType identifies the physical or virtual origin of a network interface.
type NICType string

const (
	NICTypePhysicalEthernet NICType = "physical_ethernet"
	NICTypeHyperVFission    NICType = "hyperv_fission"
	NICTypeWiFi             NICType = "wifi"
	NICTypeUSBTethering     NICType = "usb_tethering"
	NICTypeUnknown          NICType = "unknown"
)

// AuthState represents the Captive Portal / internet reachability state of a NIC.
type AuthState string

const (
	AuthStateUnknown        AuthState = "UNKNOWN"
	AuthStateOnline         AuthState = "ONLINE"
	AuthStatePortalRequired AuthState = "PORTAL_REQUIRED"
	AuthStateOffline        AuthState = "OFFLINE"
)

// NICInfo describes a network interface discovered on the host.
type NICInfo struct {
	IfIndex     uint32  `json:"ifIndex"`
	Name        string  `json:"name"`
	Alias       string  `json:"alias"`
	Type        NICType `json:"type"`
	MAC         string  `json:"mac"`
	IPv4        net.IP  `json:"ipv4"`
	IPv6        net.IP  `json:"ipv6,omitempty"`
	Gateway     net.IP  `json:"gateway,omitempty"`
	Metric      uint32  `json:"metric"`
	Enabled     bool    `json:"enabled"`
	Weight      int     `json:"weight"`
	AuthState   AuthState `json:"authState"`
	AccountID   string  `json:"accountId,omitempty"`
}

// NICStats holds real-time telemetry counters for a single NIC.
type NICStats struct {
	IfIndex      uint32  `json:"ifIndex"`
	ActiveConns  int64   `json:"activeConns"`
	TotalConns   uint64  `json:"totalConns"`
	FailedConns  uint64  `json:"failedConns"`
	RxBytes      uint64  `json:"rxBytes"`
	TxBytes      uint64  `json:"txBytes"`
	RxBps        uint64  `json:"rxBps"`
	TxBps        uint64  `json:"txBps"`
	LatencyMs    int64   `json:"latencyMs"`
	LastCheckAt  time.Time `json:"lastCheckAt"`
}

// NICDiscovery enumerates active host network interfaces.
type NICDiscovery interface {
	ListActiveNICs(ctx context.Context) ([]NICInfo, error)
}

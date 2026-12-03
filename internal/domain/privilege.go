package domain

import "context"

// HyperVFissionRequest defines parameters for creating Hyper-V -ManagementOS vNICs.
type HyperVFissionRequest struct {
	PhysicalAdapterName string `json:"physicalAdapterName"`
	SwitchName          string `json:"switchName"`
	Count               int    `json:"count"`
	AllowUnlock         bool   `json:"allowUnlock"`
	SlaveMetric         uint32 `json:"slaveMetric"` // Default 500
	PrimaryMetric       uint32 `json:"primaryMetric"` // Default 10
}

// HyperVManager runs privileged Hyper-V vSwitch and vNIC operations via the Helper service.
type HyperVManager interface {
	CheckEnvironment(ctx context.Context) (supported bool, detail string, err error)
	CreateExternalSwitch(ctx context.Context, adapterName, switchName string) error
	AddFissionVNIC(ctx context.Context, switchName, vnicName, macAddress string, metric uint32) error
	RemoveFissionVNIC(ctx context.Context, vnicName string) error
	RollbackAll(ctx context.Context, snapshotPath string) error
}

// SystemProxyManager manages WinINet system proxy settings with atomic snapshot/rollback.
type SystemProxyManager interface {
	BackupAndEnable(ctx context.Context, proxyAddr string, bypass string) error
	Restore(ctx context.Context) error
}

// PrivilegeClient communicates with the elevated Windows Helper over Named Pipe.
type PrivilegeClient interface {
	HyperV() HyperVManager
	SystemProxy() SystemProxyManager
	Ping(ctx context.Context) error
}

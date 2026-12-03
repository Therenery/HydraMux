//go:build !windows

package hyperv

import (
	"context"
	"fmt"
)

type Manager struct{}

func NewManager() *Manager { return &Manager{} }

func (m *Manager) CheckEnvironment(ctx context.Context) (bool, string, error) {
	return false, "Hyper-V is only supported on Windows", nil
}

func (m *Manager) CreateExternalSwitch(ctx context.Context, adapterName, switchName string) error {
	return fmt.Errorf("Hyper-V is only supported on Windows")
}

func (m *Manager) AddFissionVNIC(ctx context.Context, switchName, vnicName, macAddress string, metric uint32) error {
	return fmt.Errorf("Hyper-V is only supported on Windows")
}

func (m *Manager) RemoveFissionVNIC(ctx context.Context, vnicName string) error {
	return fmt.Errorf("Hyper-V is only supported on Windows")
}

func (m *Manager) RollbackAll(ctx context.Context, snapshotPath string) error {
	return fmt.Errorf("Hyper-V is only supported on Windows")
}

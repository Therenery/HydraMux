//go:build !windows

package clash

import (
	"context"
	"fmt"
)

type SystemProxyManager struct{ snapshotPath string }

func NewSystemProxyManager(snapshotPath string) *SystemProxyManager {
	return &SystemProxyManager{snapshotPath: snapshotPath}
}

func (m *SystemProxyManager) BackupAndEnable(_ context.Context, _, _ string) error {
	return fmt.Errorf("SystemProxyManager is only supported on Windows")
}

func (m *SystemProxyManager) Restore(_ context.Context) error {
	return nil
}

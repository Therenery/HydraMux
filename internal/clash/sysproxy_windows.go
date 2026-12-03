//go:build windows

package clash

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

const internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

type proxySnapshot struct {
	ProxyEnable   uint32 `json:"proxyEnable"`
	ProxyServer   string `json:"proxyServer"`
	ProxyOverride string `json:"proxyOverride"`
}

// SystemProxyManager manages Windows WinINet registry proxy settings with atomic backup/restore.
type SystemProxyManager struct {
	snapshotPath string
}

// NewSystemProxyManager creates a SystemProxyManager storing backups at snapshotPath.
func NewSystemProxyManager(snapshotPath string) *SystemProxyManager {
	return &SystemProxyManager{snapshotPath: snapshotPath}
}

// BackupAndEnable saves current HKCU Internet Settings proxy values and enables proxyAddr.
func (m *SystemProxyManager) BackupAndEnable(_ context.Context, proxyAddr, bypass string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	// Only write backup if one doesn't already exist from an unclean exit.
	if _, statErr := os.Stat(m.snapshotPath); os.IsNotExist(statErr) {
		var snap proxySnapshot
		if v, _, e := k.GetIntegerValue("ProxyEnable"); e == nil {
			snap.ProxyEnable = uint32(v)
		}
		if v, _, e := k.GetStringValue("ProxyServer"); e == nil {
			snap.ProxyServer = v
		}
		if v, _, e := k.GetStringValue("ProxyOverride"); e == nil {
			snap.ProxyOverride = v
		}
		if err := os.MkdirAll(filepath.Dir(m.snapshotPath), 0755); err != nil {
			return err
		}
		raw, _ := json.MarshalIndent(snap, "", "  ")
		tmp := m.snapshotPath + ".tmp"
		if err := os.WriteFile(tmp, raw, 0600); err != nil {
			return err
		}
		if err := os.Rename(tmp, m.snapshotPath); err != nil {
			return err
		}
	}

	if bypass == "" {
		bypass = "localhost;127.*;10.*;172.16.*;192.168.*;<local>"
	}
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyServer", proxyAddr); err != nil {
		return err
	}
	return k.SetStringValue("ProxyOverride", bypass)
}

// Restore reverts HKCU Internet Settings proxy values from the saved snapshot.
func (m *SystemProxyManager) Restore(_ context.Context) error {
	raw, err := os.ReadFile(m.snapshotPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var snap proxySnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if err := k.SetDWordValue("ProxyEnable", snap.ProxyEnable); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyServer", snap.ProxyServer); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyOverride", snap.ProxyOverride); err != nil {
		return err
	}
	return os.Remove(m.snapshotPath)
}

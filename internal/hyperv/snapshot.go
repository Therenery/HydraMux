package hyperv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// FissionSnapshot persists the original physical NIC and created Hyper-V resources for try-rollback.
type FissionSnapshot struct {
	PhysicalAdapterName string    `json:"physicalAdapterName"`
	OriginalMetric      uint32    `json:"originalMetric"`
	SwitchName          string    `json:"switchName"`
	CreatedVNICs        []string  `json:"createdVnics"`
	CreatedAt           time.Time `json:"createdAt"`
}

// SaveSnapshot atomically writes snap to path.
func SaveSnapshot(path string, snap *FissionSnapshot) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadSnapshot reads a previously persisted FissionSnapshot.
func LoadSnapshot(path string) (*FissionSnapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snap FissionSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

// ClearSnapshot removes the snapshot file once rollback or cleanup completes.
func ClearSnapshot(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

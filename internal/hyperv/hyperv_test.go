package hyperv

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateSpoofedMAC(t *testing.T) {
	validPrefixes := map[string]bool{"02": true, "06": true, "0A": true, "0E": true}
	for i := 0; i < 50; i++ {
		mac, err := GenerateSpoofedMAC()
		if err != nil {
			t.Fatalf("GenerateSpoofedMAC failed: %v", err)
		}
		if len(mac) != 12 {
			t.Fatalf("expected 12 hex chars, got %q", mac)
		}
		if !validPrefixes[mac[:2]] {
			t.Fatalf("invalid local unicast prefix %q in MAC %q", mac[:2], mac)
		}
		if strings.HasPrefix(mac, "00155D") {
			t.Fatalf("MAC must not use Hyper-V default OUI 00-15-5D: %q", mac)
		}
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fission_snapshot.json")
	orig := &FissionSnapshot{
		PhysicalAdapterName: "以太网",
		OriginalMetric:      10,
		SwitchName:          "HydraMux-Ext",
		CreatedVNICs:        []string{"HydraMux-1", "HydraMux-2"},
	}
	if err := SaveSnapshot(path, orig); err != nil {
		t.Fatalf("SaveSnapshot: %v", err)
	}
	loaded, err := LoadSnapshot(path)
	if err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}
	if loaded.SwitchName != orig.SwitchName || len(loaded.CreatedVNICs) != 2 {
		t.Fatalf("unexpected snapshot: %+v", loaded)
	}
	if err := ClearSnapshot(path); err != nil {
		t.Fatalf("ClearSnapshot: %v", err)
	}
}

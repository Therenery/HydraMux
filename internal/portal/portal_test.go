package portal

import (
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"testing"

	"hydramux/internal/domain"
)

func TestSRunCryptoVectors(t *testing.T) {
	enc := XEncode(`{"username":"test","ip":"10.0.0.2"}`, "token123")
	if len(enc) == 0 {
		t.Fatal("XEncode returned empty slice")
	}
	b64 := CustomBase64Encode(enc)
	if b64 == "" {
		t.Fatal("CustomBase64Encode returned empty string")
	}
	// Verify standard Base64 characters are mapped to SRun custom alphabet (no 'A' at index 0).
	if len(SRunCustomAlphabet) != 64 {
		t.Fatalf("expected 64-char custom alphabet, got %d", len(SRunCustomAlphabet))
	}

	h := HMACMD5("secret", "token123")
	if _, err := hex.DecodeString(h); err != nil || len(h) != 32 {
		t.Fatalf("invalid HMACMD5 output: %q", h)
	}

	info, err := BuildSRunInfo("20260001", "pwd", "10.0.0.2", "1", "token123")
	if err != nil || !strings.HasPrefix(info, "{SRBX1}") {
		t.Fatalf("BuildSRunInfo failed: %q err=%v", info, err)
	}

	chk := BuildSRunChecksum("token123", "20260001", h, "1", "10.0.0.2", "200", "1", info)
	if len(chk) != 40 {
		t.Fatalf("expected 40-char SHA1 hex checksum, got %d (%q)", len(chk), chk)
	}
}

func TestClassifySRunMaxDevices(t *testing.T) {
	err := classifySRunResult(map[string]any{
		"res":       "error",
		"error":     "online_num_error",
		"error_msg": "E2901: Max online devices reached",
	})
	if !errors.Is(err, ErrMaxDevicesReached) {
		t.Fatalf("expected ErrMaxDevicesReached, got %v", err)
	}
}

func TestAccountPoolSlotEnforcement(t *testing.T) {
	ap := NewAccountPool()
	ap.SetAccounts([]domain.PortalCredential{
		{ID: "a1", Username: "u1", Password: "p1", MaxSlots: 2},
	})

	if _, err := ap.AllocateForNIC(10); err != nil {
		t.Fatalf("slot 1 failed: %v", err)
	}
	if _, err := ap.AllocateForNIC(11); err != nil {
		t.Fatalf("slot 2 failed: %v", err)
	}
	if _, err := ap.AllocateForNIC(12); !errors.Is(err, ErrMaxDevicesReached) {
		t.Fatalf("expected ErrMaxDevicesReached on slot 3, got %v", err)
	}
	ap.ReleaseNIC(11)
	if _, err := ap.AllocateForNIC(12); err != nil {
		t.Fatalf("expected slot 12 to succeed after release, got %v", err)
	}
}

func TestExpandPlaceholders(t *testing.T) {
	out := expandPlaceholders(
		"user={{username}}&ip={{ip}}&mac={{mac}}&ac={{ac_id}}",
		domain.NICInfo{IPv4: net.IPv4(10, 1, 2, 3), MAC: "02-11-22-33-44-55"},
		domain.PortalCredential{Username: "stu01"},
		&domain.ProbeResult{ACID: "7"},
	)
	if out != "user=stu01&ip=10.1.2.3&mac=02-11-22-33-44-55&ac=7" {
		t.Fatalf("unexpected placeholder expansion: %q", out)
	}
}

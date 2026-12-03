//go:build windows

package portal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"

	"hydramux/internal/domain"
)

// EncryptDPAPI protects plaintext bytes using Windows CryptProtectData (current user scope).
func EncryptDPAPI(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	in := windows.DataBlob{Size: uint32(len(plain)), Data: &plain[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, 0, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))

	buf := unsafe.Slice(out.Data, out.Size)
	cp := make([]byte, len(buf))
	copy(cp, buf)
	return cp, nil
}

// DecryptDPAPI unprotects bytes encrypted by EncryptDPAPI.
func DecryptDPAPI(cipher []byte) ([]byte, error) {
	if len(cipher) == 0 {
		return nil, nil
	}
	in := windows.DataBlob{Size: uint32(len(cipher)), Data: &cipher[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, 0, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))

	buf := unsafe.Slice(out.Data, out.Size)
	cp := make([]byte, len(buf))
	copy(cp, buf)
	return cp, nil
}

// SaveEncryptedCredentials encrypts credentials with DPAPI and writes them to path.
func SaveEncryptedCredentials(path string, creds []domain.PortalCredential) error {
	raw, err := json.Marshal(creds)
	if err != nil {
		return err
	}
	enc, err := EncryptDPAPI(raw)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, enc, 0600)
}

// LoadEncryptedCredentials reads and DPAPI-decrypts credentials from path.
func LoadEncryptedCredentials(path string) ([]domain.PortalCredential, error) {
	enc, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	raw, err := DecryptDPAPI(enc)
	if err != nil {
		return nil, err
	}
	var creds []domain.PortalCredential
	if err := json.Unmarshal(raw, &creds); err != nil {
		return nil, err
	}
	return creds, nil
}

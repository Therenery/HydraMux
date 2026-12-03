//go:build !windows

package portal

import (
	"fmt"

	"hydramux/internal/domain"
)

func EncryptDPAPI(plain []byte) ([]byte, error) {
	return nil, fmt.Errorf("DPAPI is only supported on Windows")
}

func DecryptDPAPI(cipher []byte) ([]byte, error) {
	return nil, fmt.Errorf("DPAPI is only supported on Windows")
}

func SaveEncryptedCredentials(path string, creds []domain.PortalCredential) error {
	return fmt.Errorf("DPAPI is only supported on Windows")
}

func LoadEncryptedCredentials(path string) ([]domain.PortalCredential, error) {
	return nil, fmt.Errorf("DPAPI is only supported on Windows")
}

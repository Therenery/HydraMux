package hyperv

import (
	"crypto/rand"
	"fmt"
)

var localUnicastPrefixes = [4]byte{0x02, 0x06, 0x0A, 0x0E}

// GenerateSpoofedMAC returns a random locally administered unicast MAC address
// (first octet 02/06/0A/0E, avoiding Hyper-V's default 00-15-5D OUI)
// formatted as 12 uppercase hex characters for Set-VMNetworkAdapter -StaticMacAddress.
func GenerateSpoofedMAC() (string, error) {
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[0] = localUnicastPrefixes[int(raw[0])%len(localUnicastPrefixes)]
	// Guard against accidental 00-15-5D (already impossible due to prefix, kept for clarity).
	if raw[0] == 0x00 && raw[1] == 0x15 && raw[2] == 0x5D {
		raw[0] = 0x02
	}
	return fmt.Sprintf("%02X%02X%02X%02X%02X%02X", raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]), nil
}

// FormatMACColon formats a 12-hex-char MAC string as AA:BB:CC:DD:EE:FF.
func FormatMACColon(mac12 string) string {
	if len(mac12) != 12 {
		return mac12
	}
	return fmt.Sprintf("%s:%s:%s:%s:%s:%s",
		mac12[0:2], mac12[2:4], mac12[4:6], mac12[6:8], mac12[8:10], mac12[10:12])
}

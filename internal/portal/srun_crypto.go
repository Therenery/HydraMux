package portal

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
)

// SRunCustomAlphabet is the shuffled Base64 alphabet used by BitSrunLoginGo / SRun portals.
const SRunCustomAlphabet = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"

var srunEncoding = base64.NewEncoding(SRunCustomAlphabet).WithPadding('=')

// CustomBase64Encode encodes raw bytes using the SRun custom Base64 alphabet.
func CustomBase64Encode(data []byte) string {
	return srunEncoding.EncodeToString(data)
}

func strToLong(msg string, appendLen bool) []uint32 {
	n := len(msg)
	var res []uint32
	for i := 0; i < n; i += 4 {
		var v uint32
		for j := 0; j < 4 && i+j < n; j++ {
			v |= uint32(msg[i+j]) << (8 * j)
		}
		res = append(res, v)
	}
	if appendLen {
		res = append(res, uint32(n))
	}
	return res
}

func longToStr(v []uint32, includeLen bool) []byte {
	n := len(v)
	c := uint32(n-1) << 2
	if includeLen {
		m := v[n-1]
		if m < c-3 || m > c {
			return nil
		}
		c = m
	}
	out := make([]byte, n*4)
	for i := 0; i < n; i++ {
		out[i*4] = byte(v[i] & 0xff)
		out[i*4+1] = byte((v[i] >> 8) & 0xff)
		out[i*4+2] = byte((v[i] >> 16) & 0xff)
		out[i*4+3] = byte((v[i] >> 24) & 0xff)
	}
	if includeLen {
		return out[:c]
	}
	return out
}

// XEncode implements the XXTEA-based SRun payload encryption aligned with BitSrunLoginGo.
func XEncode(msg, key string) []byte {
	if msg == "" {
		return nil
	}
	v := strToLong(msg, true)
	k := strToLong(key, false)
	for len(k) < 4 {
		k = append(k, 0)
	}

	n := len(v) - 1
	z := v[n]
	y := v[0]
	c := uint32(0x86014019 | 0x183639A0) // 0x9E3779B9
	q := int(math.Floor(6 + 52/float64(n+1)))
	var d uint32

	for q > 0 {
		q--
		d += c
		e := (d >> 2) & 3
		for p := 0; p < n; p++ {
			y = v[p+1]
			m := (z>>5 ^ y<<2) + ((y>>3 ^ z<<4) ^ (d ^ y)) + (k[(uint32(p)&3)^e] ^ z)
			v[p] += m
			z = v[p]
		}
		y = v[0]
		m := (z>>5 ^ y<<2) + ((y>>3 ^ z<<4) ^ (d ^ y)) + (k[(uint32(n)&3)^e] ^ z)
		v[n] += m
		z = v[n]
	}
	return longToStr(v, false)
}

// HMACMD5 computes hex(HMAC-MD5(key=token, msg=password)).
func HMACMD5(password, token string) string {
	mac := hmac.New(md5.New, []byte(token))
	mac.Write([]byte(password))
	return hex.EncodeToString(mac.Sum(nil))
}

// BuildSRunInfo constructs the "{SRBX1}..." encrypted info parameter.
func BuildSRunInfo(username, password, ip, acID, token string) (string, error) {
	payload := struct {
		Username string `json:"username"`
		Password string `json:"password"`
		IP       string `json:"ip"`
		Acid     string `json:"acid"`
		EncVer   string `json:"enc_ver"`
	}{
		Username: username,
		Password: password,
		IP:       ip,
		Acid:     acID,
		EncVer:   "srun_bx1",
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	enc := XEncode(string(raw), token)
	return "{SRBX1}" + CustomBase64Encode(enc), nil
}

// BuildSRunChecksum computes the SHA-1 checksum in BitSrunLoginGo concatenation order.
func BuildSRunChecksum(token, username, hmd5, acID, ip, n, typ, info string) string {
	chkstr := token + username +
		token + hmd5 +
		token + acID +
		token + ip +
		token + n +
		token + typ +
		token + info
	sum := sha1.Sum([]byte(chkstr))
	return hex.EncodeToString(sum[:])
}

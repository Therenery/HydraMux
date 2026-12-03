package portal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"hydramux/internal/domain"
)

// ErrMaxDevicesReached indicates the campus account has hit its online device limit.
var ErrMaxDevicesReached = errors.New("campus account online device limit reached")

// SRunAuthenticator implements the SRun (深澜) captive portal protocol bound to a specific NIC.
type SRunAuthenticator struct {
	GatewayOverride string
	ACIDOverride    string
	ProbeURL        string
}

func (a *SRunAuthenticator) Name() string { return "srun" }

func (a *SRunAuthenticator) Probe(ctx context.Context, nic domain.NICInfo) (*domain.ProbeResult, error) {
	res, err := ProbeNIC(ctx, nic, a.ProbeURL)
	if res != nil {
		if a.GatewayOverride != "" {
			res.GatewayHost = strings.TrimRight(a.GatewayOverride, "/")
		}
		if a.ACIDOverride != "" {
			res.ACID = a.ACIDOverride
		}
	}
	return res, err
}

func (a *SRunAuthenticator) Login(ctx context.Context, nic domain.NICInfo, cred domain.PortalCredential, probe *domain.ProbeResult) error {
	gw, acID, ip := a.resolveParams(nic, probe)
	if gw == "" {
		return fmt.Errorf("missing SRun gateway URL (probe did not detect redirect and no override set)")
	}
	if acID == "" {
		acID = "1"
	}

	client, err := NewBoundHTTPClient(nic, 10*time.Second)
	if err != nil {
		return err
	}

	token, detectedIP, err := a.getChallenge(ctx, client, gw, cred.Username, ip)
	if err != nil {
		return err
	}
	if detectedIP != "" {
		ip = detectedIP
	}

	const nVal = "200"
	const typeVal = "1"

	hmd5 := HMACMD5(cred.Password, token)
	info, err := BuildSRunInfo(cred.Username, cred.Password, ip, acID, token)
	if err != nil {
		return err
	}
	chksum := BuildSRunChecksum(token, cred.Username, hmd5, acID, ip, nVal, typeVal, info)

	q := url.Values{}
	q.Set("callback", fmt.Sprintf("jQuery1124_%d", time.Now().UnixMilli()))
	q.Set("action", "login")
	q.Set("username", cred.Username)
	q.Set("password", "{MD5}"+hmd5)
	q.Set("ac_id", acID)
	q.Set("ip", ip)
	q.Set("chksum", chksum)
	q.Set("info", info)
	q.Set("n", nVal)
	q.Set("type", typeVal)
	q.Set("os", "Windows 10")
	q.Set("name", "Windows")
	q.Set("double_stack", "0")
	q.Set("_", fmt.Sprintf("%d", time.Now().UnixMilli()))

	respMap, err := a.doJSONP(ctx, client, gw+"/cgi-bin/srun_portal?"+q.Encode())
	if err != nil {
		return err
	}
	return classifySRunResult(respMap)
}

func (a *SRunAuthenticator) Logout(ctx context.Context, nic domain.NICInfo, cred domain.PortalCredential, probe *domain.ProbeResult) error {
	gw, acID, ip := a.resolveParams(nic, probe)
	if gw == "" {
		return fmt.Errorf("missing SRun gateway URL for logout")
	}
	if acID == "" {
		acID = "1"
	}
	client, err := NewBoundHTTPClient(nic, 10*time.Second)
	if err != nil {
		return err
	}

	q := url.Values{}
	q.Set("callback", fmt.Sprintf("jQuery1124_%d", time.Now().UnixMilli()))
	q.Set("action", "logout")
	q.Set("username", cred.Username)
	q.Set("ip", ip)
	q.Set("ac_id", acID)

	_, err = a.doJSONP(ctx, client, gw+"/cgi-bin/srun_portal?"+q.Encode())
	return err
}

func (a *SRunAuthenticator) resolveParams(nic domain.NICInfo, probe *domain.ProbeResult) (gw, acID, ip string) {
	if probe != nil {
		gw = probe.GatewayHost
		acID = probe.ACID
		ip = probe.DetectedIP
	}
	if a.GatewayOverride != "" {
		gw = a.GatewayOverride
	}
	if a.ACIDOverride != "" {
		acID = a.ACIDOverride
	}
	if gw != "" && !strings.HasPrefix(gw, "http://") && !strings.HasPrefix(gw, "https://") {
		gw = "http://" + gw
	}
	gw = strings.TrimRight(gw, "/")
	if ip == "" && nic.IPv4 != nil {
		ip = nic.IPv4.String()
	}
	return gw, acID, ip
}

func (a *SRunAuthenticator) getChallenge(ctx context.Context, client *http.Client, gw, username, ip string) (string, string, error) {
	q := url.Values{}
	q.Set("callback", fmt.Sprintf("jQuery1124_%d", time.Now().UnixMilli()))
	q.Set("username", username)
	q.Set("ip", ip)
	q.Set("_", fmt.Sprintf("%d", time.Now().UnixMilli()))

	respMap, err := a.doJSONP(ctx, client, gw+"/cgi-bin/get_challenge?"+q.Encode())
	if err != nil {
		return "", "", fmt.Errorf("srun get_challenge: %w", err)
	}
	token, _ := respMap["challenge"].(string)
	if token == "" {
		return "", "", fmt.Errorf("srun get_challenge missing token: %v", respMap)
	}
	clientIP, _ := respMap["client_ip"].(string)
	return token, clientIP, nil
}

func (a *SRunAuthenticator) doJSONP(ctx context.Context, client *http.Client, targetURL string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	return parseJSONP(string(raw))
}

func parseJSONP(body string) (map[string]any, error) {
	start := strings.IndexByte(body, '(')
	end := strings.LastIndexByte(body, ')')
	if start >= 0 && end > start {
		body = body[start+1 : end]
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(body)), &out); err != nil {
		return nil, fmt.Errorf("invalid srun jsonp %q: %w", body, err)
	}
	return out, nil
}

func classifySRunResult(m map[string]any) error {
	if res, _ := m["res"].(string); res == "ok" {
		return nil
	}
	if ecode, _ := m["ecode"].(string); ecode == "0" {
		return nil
	}
	errStr, _ := m["error"].(string)
	errMsg, _ := m["error_msg"].(string)
	combined := strings.ToLower(errStr + " " + errMsg)

	if strings.Contains(combined, "online_num_error") ||
		strings.Contains(combined, "e2901") ||
		strings.Contains(combined, "e2616") ||
		strings.Contains(combined, "max online") ||
		strings.Contains(combined, "already online") ||
		strings.Contains(errMsg, "在线") {
		return fmt.Errorf("%w: %s (%s)", ErrMaxDevicesReached, errStr, errMsg)
	}
	return fmt.Errorf("srun login rejected: error=%q msg=%q", errStr, errMsg)
}

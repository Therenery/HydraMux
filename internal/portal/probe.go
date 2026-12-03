package portal

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"hydramux/internal/domain"
	"hydramux/internal/mux"
)

const (
	defaultProbeURL      = "http://www.msftconnecttest.com/connecttest.txt"
	expectedProbeSnippet = "Microsoft Connect Test"
)

var (
	reJSRedirect = regexp.MustCompile(`(?i)location(?:\.href)?\s*=\s*['"]([^'"]+)['"]`)
	reACID       = regexp.MustCompile(`(?:ac_id|acid)=([0-9]+)`)
)

// NewBoundHTTPClient creates an http.Client forced out through the specified NIC
// without following redirects so captive portal hijacks are captured cleanly.
func NewBoundHTTPClient(nic domain.NICInfo, timeout time.Duration) (*http.Client, error) {
	if nic.IPv4 == nil {
		return nil, fmt.Errorf("NIC %s (ifIndex=%d) has no IPv4", nic.Alias, nic.IfIndex)
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   timeout,
		LocalAddr: &net.TCPAddr{IP: nic.IPv4, Port: 0},
		Control:   mux.BindControl(nic.IfIndex, false),
	}
	tr := &http.Transport{
		DialContext:       dialer.DialContext,
		DisableKeepAlives: true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// ProbeNIC checks whether nic can reach the public internet or is intercepted by a captive portal.
func ProbeNIC(ctx context.Context, nic domain.NICInfo, probeURL string) (*domain.ProbeResult, error) {
	if nic.IPv4 == nil {
		return &domain.ProbeResult{
			IfIndex: nic.IfIndex,
			State:   domain.AuthStateOffline,
			Message: "no IPv4 address assigned",
		}, nil
	}
	if probeURL == "" {
		probeURL = defaultProbeURL
	}

	client, err := NewBoundHTTPClient(nic, 6*time.Second)
	if err != nil {
		return &domain.ProbeResult{
			IfIndex: nic.IfIndex,
			State:   domain.AuthStateOffline,
			Message: err.Error(),
		}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Microsoft NCSI")

	resp, err := client.Do(req)
	if err != nil {
		return &domain.ProbeResult{
			IfIndex: nic.IfIndex,
			State:   domain.AuthStateOffline,
			Message: err.Error(),
		}, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := resp.Header.Get("Location")
		gw, acid := parsePortalRedirect(loc)
		return &domain.ProbeResult{
			IfIndex:     nic.IfIndex,
			State:       domain.AuthStatePortalRequired,
			RedirectURL: loc,
			GatewayHost: gw,
			ACID:        acid,
			DetectedIP:  nic.IPv4.String(),
			Message:     fmt.Sprintf("HTTP %d redirect to portal", resp.StatusCode),
		}, nil
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	body := string(bodyBytes)

	if resp.StatusCode == http.StatusOK && strings.Contains(body, expectedProbeSnippet) {
		return &domain.ProbeResult{
			IfIndex:    nic.IfIndex,
			State:      domain.AuthStateOnline,
			DetectedIP: nic.IPv4.String(),
			Message:    "direct internet reachable",
		}, nil
	}

	// Many campus portals return HTTP 200 with a JS redirect page instead of 302.
	if m := reJSRedirect.FindStringSubmatch(body); len(m) > 1 {
		gw, acid := parsePortalRedirect(m[1])
		return &domain.ProbeResult{
			IfIndex:     nic.IfIndex,
			State:       domain.AuthStatePortalRequired,
			RedirectURL: m[1],
			GatewayHost: gw,
			ACID:        acid,
			DetectedIP:  nic.IPv4.String(),
			Message:     "JS portal redirect detected",
		}, nil
	}

	return &domain.ProbeResult{
		IfIndex:    nic.IfIndex,
		State:      domain.AuthStatePortalRequired,
		DetectedIP: nic.IPv4.String(),
		Message:    fmt.Sprintf("unexpected HTTP %d probe response", resp.StatusCode),
	}, nil
}

func parsePortalRedirect(rawURL string) (gatewayHost, acID string) {
	u, err := url.Parse(rawURL)
	if err == nil && u.Host != "" {
		gatewayHost = u.Scheme + "://" + u.Host
		if gatewayHost == "://" {
			gatewayHost = "http://" + u.Host
		}
		if q := u.Query().Get("ac_id"); q != "" {
			acID = q
		} else if q := u.Query().Get("acid"); q != "" {
			acID = q
		}
	}
	if acID == "" {
		if m := reACID.FindStringSubmatch(rawURL); len(m) > 1 {
			acID = m[1]
		}
	}
	return gatewayHost, acID
}

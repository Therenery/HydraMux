package portal

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"hydramux/internal/domain"
)

// GenericHTTPTemplate describes a customizable HTTP request for non-SRun captive portals.
type GenericHTTPTemplate struct {
	Method       string            `json:"method"`
	LoginURL     string            `json:"loginUrl"`
	LogoutURL    string            `json:"logoutUrl,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	BodyTemplate string            `json:"bodyTemplate,omitempty"`
	SuccessMatch string            `json:"successMatch,omitempty"`
}

// GenericHTTPAuthenticator executes user-defined HTTP portal login/logout templates bound to a NIC.
type GenericHTTPAuthenticator struct {
	Template GenericHTTPTemplate
	ProbeURL string
}

func (g *GenericHTTPAuthenticator) Name() string { return "generic_http" }

func (g *GenericHTTPAuthenticator) Probe(ctx context.Context, nic domain.NICInfo) (*domain.ProbeResult, error) {
	return ProbeNIC(ctx, nic, g.ProbeURL)
}

func (g *GenericHTTPAuthenticator) Login(ctx context.Context, nic domain.NICInfo, cred domain.PortalCredential, probe *domain.ProbeResult) error {
	return g.execTemplate(ctx, nic, cred, probe, g.Template.LoginURL)
}

func (g *GenericHTTPAuthenticator) Logout(ctx context.Context, nic domain.NICInfo, cred domain.PortalCredential, probe *domain.ProbeResult) error {
	if g.Template.LogoutURL == "" {
		return nil
	}
	return g.execTemplate(ctx, nic, cred, probe, g.Template.LogoutURL)
}

func (g *GenericHTTPAuthenticator) execTemplate(
	ctx context.Context,
	nic domain.NICInfo,
	cred domain.PortalCredential,
	probe *domain.ProbeResult,
	rawURL string,
) error {
	if rawURL == "" {
		return fmt.Errorf("generic portal URL is empty")
	}
	client, err := NewBoundHTTPClient(nic, 10*time.Second)
	if err != nil {
		return err
	}

	targetURL := expandPlaceholders(rawURL, nic, cred, probe)
	bodyStr := expandPlaceholders(g.Template.BodyTemplate, nic, cred, probe)

	method := strings.ToUpper(strings.TrimSpace(g.Template.Method))
	if method == "" {
		method = http.MethodPost
	}

	var bodyReader io.Reader
	if bodyStr != "" && method != http.MethodGet {
		bodyReader = strings.NewReader(bodyStr)
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return err
	}
	for k, v := range g.Template.Headers {
		req.Header.Set(k, expandPlaceholders(v, nic, cred, probe))
	}
	if method == http.MethodPost && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	respText := string(respBytes)
	if resp.StatusCode >= 400 {
		return fmt.Errorf("generic portal HTTP %d: %s", resp.StatusCode, respText)
	}
	if g.Template.SuccessMatch != "" && !strings.Contains(respText, g.Template.SuccessMatch) {
		return fmt.Errorf("generic portal response missing %q", g.Template.SuccessMatch)
	}
	return nil
}

func expandPlaceholders(tmpl string, nic domain.NICInfo, cred domain.PortalCredential, probe *domain.ProbeResult) string {
	ip := ""
	if nic.IPv4 != nil {
		ip = nic.IPv4.String()
	}
	gw, acid := "", ""
	if probe != nil {
		gw = probe.GatewayHost
		acid = probe.ACID
	}
	r := strings.NewReplacer(
		"{{username}}", cred.Username,
		"{{password}}", cred.Password,
		"{{ip}}", ip,
		"{{mac}}", nic.MAC,
		"{{gateway}}", gw,
		"{{ac_id}}", acid,
	)
	return r.Replace(tmpl)
}

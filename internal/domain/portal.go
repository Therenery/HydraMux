package domain

import "context"

// ProbeResult captures the outcome of a per-interface captive portal probe.
type ProbeResult struct {
	IfIndex     uint32    `json:"ifIndex"`
	State       AuthState `json:"state"`
	RedirectURL string    `json:"redirectUrl,omitempty"`
	GatewayHost string    `json:"gatewayHost,omitempty"`
	ACID        string    `json:"acId,omitempty"`
	DetectedIP  string    `json:"detectedIp,omitempty"`
	Message     string    `json:"message,omitempty"`
}

// PortalCredential holds DPAPI-decrypted credentials for a campus network account.
type PortalCredential struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
	MaxSlots int    `json:"maxSlots"`
}

// PortalAuthenticator performs captive portal login/logout bound to a specific NIC.
type PortalAuthenticator interface {
	Name() string
	Probe(ctx context.Context, nic NICInfo) (*ProbeResult, error)
	Login(ctx context.Context, nic NICInfo, cred PortalCredential, probe *ProbeResult) error
	Logout(ctx context.Context, nic NICInfo, cred PortalCredential, probe *ProbeResult) error
}

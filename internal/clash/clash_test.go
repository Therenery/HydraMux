package clash

import (
	"strings"
	"testing"
)

func TestGenerateJSOverride(t *testing.T) {
	js := GenerateJSOverride(ScriptOptions{
		SOCKS5Port:      10800,
		RouteDirect:     true,
		PortalGatewayIP: "172.16.1.1",
		HealthInterval:  20,
	})
	for _, want := range []string{
		`name: "HydraMux"`,
		`port: 10800`,
		`udp: true`,
		`name: "HydraMux-Fallback"`,
		`"dialer-proxy": "HydraMux-Fallback"`,
		`IP-CIDR,172.16.1.1/32,DIRECT,no-resolve`,
		`PROCESS-NAME,hydramux-ui.exe,DIRECT`,
	} {
		if !strings.Contains(js, want) {
			t.Fatalf("generated JS missing %q", want)
		}
	}
}

func TestGenerateYAMLSnippet(t *testing.T) {
	yml := GenerateYAMLSnippet(ScriptOptions{SOCKS5Port: 10800, HealthInterval: 25})
	if !strings.Contains(yml, "type: socks5") || !strings.Contains(yml, "type: fallback") {
		t.Fatalf("unexpected YAML snippet:\n%s", yml)
	}
}

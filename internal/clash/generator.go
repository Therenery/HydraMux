package clash

import (
	"fmt"
	"strings"
)

// ScriptOptions configures the generated Clash Verge Rev / Mihomo Party override script.
type ScriptOptions struct {
	SOCKS5Port       int    `json:"socks5Port"`
	RouteDirect      bool   `json:"routeDirect"`
	PortalGatewayIP  string `json:"portalGatewayIp,omitempty"`
	HealthInterval   int    `json:"healthInterval"` // seconds, 15-30s recommended
}

// GenerateJSOverride produces a Clash Verge Rev / Mihomo Party global JS extension script.
func GenerateJSOverride(opts ScriptOptions) string {
	if opts.SOCKS5Port <= 0 {
		opts.SOCKS5Port = 10800
	}
	if opts.HealthInterval < 15 || opts.HealthInterval > 30 {
		opts.HealthInterval = 20
	}

	portalRule := ""
	if gw := strings.TrimSpace(opts.PortalGatewayIP); gw != "" {
		portalRule = fmt.Sprintf(`    "IP-CIDR,%s/32,DIRECT,no-resolve",`+"\n", gw)
	}

	directBlock := ""
	if opts.RouteDirect {
		directBlock = fmt.Sprintf(`
  // 将普通 DIRECT 流量也经由 HydraMux 聚合出口，同时排除本程序、私有网段与校园网认证网关以防回环
  const bypassRules = [
    "PROCESS-NAME,hydramux-ui.exe,DIRECT",
    "PROCESS-NAME,hydramux-helper.exe,DIRECT",
    "PROCESS-NAME,hydramux-cli.exe,DIRECT",
%s    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"
  ];
  const rewritten = (config.rules || []).map((r) =>
    r.endsWith(",DIRECT") ? r.replace(/,DIRECT$/, ",HydraMux-Fallback") : r
  );
  config.rules = [...bypassRules, ...rewritten];`, portalRule)
	}

	return fmt.Sprintf(`// HydraMux 自动生成的 Clash Verge Rev / Mihomo Party 全局扩展脚本
function main(config) {
  config.proxies = config.proxies || [];
  config["proxy-groups"] = config["proxy-groups"] || [];

  const muxNode = {
    name: "HydraMux",
    type: "socks5",
    server: "127.0.0.1",
    port: %d,
    udp: true
  };

  // 为所有外部代理节点注入 dialer-proxy，使其底层流量经由 HydraMux 多网卡聚合出口
  config.proxies = config.proxies
    .filter((p) => p && p.name !== "HydraMux")
    .map((p) => ({ ...p, "dialer-proxy": "HydraMux-Fallback" }));
  config.proxies.push(muxNode);

  const fallbackGroup = {
    name: "HydraMux-Fallback",
    type: "fallback",
    proxies: ["HydraMux", "DIRECT"],
    url: "http://www.gstatic.com/generate_204",
    interval: %d
  };

  config["proxy-groups"] = config["proxy-groups"].filter((g) => g && g.name !== "HydraMux-Fallback");
  config["proxy-groups"].unshift(fallbackGroup);
%s
  return config;
}
`, opts.SOCKS5Port, opts.HealthInterval, directBlock)
}

// GenerateYAMLSnippet produces a raw Mihomo YAML configuration snippet for manual profiles.
func GenerateYAMLSnippet(opts ScriptOptions) string {
	if opts.SOCKS5Port <= 0 {
		opts.SOCKS5Port = 10800
	}
	if opts.HealthInterval < 15 || opts.HealthInterval > 30 {
		opts.HealthInterval = 20
	}

	return fmt.Sprintf(`proxies:
  - name: HydraMux
    type: socks5
    server: 127.0.0.1
    port: %d
    udp: true
  # 在您原有的机场节点下添加:
  # dialer-proxy: HydraMux-Fallback

proxy-groups:
  - name: HydraMux-Fallback
    type: fallback
    proxies:
      - HydraMux
      - DIRECT
    url: http://www.gstatic.com/generate_204
    interval: %d
`, opts.SOCKS5Port, opts.HealthInterval)
}

//go:build windows

package clash

import (
	"bytes"
	"net"
	"os/exec"
	"strings"
)

// ConflictReport summarizes running proxy/VPN processes and TUN interfaces.
type ConflictReport struct {
	Processes     []string `json:"processes"`
	TUNInterfaces []string `json:"tunInterfaces"`
	HasClash      bool     `json:"hasClash"`
	HasConflict   bool     `json:"hasConflict"`
}

var knownConflictTargets = []string{
	"mihomo", "clash-verge", "clash", "flclash", "v2rayn", "uu", "leishen",
}

// DetectConflicts scans local processes and network interfaces for Clash/VPN/TUN conflicts.
func DetectConflicts() ConflictReport {
	var rep ConflictReport

	cmd := exec.Command("tasklist", "/FO", "CSV", "/NH")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err == nil {
		lower := strings.ToLower(out.String())
		seen := map[string]bool{}
		for _, line := range strings.Split(lower, "\n") {
			fields := strings.Split(line, ",")
			if len(fields) == 0 {
				continue
			}
			proc := strings.Trim(fields[0], "\" \r\n")
			for _, kw := range knownConflictTargets {
				if strings.Contains(proc, kw) && !seen[proc] {
					seen[proc] = true
					rep.Processes = append(rep.Processes, proc)
					if strings.Contains(proc, "clash") || strings.Contains(proc, "mihomo") {
						rep.HasClash = true
					}
				}
			}
		}
	}

	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			ln := strings.ToLower(iface.Name)
			if strings.Contains(ln, "mihomo") || strings.Contains(ln, "clash") ||
				strings.Contains(ln, "meta") || strings.Contains(ln, "wintun") || strings.Contains(ln, "utun") {
				rep.TUNInterfaces = append(rep.TUNInterfaces, iface.Name)
			}
		}
	}

	rep.HasConflict = len(rep.Processes) > 0 || len(rep.TUNInterfaces) > 0
	return rep
}

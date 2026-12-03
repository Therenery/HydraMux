//go:build windows

package hyperv

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var safeIdentRe = regexp.MustCompile(`^[a-zA-Z0-9 _\-\.\(\)]+$`)

func sanitizePSArg(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || !safeIdentRe.MatchString(s) {
		return "", fmt.Errorf("unsafe identifier %q", s)
	}
	return strings.ReplaceAll(s, "'", "''"), nil
}

// Manager implements domain.HyperVManager using Windows PowerShell Hyper-V cmdlets.
type Manager struct{}

// NewManager creates a Hyper-V Manager.
func NewManager() *Manager {
	return &Manager{}
}

func runPS(ctx context.Context, script string) (string, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe",
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		return strings.TrimSpace(stdout.String()), fmt.Errorf("powershell error: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

// CheckEnvironment verifies whether Hyper-V PowerShell cmdlets and platform feature are enabled.
func (m *Manager) CheckEnvironment(ctx context.Context) (bool, string, error) {
	script := `
$cmd = Get-Command New-VMSwitch -ErrorAction SilentlyContinue
if (-not $cmd) { Write-Output "MISSING_CMDLET"; exit 0 }
$feat = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -ErrorAction SilentlyContinue
if ($feat -and $feat.State -eq 'Enabled') { Write-Output "READY"; exit 0 }
Write-Output ("FEATURE_STATE:" + ($feat.State))
`
	out, err := runPS(ctx, script)
	if err != nil {
		return false, "需以管理员权限运行或未启用 Hyper-V 平台：" + err.Error(), err
	}
	if strings.Contains(out, "READY") {
		return true, "Hyper-V 平台与虚拟交换机能力已就绪", nil
	}
	if strings.Contains(out, "MISSING_CMDLET") {
		return false, "未检测到 Hyper-V PowerShell 模块，请在「启用或关闭 Windows 功能」中勾选 Hyper-V 并重启。", nil
	}
	return false, fmt.Sprintf("Hyper-V 状态异常 (%s)，请先启用 Hyper-V 平台并重启。", out), nil
}

// CreateExternalSwitch binds adapterName to an External vSwitch with ManagementOS enabled.
func (m *Manager) CreateExternalSwitch(ctx context.Context, adapterName, switchName string) error {
	safeAdapter, err := sanitizePSArg(adapterName)
	if err != nil {
		return err
	}
	safeSwitch, err := sanitizePSArg(switchName)
	if err != nil {
		return err
	}

	script := fmt.Sprintf(`
$existing = Get-VMSwitch -Name '%s' -ErrorAction SilentlyContinue
if (-not $existing) {
  New-VMSwitch -Name '%s' -NetAdapterName '%s' -AllowManagementOS $true -ErrorAction Stop | Out-Null
}
$alias = "vEthernet (%s)"
Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -InterfaceMetric 10 -ErrorAction SilentlyContinue
`, safeSwitch, safeSwitch, safeAdapter, safeSwitch)

	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, err = runPS(cctx, script)
	return err
}

// AddFissionVNIC creates a -ManagementOS vNIC, assigns a spoofed MAC, and sets its metric (e.g. 500).
func (m *Manager) AddFissionVNIC(ctx context.Context, switchName, vnicName, macAddress string, metric uint32) error {
	safeSwitch, err := sanitizePSArg(switchName)
	if err != nil {
		return err
	}
	safeVNIC, err := sanitizePSArg(vnicName)
	if err != nil {
		return err
	}
	safeMAC, err := sanitizePSArg(strings.ReplaceAll(strings.ReplaceAll(macAddress, ":", ""), "-", ""))
	if err != nil {
		return err
	}
	if metric == 0 {
		metric = 500
	}

	script := fmt.Sprintf(`
Add-VMNetworkAdapter -ManagementOS -Name '%s' -SwitchName '%s' -ErrorAction Stop
Set-VMNetworkAdapter -ManagementOS -Name '%s' -StaticMacAddress '%s' -ErrorAction Stop
$alias = "vEthernet (%s)"
for ($i = 0; $i -lt 10; $i++) {
  if (Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue) { break }
  Start-Sleep -Milliseconds 300
}
Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -InterfaceMetric %d -ErrorAction SilentlyContinue
`, safeVNIC, safeSwitch, safeVNIC, safeMAC, safeVNIC, metric)

	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	_, err = runPS(cctx, script)
	return err
}

// RemoveFissionVNIC removes a single -ManagementOS vNIC.
func (m *Manager) RemoveFissionVNIC(ctx context.Context, vnicName string) error {
	safeVNIC, err := sanitizePSArg(vnicName)
	if err != nil {
		return err
	}
	script := fmt.Sprintf(`Remove-VMNetworkAdapter -ManagementOS -Name '%s' -Confirm:$false -ErrorAction SilentlyContinue`, safeVNIC)
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, err = runPS(cctx, script)
	return err
}

// RollbackAll destroys all vNICs and the External vSwitch recorded in snapshotPath.
func (m *Manager) RollbackAll(ctx context.Context, snapshotPath string) error {
	snap, err := LoadSnapshot(snapshotPath)
	if err != nil {
		return err
	}

	for _, vnic := range snap.CreatedVNICs {
		_ = m.RemoveFissionVNIC(ctx, vnic)
	}

	if snap.SwitchName != "" {
		safeSwitch, sErr := sanitizePSArg(snap.SwitchName)
		if sErr == nil {
			script := fmt.Sprintf(`Remove-VMSwitch -Name '%s' -Force -ErrorAction SilentlyContinue`, safeSwitch)
			_, _ = runPS(ctx, script)
		}
	}

	if snap.PhysicalAdapterName != "" && snap.OriginalMetric > 0 {
		if safeAdapter, sErr := sanitizePSArg(snap.PhysicalAdapterName); sErr == nil {
			script := fmt.Sprintf(`Set-NetIPInterface -InterfaceAlias '%s' -AddressFamily IPv4 -InterfaceMetric %d -ErrorAction SilentlyContinue`,
				safeAdapter, snap.OriginalMetric)
			_, _ = runPS(ctx, script)
		}
	}

	return ClearSnapshot(snapshotPath)
}

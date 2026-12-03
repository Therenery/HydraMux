package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"hydramux/internal/clash"
	"hydramux/internal/domain"
	"hydramux/internal/hyperv"
	"hydramux/internal/mux"
	"hydramux/internal/portal"
	"hydramux/internal/privilege"
)

// TelemetrySnapshot is pushed/polled to the React dashboard.
type TelemetrySnapshot struct {
	Running         bool                    `json:"running"`
	Mode            string                  `json:"mode"` // "clash" | "standalone"
	TotalRxBps      uint64                  `json:"totalRxBps"`
	TotalTxBps      uint64                  `json:"totalTxBps"`
	TotalActiveConn int64                   `json:"totalActiveConn"`
	NICs            []NICTelemetryRow       `json:"nics"`
	Conflicts       clash.ConflictReport    `json:"conflicts"`
	FissionLogs     []hyperv.FissionStepEvent `json:"fissionLogs"`
}

// NICTelemetryRow combines NIC metadata and live throughput.
type NICTelemetryRow struct {
	domain.NICInfo
	ActiveConns int64  `json:"activeConns"`
	RxBps       uint64 `json:"rxBps"`
	TxBps       uint64 `json:"txBps"`
	LatencyMs   int64  `json:"latencyMs"`
}

// ClashScripts bundles generated JS override and YAML snippets.
type ClashScripts struct {
	JSOverride  string `json:"jsOverride"`
	YAMLSnippet string `json:"yamlSnippet"`
}

// App is the Wails-bindable application controller.
type App struct {
	mu          sync.Mutex
	ctx         context.Context
	cancelMux   context.CancelFunc
	running     bool
	mode        string
	engine      *mux.Engine
	accounts    *portal.AccountPool
	auth        *portal.SRunAuthenticator
	pipeClient  *privilege.PipeClient
	proxyMgr    *clash.SystemProxyManager
	credPath    string
	snapPath    string
	prevRx      map[uint32]uint64
	prevTx      map[uint32]uint64
	lastSample  time.Time
	fissionLogs []hyperv.FissionStepEvent
}

// NewApp constructs the HydraMux desktop controller.
func NewApp() *App {
	cfgDir, _ := os.UserConfigDir()
	base := filepath.Join(cfgDir, "HydraMux")
	return &App{
		mode:       "clash",
		engine:     mux.NewEngine(domain.MuxConfig{SOCKS5Addr: "127.0.0.1:10800", HTTPAddr: "127.0.0.1:10801"}, nil),
		accounts:   portal.NewAccountPool(),
		auth:       &portal.SRunAuthenticator{},
		pipeClient: privilege.NewPipeClient(privilege.PipeName),
		proxyMgr:   clash.NewSystemProxyManager(filepath.Join(base, "proxy_snapshot.json")),
		credPath:   filepath.Join(base, "credentials.dpapi"),
		snapPath:   filepath.Join(base, "fission_snapshot.json"),
		prevRx:     make(map[uint32]uint64),
		prevTx:     make(map[uint32]uint64),
		lastSample: time.Now(),
	}
}

// Startup initializes NIC discovery and loads DPAPI-encrypted credentials.
func (a *App) Startup(ctx context.Context) {
	a.ctx = ctx
	if creds, err := portal.LoadEncryptedCredentials(a.credPath); err == nil && len(creds) > 0 {
		a.accounts.SetAccounts(creds)
	}
	a.RefreshNICs()
}

// Shutdown cleanly stops the mux engine and restores any WinINet proxy backup.
func (a *App) Shutdown(_ context.Context) {
	_ = a.StopMux()
}

// RefreshNICs enumerates active IPv4 NICs and updates the engine pool.
func (a *App) RefreshNICs() []domain.NICInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []domain.NICInfo
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		var ipv4 net.IP
		for _, ad := range addrs {
			if ipnet, ok := ad.(*net.IPNet); ok {
				if v4 := ipnet.IP.To4(); v4 != nil && !v4.IsLinkLocalUnicast() {
					ipv4 = v4
					break
				}
			}
		}
		if ipv4 == nil {
			continue
		}
		nic := domain.NICInfo{
			IfIndex:   uint32(iface.Index),
			Name:      iface.Name,
			Alias:     iface.Name,
			Type:      classifyNICType(iface.Name),
			MAC:       iface.HardwareAddr.String(),
			IPv4:      ipv4,
			Enabled:   true,
			Weight:    1,
			AuthState: domain.AuthStateOnline,
		}
		if existing, ok := a.engine.Pool.Get(nic.IfIndex); ok {
			nic.Enabled = existing.Enabled
			nic.Weight = existing.Weight
			nic.AuthState = existing.AuthState
		}
		a.engine.Pool.Upsert(nic)
		out = append(out, nic)
	}
	return out
}

// StartMux starts the local SOCKS5/HTTP engine in "clash" or "standalone" mode.
func (a *App) StartMux(mode string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.running {
		return nil
	}
	if mode == "" {
		mode = "clash"
	}
	if mode == "standalone" {
		rep := clash.DetectConflicts()
		if rep.HasConflict {
			return fmt.Errorf("检测到冲突代理或 TUN 接口 (%v)，请改用 Clash 联动模式或先关闭冲突软件", rep.Processes)
		}
		if err := a.proxyMgr.BackupAndEnable(context.Background(), "127.0.0.1:10801", ""); err != nil {
			return fmt.Errorf("启用系统代理失败: %w", err)
		}
	}

	runCtx, cancel := context.WithCancel(context.Background())
	a.cancelMux = cancel
	a.running = true
	a.mode = mode
	go func() {
		_ = a.engine.Run(runCtx)
	}()
	return nil
}

// StopMux stops the local proxy engine and restores WinINet proxy if needed.
func (a *App) StopMux() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancelMux != nil {
		a.cancelMux()
		a.cancelMux = nil
	}
	if a.mode == "standalone" {
		_ = a.proxyMgr.Restore(context.Background())
	}
	a.running = false
	return nil
}

// SetNICConfig updates participation and weight for a NIC in the pool.
func (a *App) SetNICConfig(ifIndex uint32, enabled bool, weight int) {
	if nic, ok := a.engine.Pool.Get(ifIndex); ok {
		nic.Enabled = enabled
		if weight > 0 {
			nic.Weight = weight
		}
		a.engine.Pool.Upsert(nic)
	}
}

// CheckHyperV queries the elevated helper over Named Pipe for Hyper-V readiness.
func (a *App) CheckHyperV() (bool, string) {
	ok, msg, err := a.pipeClient.HyperV().CheckEnvironment(context.Background())
	if err != nil {
		return false, "提权 Helper 未连接（请以管理员运行 hydramux-helper）：" + err.Error()
	}
	return ok, msg
}

// StartFission triggers progressive Hyper-V vNIC creation and per-NIC portal auth.
func (a *App) StartFission(adapterName string, count int, allowUnlock bool) ([]domain.NICInfo, error) {
	a.mu.Lock()
	a.fissionLogs = nil
	a.mu.Unlock()

	req := domain.HyperVFissionRequest{
		PhysicalAdapterName: adapterName,
		SwitchName:          "HydraMux-Ext",
		Count:               count,
		AllowUnlock:         allowUnlock,
		SlaveMetric:         500,
		PrimaryMetric:       10,
	}
	created, err := hyperv.FissionProgressive(
		context.Background(),
		a.pipeClient.HyperV(),
		a.auth,
		a.accounts,
		a.snapPath,
		req,
		func(ev hyperv.FissionStepEvent) {
			a.mu.Lock()
			a.fissionLogs = append(a.fissionLogs, ev)
			a.mu.Unlock()
		},
	)
	for _, n := range created {
		a.engine.Pool.Upsert(n)
	}
	return created, err
}

// RollbackFission destroys all created virtual NICs and restores the physical adapter.
func (a *App) RollbackFission() error {
	err := a.pipeClient.HyperV().RollbackAll(context.Background(), a.snapPath)
	a.RefreshNICs()
	return err
}

// SaveAccounts encrypts campus credentials with DPAPI and updates the active account pool.
func (a *App) SaveAccounts(creds []domain.PortalCredential) error {
	if err := portal.SaveEncryptedCredentials(a.credPath, creds); err != nil {
		return err
	}
	a.accounts.SetAccounts(creds)
	return nil
}

// GenerateClashScripts returns Clash Verge Rev / Mihomo Party JS and YAML snippets.
func (a *App) GenerateClashScripts(opts clash.ScriptOptions) ClashScripts {
	return ClashScripts{
		JSOverride:  clash.GenerateJSOverride(opts),
		YAMLSnippet: clash.GenerateYAMLSnippet(opts),
	}
}

// GetTelemetry returns the current dashboard telemetry snapshot.
func (a *App) GetTelemetry() TelemetrySnapshot {
	a.mu.Lock()
	now := time.Now()
	dt := now.Sub(a.lastSample).Seconds()
	if dt <= 0 {
		dt = 1
	}
	a.lastSample = now
	running := a.running
	mode := a.mode
	logs := append([]hyperv.FissionStepEvent(nil), a.fissionLogs...)
	a.mu.Unlock()

	stats := a.engine.Pool.SnapshotStats()
	rows := make([]NICTelemetryRow, 0, len(stats))
	var totalRx, totalTx uint64
	var totalConn int64

	for _, s := range stats {
		nic, ok := a.engine.Pool.Get(s.IfIndex)
		if !ok {
			continue
		}
		rxBps := uint64(float64(s.RxBytes-a.prevRx[s.IfIndex]) / dt)
		txBps := uint64(float64(s.TxBytes-a.prevTx[s.IfIndex]) / dt)
		a.prevRx[s.IfIndex] = s.RxBytes
		a.prevTx[s.IfIndex] = s.TxBytes

		totalRx += rxBps
		totalTx += txBps
		totalConn += s.ActiveConns

		rows = append(rows, NICTelemetryRow{
			NICInfo:     nic,
			ActiveConns: s.ActiveConns,
			RxBps:       rxBps,
			TxBps:       txBps,
			LatencyMs:   s.LatencyMs,
		})
	}

	return TelemetrySnapshot{
		Running:         running,
		Mode:            mode,
		TotalRxBps:      totalRx,
		TotalTxBps:      totalTx,
		TotalActiveConn: totalConn,
		NICs:            rows,
		Conflicts:       clash.DetectConflicts(),
		FissionLogs:     logs,
	}
}

func classifyNICType(name string) domain.NICType {
	ln := strings.ToLower(name)
	switch {
	case strings.Contains(ln, "vethernet"):
		return domain.NICTypeHyperVFission
	case strings.Contains(ln, "wi-fi") || strings.Contains(ln, "wlan") || strings.Contains(ln, "wireless"):
		return domain.NICTypeWiFi
	case strings.Contains(ln, "rndis") || strings.Contains(ln, "ncm") || strings.Contains(ln, "usb"):
		return domain.NICTypeUSBTethering
	case strings.Contains(ln, "ethernet") || strings.Contains(ln, "以太网"):
		return domain.NICTypePhysicalEthernet
	default:
		return domain.NICTypeUnknown
	}
}

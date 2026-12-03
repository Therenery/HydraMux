package hyperv

import (
	"context"
	"fmt"
	"net"
	"time"

	"hydramux/internal/domain"
	"hydramux/internal/portal"
)

// FissionStepEvent reports real-time progress during progressive vNIC creation.
type FissionStepEvent struct {
	Step    int    `json:"step"`
	VNIC    string `json:"vnic"`
	MAC     string `json:"mac"`
	IPv4    string `json:"ipv4,omitempty"`
	Status  string `json:"status"` // "creating", "dhcp", "auth", "online", "rolled_back"
	Message string `json:"message"`
}

// FissionProgressive creates vNICs one by one, waiting for DHCP + portal auth + connectivity check
// before moving to the next, and automatically rolls back any failed vNIC.
func FissionProgressive(
	ctx context.Context,
	hv domain.HyperVManager,
	auth domain.PortalAuthenticator,
	accounts *portal.AccountPool,
	snapshotPath string,
	req domain.HyperVFissionRequest,
	onProgress func(FissionStepEvent),
) ([]domain.NICInfo, error) {
	limit := 4
	if req.AllowUnlock && req.Count > limit {
		limit = req.Count
	}
	count := req.Count
	if count > limit {
		count = limit
	}
	if req.SwitchName == "" {
		req.SwitchName = "HydraMux-Ext"
	}
	if req.SlaveMetric == 0 {
		req.SlaveMetric = 500
	}

	snap := &FissionSnapshot{
		PhysicalAdapterName: req.PhysicalAdapterName,
		OriginalMetric:      req.PrimaryMetric,
		SwitchName:          req.SwitchName,
		CreatedAt:           time.Now(),
	}
	if err := SaveSnapshot(snapshotPath, snap); err != nil {
		return nil, err
	}

	if err := hv.CreateExternalSwitch(ctx, req.PhysicalAdapterName, req.SwitchName); err != nil {
		return nil, fmt.Errorf("create external switch: %w", err)
	}

	var created []domain.NICInfo
	for i := 1; i <= count; i++ {
		if ctx.Err() != nil {
			break
		}
		vnicName := fmt.Sprintf("HydraMux-%d", i)
		mac, err := GenerateSpoofedMAC()
		if err != nil {
			return created, err
		}

		emit := func(status, ip, msg string) {
			if onProgress != nil {
				onProgress(FissionStepEvent{
					Step: i, VNIC: vnicName, MAC: FormatMACColon(mac),
					IPv4: ip, Status: status, Message: msg,
				})
			}
		}

		emit("creating", "", "创建虚拟网卡并写入本地单播 MAC")
		if err := hv.AddFissionVNIC(ctx, req.SwitchName, vnicName, mac, req.SlaveMetric); err != nil {
			emit("rolled_back", "", "创建失败，停止裂变: "+err.Error())
			_ = hv.RemoveFissionVNIC(ctx, vnicName)
			break
		}

		emit("dhcp", "", "等待 DHCP 分配 IPv4")
		nicInfo, err := waitForVNICIPv4(ctx, "vEthernet ("+vnicName+")", 15*time.Second)
		if err != nil {
			emit("rolled_back", "", "DHCP 超时或被交换机端口安全拦截，已自动回滚该网卡")
			_ = hv.RemoveFissionVNIC(ctx, vnicName)
			break
		}
		nicInfo.Type = domain.NICTypeHyperVFission
		nicInfo.Metric = req.SlaveMetric
		nicInfo.Enabled = true
		nicInfo.Weight = 1

		emit("auth", nicInfo.IPv4.String(), "执行绑卡门户探测与认证")
		probe, _ := auth.Probe(ctx, nicInfo)
		if probe != nil && probe.State == domain.AuthStatePortalRequired {
			cred, allocErr := accounts.AllocateForNIC(nicInfo.IfIndex)
			if allocErr != nil {
				emit("rolled_back", nicInfo.IPv4.String(), "账号在线槽位已满，已回滚该网卡以防互踢")
				_ = hv.RemoveFissionVNIC(ctx, vnicName)
				break
			}
			if loginErr := auth.Login(ctx, nicInfo, cred, probe); loginErr != nil {
				accounts.ReleaseNIC(nicInfo.IfIndex)
				emit("rolled_back", nicInfo.IPv4.String(), "门户认证失败，已回滚: "+loginErr.Error())
				_ = hv.RemoveFissionVNIC(ctx, vnicName)
				break
			}
			nicInfo.AccountID = cred.ID
		}

		verify, _ := auth.Probe(ctx, nicInfo)
		if verify == nil || verify.State != domain.AuthStateOnline {
			accounts.ReleaseNIC(nicInfo.IfIndex)
			emit("rolled_back", nicInfo.IPv4.String(), "外网连通性校验未通过，已回滚该网卡")
			_ = hv.RemoveFissionVNIC(ctx, vnicName)
			break
		}

		nicInfo.AuthState = domain.AuthStateOnline
		snap.CreatedVNICs = append(snap.CreatedVNICs, vnicName)
		_ = SaveSnapshot(snapshotPath, snap)
		created = append(created, nicInfo)
		emit("online", nicInfo.IPv4.String(), "虚拟网卡已就绪并加入聚合池")
	}

	return created, nil
}

func waitForVNICIPv4(ctx context.Context, alias string, timeout time.Duration) (domain.NICInfo, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return domain.NICInfo{}, ctx.Err()
		}
		ifaces, err := net.Interfaces()
		if err == nil {
			for _, iface := range ifaces {
				if iface.Name != alias {
					continue
				}
				addrs, _ := iface.Addrs()
				for _, a := range addrs {
					if ipnet, ok := a.(*net.IPNet); ok {
						if v4 := ipnet.IP.To4(); v4 != nil && !v4.IsLinkLocalUnicast() {
							return domain.NICInfo{
								IfIndex: uint32(iface.Index),
								Name:    iface.Name,
								Alias:   iface.Name,
								MAC:     iface.HardwareAddr.String(),
								IPv4:    v4,
							}, nil
						}
					}
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return domain.NICInfo{}, fmt.Errorf("DHCP timeout for %s", alias)
}

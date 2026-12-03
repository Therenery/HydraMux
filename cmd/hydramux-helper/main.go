//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"hydramux/internal/clash"
	"hydramux/internal/hyperv"
	"hydramux/internal/privilege"
)

func main() {
	hv := hyperv.NewManager()
	appData, _ := os.UserConfigDir()
	proxySnap := filepath.Join(appData, "HydraMux", "proxy_snapshot.json")
	proxyMgr := clash.NewSystemProxyManager(proxySnap)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Printf("HydraMux elevated helper listening on %s\n", privilege.PipeName)
	err := privilege.ListenNamedPipe(ctx, privilege.PipeName, func(c context.Context, req privilege.RPCRequest) privilege.RPCResponse {
		switch req.Method {
		case "ping":
			return privilege.RPCResponse{OK: true, Message: "pong"}
		case "hyperv.check":
			ok, msg, err := hv.CheckEnvironment(c)
			if err != nil {
				return privilege.RPCResponse{OK: false, Supported: ok, Message: msg, Error: err.Error()}
			}
			return privilege.RPCResponse{OK: true, Supported: ok, Message: msg}
		case "hyperv.create_switch":
			if err := hv.CreateExternalSwitch(c, req.AdapterName, req.SwitchName); err != nil {
				return privilege.RPCResponse{OK: false, Error: err.Error()}
			}
			return privilege.RPCResponse{OK: true}
		case "hyperv.add_vnic":
			if err := hv.AddFissionVNIC(c, req.SwitchName, req.VNICName, req.MACAddress, req.Metric); err != nil {
				return privilege.RPCResponse{OK: false, Error: err.Error()}
			}
			return privilege.RPCResponse{OK: true}
		case "hyperv.remove_vnic":
			if err := hv.RemoveFissionVNIC(c, req.VNICName); err != nil {
				return privilege.RPCResponse{OK: false, Error: err.Error()}
			}
			return privilege.RPCResponse{OK: true}
		case "hyperv.rollback":
			if err := hv.RollbackAll(c, req.Snapshot); err != nil {
				return privilege.RPCResponse{OK: false, Error: err.Error()}
			}
			return privilege.RPCResponse{OK: true}
		case "proxy.enable":
			if err := proxyMgr.BackupAndEnable(c, req.ProxyAddr, req.ProxyBypass); err != nil {
				return privilege.RPCResponse{OK: false, Error: err.Error()}
			}
			return privilege.RPCResponse{OK: true}
		case "proxy.restore":
			if err := proxyMgr.Restore(c); err != nil {
				return privilege.RPCResponse{OK: false, Error: err.Error()}
			}
			return privilege.RPCResponse{OK: true}
		default:
			return privilege.RPCResponse{OK: false, Error: "unknown method: " + req.Method}
		}
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper error: %v\n", err)
		os.Exit(1)
	}
}

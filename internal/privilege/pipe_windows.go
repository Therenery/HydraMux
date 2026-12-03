//go:build windows

package privilege

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"hydramux/internal/domain"
)

// PipeClient connects from the unprivileged UI process to the elevated hydramux-helper Named Pipe.
type PipeClient struct {
	pipePath string
}

// NewPipeClient returns a Named Pipe client targeting PipeName.
func NewPipeClient(pipePath string) *PipeClient {
	if pipePath == "" {
		pipePath = PipeName
	}
	return &PipeClient{pipePath: pipePath}
}

func (c *PipeClient) call(ctx context.Context, req RPCRequest) (*RPCResponse, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(30 * time.Second)
	}
	_ = deadline

	f, err := os.OpenFile(c.pipePath, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("connect helper pipe %s: %w", c.pipePath, err)
	}
	defer f.Close()

	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')
	if _, err := f.Write(payload); err != nil {
		return nil, err
	}

	scanner := bufio.NewScanner(f)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("empty response from helper pipe")
	}
	var resp RPCResponse
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return nil, err
	}
	if !resp.OK && resp.Error != "" {
		return &resp, fmt.Errorf("%s", resp.Error)
	}
	return &resp, nil
}

func (c *PipeClient) Ping(ctx context.Context) error {
	_, err := c.call(ctx, RPCRequest{Method: "ping"})
	return err
}

func (c *PipeClient) HyperV() domain.HyperVManager { return &pipeHyperV{c: c} }
func (c *PipeClient) SystemProxy() domain.SystemProxyManager {
	return &pipeProxy{c: c}
}

type pipeHyperV struct{ c *PipeClient }

func (h *pipeHyperV) CheckEnvironment(ctx context.Context) (bool, string, error) {
	resp, err := h.c.call(ctx, RPCRequest{Method: "hyperv.check"})
	if err != nil {
		return false, "", err
	}
	return resp.Supported, resp.Message, nil
}

func (h *pipeHyperV) CreateExternalSwitch(ctx context.Context, adapterName, switchName string) error {
	_, err := h.c.call(ctx, RPCRequest{Method: "hyperv.create_switch", AdapterName: adapterName, SwitchName: switchName})
	return err
}

func (h *pipeHyperV) AddFissionVNIC(ctx context.Context, switchName, vnicName, macAddress string, metric uint32) error {
	_, err := h.c.call(ctx, RPCRequest{
		Method: "hyperv.add_vnic", SwitchName: switchName, VNICName: vnicName, MACAddress: macAddress, Metric: metric,
	})
	return err
}

func (h *pipeHyperV) RemoveFissionVNIC(ctx context.Context, vnicName string) error {
	_, err := h.c.call(ctx, RPCRequest{Method: "hyperv.remove_vnic", VNICName: vnicName})
	return err
}

func (h *pipeHyperV) RollbackAll(ctx context.Context, snapshotPath string) error {
	_, err := h.c.call(ctx, RPCRequest{Method: "hyperv.rollback", Snapshot: snapshotPath})
	return err
}

type pipeProxy struct{ c *PipeClient }

func (p *pipeProxy) BackupAndEnable(ctx context.Context, proxyAddr, bypass string) error {
	_, err := p.c.call(ctx, RPCRequest{Method: "proxy.enable", ProxyAddr: proxyAddr, ProxyBypass: bypass})
	return err
}

func (p *pipeProxy) Restore(ctx context.Context) error {
	_, err := p.c.call(ctx, RPCRequest{Method: "proxy.restore"})
	return err
}

// ListenNamedPipe creates a Windows Named Pipe server loop for cmd/hydramux-helper.
func ListenNamedPipe(ctx context.Context, pipePath string, handler func(context.Context, RPCRequest) RPCResponse) error {
	if pipePath == "" {
		pipePath = PipeName
	}
	p16, err := windows.UTF16PtrFromString(pipePath)
	if err != nil {
		return err
	}

	for {
		if ctx.Err() != nil {
			return nil
		}
		h, err := windows.CreateNamedPipe(
			p16,
			windows.PIPE_ACCESS_DUPLEX,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
			windows.PIPE_UNLIMITED_INSTANCES,
			64*1024,
			64*1024,
			0,
			nil,
		)
		if err != nil {
			return fmt.Errorf("CreateNamedPipe: %w", err)
		}

		err = windows.ConnectNamedPipe(h, nil)
		if err != nil && err != windows.ERROR_PIPE_CONNECTED {
			_ = windows.CloseHandle(h)
			continue
		}

		go func(handle windows.Handle) {
			defer windows.CloseHandle(handle)
			f := os.NewFile(uintptr(handle), pipePath)
			scanner := bufio.NewScanner(f)
			for scanner.Scan() {
				var req RPCRequest
				if uErr := json.Unmarshal(scanner.Bytes(), &req); uErr != nil {
					b, _ := json.Marshal(RPCResponse{OK: false, Error: uErr.Error()})
					_, _ = f.Write(append(b, '\n'))
					continue
				}
				resp := handler(ctx, req)
				b, _ := json.Marshal(resp)
				_, _ = f.Write(append(b, '\n'))
			}
		}(h)
	}
}

var (
	_ net.Conn
	_ unsafe.Pointer
)

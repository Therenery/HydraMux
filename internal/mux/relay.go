package mux

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"hydramux/internal/domain"
)

// dialWithRetry attempts to establish an outbound connection via the scheduler,
// retrying once on a fallback NIC if the first selected NIC fails to connect.
func dialWithRetry(
	ctx context.Context,
	sched domain.Scheduler,
	dialer domain.OutboundDialer,
	network, host string,
	port int,
) (net.Conn, *domain.NICInfo, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		nic, err := sched.SelectNIC(network, host)
		if err != nil {
			if lastErr != nil {
				return nil, nil, lastErr
			}
			return nil, nil, err
		}

		start := time.Now()
		conn, err := dialer.DialContext(ctx, nic, network, addr)
		if err == nil {
			sched.ReportSuccess(nic.IfIndex, host, time.Since(start).Milliseconds())
			return conn, nic, nil
		}

		sched.ReportFailure(nic.IfIndex, host, err)
		lastErr = err
	}
	return nil, nil, lastErr
}

// relayBidirectional copies data between client and remote until both directions finish
// and records rx/tx byte counters against ifIndex in pool.
func relayBidirectional(pool *NICPool, ifIndex uint32, client, remote net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyDir := func(dst, src net.Conn, isTx bool) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				written := 0
				for written < n {
					w, wErr := dst.Write(buf[written:n])
					if w > 0 {
						written += w
						if pool != nil {
							if isTx {
								pool.AddBytes(ifIndex, 0, uint64(w))
							} else {
								pool.AddBytes(ifIndex, uint64(w), 0)
							}
						}
					}
					if wErr != nil {
						break
					}
				}
			}
			if err != nil {
				break
			}
		}
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}

	go copyDir(remote, client, true)
	go copyDir(client, remote, false)
	wg.Wait()
}

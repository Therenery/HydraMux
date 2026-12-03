package mux

import (
	"context"
	"errors"
	"sync"
	"time"

	"hydramux/internal/domain"
)

// Engine coordinates the NICPool, Scheduler, SOCKS5Server, and HTTPProxyServer.
type Engine struct {
	Pool   *NICPool
	Sched  *WeightedLeastConnScheduler
	Dialer domain.OutboundDialer
	SOCKS5 *SOCKS5Server
	HTTP   *HTTPProxyServer
}

// NewEngine constructs a ready-to-start HydraMux aggregation engine.
func NewEngine(cfg domain.MuxConfig, dialer domain.OutboundDialer) *Engine {
	if cfg.SOCKS5Addr == "" {
		cfg.SOCKS5Addr = "127.0.0.1:10800"
	}
	if cfg.HTTPAddr == "" {
		cfg.HTTPAddr = "127.0.0.1:10801"
	}
	if dialer == nil {
		dialer = NewWindowsDialer(10 * time.Second)
	}

	pool := NewNICPool()
	pool.SetRules(cfg.Rules)
	sched := NewWeightedLeastConnScheduler(pool)

	return &Engine{
		Pool:   pool,
		Sched:  sched,
		Dialer: dialer,
		SOCKS5: NewSOCKS5Server(cfg.SOCKS5Addr, pool, sched, dialer),
		HTTP:   NewHTTPProxyServer(cfg.HTTPAddr, pool, sched, dialer),
	}
}

// Run starts both SOCKS5 and HTTP proxy listeners and blocks until ctx is cancelled or either fails.
func (e *Engine) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		if err := e.SOCKS5.ListenAndServe(runCtx); err != nil {
			errCh <- err
			cancel()
		}
	}()

	go func() {
		defer wg.Done()
		if err := e.HTTP.ListenAndServe(runCtx); err != nil {
			errCh <- err
			cancel()
		}
	}()

	wg.Wait()
	close(errCh)

	var errs []error
	for err := range errCh {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

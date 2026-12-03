package mux

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"hydramux/internal/domain"
)

// HTTPProxyServer serves HTTP forwarding and HTTPS CONNECT tunneling over a local listener.
type HTTPProxyServer struct {
	addr   string
	pool   *NICPool
	sched  domain.Scheduler
	dialer domain.OutboundDialer
	ln     net.Listener
	srv    *http.Server
	mu     sync.Mutex
}

// NewHTTPProxyServer creates an HTTPProxyServer bound to addr.
func NewHTTPProxyServer(addr string, pool *NICPool, sched domain.Scheduler, dialer domain.OutboundDialer) *HTTPProxyServer {
	return &HTTPProxyServer{
		addr:   addr,
		pool:   pool,
		sched:  sched,
		dialer: dialer,
	}
}

// ListenAndServe starts accepting HTTP/HTTPS proxy requests until ctx is cancelled.
func (h *HTTPProxyServer) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", h.addr)
	if err != nil {
		return fmt.Errorf("http proxy listen %s: %w", h.addr, err)
	}

	srv := &http.Server{
		Handler:           http.HandlerFunc(h.serveHTTP),
		ReadHeaderTimeout: 15 * time.Second,
	}

	h.mu.Lock()
	h.ln = ln
	h.srv = srv
	h.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()

	err = srv.Serve(ln)
	if err == http.ErrServerClosed || ctx.Err() != nil {
		return nil
	}
	return err
}

// Addr returns the bound listener address, or the configured address before ListenAndServe.
func (h *HTTPProxyServer) Addr() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ln != nil {
		return h.ln.Addr().String()
	}
	return h.addr
}

// Close closes the HTTP proxy server.
func (h *HTTPProxyServer) Close() error {
	h.mu.Lock()
	srv := h.srv
	h.mu.Unlock()
	if srv != nil {
		return srv.Close()
	}
	return nil
}

func (h *HTTPProxyServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		h.handleConnect(w, r)
		return
	}
	h.handlePlainHTTP(w, r)
}

func (h *HTTPProxyServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, portStr, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
		portStr = "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		http.Error(w, "invalid port", http.StatusBadRequest)
		return
	}

	dialCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	remote, nic, err := dialWithRetry(dialCtx, h.sched, h.dialer, "tcp", host, port)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer remote.Close()

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer clientConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	h.pool.AcquireConn(nic.IfIndex)
	defer h.pool.ReleaseConn(nic.IfIndex)
	relayBidirectional(h.pool, nic.IfIndex, clientConn, remote)
}

func (h *HTTPProxyServer) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Host == "" {
		http.Error(w, "missing host in proxy request", http.StatusBadRequest)
		return
	}
	host := r.URL.Hostname()
	portStr := r.URL.Port()
	if portStr == "" {
		portStr = "80"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		http.Error(w, "invalid port", http.StatusBadRequest)
		return
	}

	var activeNIC uint32
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			conn, nic, err := dialWithRetry(ctx, h.sched, h.dialer, network, host, port)
			if err == nil {
				activeNIC = nic.IfIndex
				h.pool.AcquireConn(nic.IfIndex)
			}
			return conn, err
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	removeHopByHopHeaders(outReq.Header)

	resp, err := tr.RoundTrip(outReq)
	if activeNIC > 0 {
		defer h.pool.ReleaseConn(activeNIC)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	removeHopByHopHeaders(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(w, resp.Body)
	if activeNIC > 0 && n > 0 {
		h.pool.AddBytes(activeNIC, uint64(n), 0)
	}
}

func removeHopByHopHeaders(hdr http.Header) {
	for _, h := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailers", "Transfer-Encoding", "Upgrade",
	} {
		hdr.Del(h)
	}
	for k := range hdr {
		if strings.EqualFold(k, "Proxy-Connection") {
			hdr.Del(k)
		}
	}
}

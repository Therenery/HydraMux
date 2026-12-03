package mux

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"hydramux/internal/domain"
)

type mockDialer struct {
	mu      sync.Mutex
	history []uint32
	failOn  map[uint32]bool
}

func (m *mockDialer) DialContext(ctx context.Context, nic *domain.NICInfo, network, address string) (net.Conn, error) {
	m.mu.Lock()
	m.history = append(m.history, nic.IfIndex)
	shouldFail := m.failOn != nil && m.failOn[nic.IfIndex]
	m.mu.Unlock()

	if shouldFail {
		return nil, fmt.Errorf("simulated failure on nic %d", nic.IfIndex)
	}
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
}

func (m *mockDialer) ListenPacket(ctx context.Context, nic *domain.NICInfo, network string) (net.PacketConn, error) {
	m.mu.Lock()
	m.history = append(m.history, nic.IfIndex)
	m.mu.Unlock()
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
}

func TestUnicastIFByteOrder(t *testing.T) {
	const ifIndex uint32 = 0x01020304

	v4 := EncodeIPv4UnicastIF(ifIndex)
	// IP_UNICAST_IF must be network byte order (Big-Endian / htonl).
	if v4 != [4]byte{0x01, 0x02, 0x03, 0x04} {
		t.Fatalf("expected Big-Endian [01 02 03 04], got %x", v4)
	}

	v6 := EncodeIPv6UnicastIF(ifIndex)
	// IPV6_UNICAST_IF must be host byte order.
	var expected [4]byte
	binary.NativeEndian.PutUint32(expected[:], ifIndex)
	if v6 != expected {
		t.Fatalf("expected host-endian %x, got %x", expected, v6)
	}
}

func TestSchedulerWeightBlacklistAndPinRule(t *testing.T) {
	pool := NewNICPool()
	pool.Upsert(domain.NICInfo{IfIndex: 10, Alias: "Eth1", IPv4: net.IPv4(10, 0, 0, 10), Enabled: true, Weight: 2, AuthState: domain.AuthStateOnline})
	pool.Upsert(domain.NICInfo{IfIndex: 20, Alias: "WiFi", IPv4: net.IPv4(10, 0, 0, 20), Enabled: true, Weight: 1, AuthState: domain.AuthStateOnline})
	pool.Upsert(domain.NICInfo{IfIndex: 30, Alias: "PortalBlocked", IPv4: net.IPv4(10, 0, 0, 30), Enabled: true, Weight: 5, AuthState: domain.AuthStatePortalRequired})

	sched := NewWeightedLeastConnScheduler(pool)

	// Simulate 2 active connections on Eth1 (weight 2 -> score 1.5) vs 0 on WiFi (weight 1 -> score 1.0).
	pool.AcquireConn(10)
	pool.AcquireConn(10)
	chosen, err := sched.SelectNIC("tcp", "example.com")
	if err != nil {
		t.Fatalf("SelectNIC failed: %v", err)
	}
	if chosen.IfIndex != 20 {
		t.Fatalf("expected WiFi (20) due to lower load ratio, got %d", chosen.IfIndex)
	}

	// Blacklist example.com on WiFi (20): should route to Eth1 (10).
	sched.ReportFailure(20, "example.com", fmt.Errorf("timeout"))
	chosen, err = sched.SelectNIC("tcp", "example.com")
	if err != nil {
		t.Fatalf("SelectNIC failed: %v", err)
	}
	if chosen.IfIndex != 10 {
		t.Fatalf("expected Eth1 (10) after WiFi domain failure, got %d", chosen.IfIndex)
	}

	// Pin *.edu.cn to WiFi (20) via RouteRule.
	pool.SetRules([]domain.RouteRule{{
		ID:          "campus",
		Pattern:     ".edu.cn",
		Action:      domain.RouteActionPinNIC,
		TargetIndex: 20,
	}})
	chosen, err = sched.SelectNIC("tcp", "portal.tju.edu.cn")
	if err != nil {
		t.Fatalf("SelectNIC failed: %v", err)
	}
	if chosen.IfIndex != 20 {
		t.Fatalf("expected pinned NIC 20 for .edu.cn, got %d", chosen.IfIndex)
	}
}

func TestSOCKS5AndHTTPProxyEndToEnd(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hydramux-ok"))
	}))
	defer backend.Close()

	dialer := &mockDialer{failOn: map[uint32]bool{11: true}}
	eng := NewEngine(domain.MuxConfig{
		SOCKS5Addr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
	}, dialer)
	eng.Pool.Upsert(domain.NICInfo{IfIndex: 11, Alias: "Flaky", IPv4: net.IPv4(127, 0, 0, 1), Enabled: true, Weight: 3, AuthState: domain.AuthStateOnline})
	eng.Pool.Upsert(domain.NICInfo{IfIndex: 12, Alias: "Healthy", IPv4: net.IPv4(127, 0, 0, 1), Enabled: true, Weight: 1, AuthState: domain.AuthStateOnline})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = eng.Run(ctx) }()

	// Wait briefly for listeners to bind.
	var httpAddr, socksAddr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		httpAddr = eng.HTTP.Addr()
		socksAddr = eng.SOCKS5.Addr()
		if httpAddr != "127.0.0.1:0" && socksAddr != "127.0.0.1:0" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 1. Test HTTP proxy with automatic retry from Flaky (11) -> Healthy (12).
	proxyURL, _ := url.Parse("http://" + httpAddr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get(backend.URL)
	if err != nil {
		t.Fatalf("HTTP proxy GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hydramux-ok" {
		t.Fatalf("unexpected HTTP proxy body: %q", string(body))
	}

	// 2. Test SOCKS5 CONNECT to backend.
	backendURL, _ := url.Parse(backend.URL)
	host, portStr, _ := net.SplitHostPort(backendURL.Host)
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	sc, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5 failed: %v", err)
	}
	defer sc.Close()

	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	var authResp [2]byte
	if _, err := io.ReadFull(sc, authResp[:]); err != nil || authResp[1] != 0x00 {
		t.Fatalf("socks5 auth failed: %v %x", err, authResp)
	}

	ip4 := net.ParseIP(host).To4()
	req := []byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(port >> 8), byte(port)}
	_, _ = sc.Write(req)
	var connResp [10]byte
	if _, err := io.ReadFull(sc, connResp[:]); err != nil || connResp[1] != 0x00 {
		t.Fatalf("socks5 connect failed: %v %x", err, connResp)
	}

	_, _ = io.WriteString(sc, "GET / HTTP/1.1\r\nHost: "+backendURL.Host+"\r\nConnection: close\r\n\r\n")
	rawResp, _ := io.ReadAll(sc)
	if !bytes.Contains(rawResp, []byte("hydramux-ok")) {
		t.Fatalf("socks5 response missing body: %q", string(rawResp))
	}
}

func TestSOCKS5UDPAssociateRelay(t *testing.T) {
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen echo udp: %v", err)
	}
	defer echoConn.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echoConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteToUDP(buf[:n], addr)
		}
	}()

	eng := NewEngine(domain.MuxConfig{
		SOCKS5Addr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
	}, &mockDialer{})
	eng.Pool.Upsert(domain.NICInfo{IfIndex: 1, Alias: "Loop", IPv4: net.IPv4(127, 0, 0, 1), Enabled: true, Weight: 1, AuthState: domain.AuthStateOnline})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = eng.Run(ctx) }()

	var socksAddr string
	for i := 0; i < 50; i++ {
		socksAddr = eng.SOCKS5.Addr()
		if socksAddr != "127.0.0.1:0" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	ctrl, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer ctrl.Close()

	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
	var authResp [2]byte
	_, _ = io.ReadFull(ctrl, authResp[:])

	_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var assocResp [10]byte
	if _, err := io.ReadFull(ctrl, assocResp[:]); err != nil || assocResp[1] != 0x00 {
		t.Fatalf("udp associate failed: %v %x", err, assocResp)
	}
	relayPort := int(binary.BigEndian.Uint16(assocResp[8:10]))
	relayAddr := &net.UDPAddr{IP: net.IP(assocResp[4:8]), Port: relayPort}

	clientUDP, err := net.DialUDP("udp4", nil, relayAddr)
	if err != nil {
		t.Fatalf("dial relay udp: %v", err)
	}
	defer clientUDP.Close()

	pkt, err := EncodeSocks5UDPPacket(echoConn.LocalAddr(), []byte("ping-udp"))
	if err != nil {
		t.Fatalf("encode udp packet: %v", err)
	}
	_, _ = clientUDP.Write(pkt)

	_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, err := clientUDP.Read(buf)
	if err != nil {
		t.Fatalf("read udp relay: %v", err)
	}
	_, _, payload, err := DecodeSocks5UDPPacket(buf[:n])
	if err != nil || string(payload) != "ping-udp" {
		t.Fatalf("unexpected udp payload: %q err=%v", string(payload), err)
	}
}

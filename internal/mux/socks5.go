package mux

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"hydramux/internal/domain"
)

const (
	socks5Version = 0x05
	cmdConnect    = 0x01
	cmdUDPAssoc   = 0x03
	atypIPv4      = 0x01
	atypDomain    = 0x03
	atypIPv6      = 0x04
)

// SOCKS5Server serves SOCKS5 TCP CONNECT and UDP ASSOCIATE over a local listener.
type SOCKS5Server struct {
	addr   string
	pool   *NICPool
	sched  domain.Scheduler
	dialer domain.OutboundDialer
	ln     net.Listener
	mu     sync.Mutex
}

// NewSOCKS5Server creates a SOCKS5Server bound to addr.
func NewSOCKS5Server(addr string, pool *NICPool, sched domain.Scheduler, dialer domain.OutboundDialer) *SOCKS5Server {
	return &SOCKS5Server{
		addr:   addr,
		pool:   pool,
		sched:  sched,
		dialer: dialer,
	}
}

// ListenAndServe starts accepting SOCKS5 connections until ctx is cancelled.
func (s *SOCKS5Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("socks5 listen %s: %w", s.addr, err)
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handleConn(ctx, conn)
	}
}

// Addr returns the bound listener address, or the configured address before ListenAndServe.
func (s *SOCKS5Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return s.ln.Addr().String()
	}
	return s.addr
}

// Close closes the underlying listener.
func (s *SOCKS5Server) Close() error {
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *SOCKS5Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	// 1. Handshake: [VER, NMETHODS, METHODS...]
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != socks5Version {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{socks5Version, 0x00}); err != nil {
		return
	}

	// 2. Request: [VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT]
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != socks5Version {
		return
	}
	host, port, err := readSocks5Addr(conn, req[3])
	if err != nil {
		_ = writeSocks5Reply(conn, 0x08, nil, 0)
		return
	}

	switch req[1] {
	case cmdConnect:
		s.handleConnect(ctx, conn, host, port)
	case cmdUDPAssoc:
		s.handleUDPAssociate(ctx, conn)
	default:
		_ = writeSocks5Reply(conn, 0x07, nil, 0)
	}
}

func (s *SOCKS5Server) handleConnect(ctx context.Context, client net.Conn, host string, port int) {
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	remote, nic, err := dialWithRetry(dialCtx, s.sched, s.dialer, "tcp", host, port)
	if err != nil {
		_ = writeSocks5Reply(client, 0x05, nil, 0)
		return
	}
	defer remote.Close()

	if err := writeSocks5Reply(client, 0x00, net.IPv4zero, 0); err != nil {
		return
	}

	s.pool.AcquireConn(nic.IfIndex)
	defer s.pool.ReleaseConn(nic.IfIndex)
	relayBidirectional(s.pool, nic.IfIndex, client, remote)
}

func (s *SOCKS5Server) handleUDPAssociate(ctx context.Context, ctrlConn net.Conn) {
	nic, err := s.sched.SelectNIC("udp", "")
	if err != nil {
		_ = writeSocks5Reply(ctrlConn, 0x01, nil, 0)
		return
	}

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = writeSocks5Reply(ctrlConn, 0x01, nil, 0)
		return
	}
	defer clientUDP.Close()

	outboundPkt, err := s.dialer.ListenPacket(ctx, nic, "udp4")
	if err != nil {
		_ = writeSocks5Reply(ctrlConn, 0x01, nil, 0)
		return
	}
	defer outboundPkt.Close()

	localAddr := clientUDP.LocalAddr().(*net.UDPAddr)
	if err := writeSocks5Reply(ctrlConn, 0x00, localAddr.IP, localAddr.Port); err != nil {
		return
	}

	s.pool.AcquireConn(nic.IfIndex)
	defer s.pool.ReleaseConn(nic.IfIndex)

	relayCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Close UDP relay when the TCP control connection closes.
	go func() {
		var buf [1]byte
		_, _ = ctrlConn.Read(buf[:])
		cancel()
		_ = clientUDP.Close()
		_ = outboundPkt.Close()
	}()

	var peerMu sync.Mutex
	var lastClientAddr *net.UDPAddr

	// Outbound -> Client
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, srcAddr, err := outboundPkt.ReadFrom(buf)
			if err != nil {
				return
			}
			peerMu.Lock()
			target := lastClientAddr
			peerMu.Unlock()
			if target == nil {
				continue
			}
			pkt, err := EncodeSocks5UDPPacket(srcAddr, buf[:n])
			if err != nil {
				continue
			}
			if _, err := clientUDP.WriteToUDP(pkt, target); err == nil {
				s.pool.AddBytes(nic.IfIndex, uint64(n), 0)
			}
		}
	}()

	// Client -> Outbound
	buf := make([]byte, 64*1024)
	for {
		if relayCtx.Err() != nil {
			return
		}
		n, srcAddr, err := clientUDP.ReadFromUDP(buf)
		if err != nil {
			return
		}
		peerMu.Lock()
		lastClientAddr = srcAddr
		peerMu.Unlock()

		dstHost, dstPort, payload, err := DecodeSocks5UDPPacket(buf[:n])
		if err != nil {
			continue
		}
		udpAddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(dstHost, strconv.Itoa(dstPort)))
		if err != nil {
			continue
		}
		if _, err := outboundPkt.WriteTo(payload, udpAddr); err == nil {
			s.pool.AddBytes(nic.IfIndex, 0, uint64(len(payload)))
		}
	}
}

func readSocks5Addr(r io.Reader, atyp byte) (string, int, error) {
	var host string
	switch atyp {
	case atypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case atypDomain:
		var ln [1]byte
		if _, err := io.ReadFull(r, ln[:]); err != nil {
			return "", 0, err
		}
		dom := make([]byte, ln[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	case atypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", 0, fmt.Errorf("unsupported atyp: %d", atyp)
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(portBuf[:])), nil
}

func writeSocks5Reply(w io.Writer, rep byte, bindIP net.IP, bindPort int) error {
	ip4 := bindIP.To4()
	if ip4 == nil {
		ip4 = net.IPv4zero.To4()
	}
	reply := []byte{
		socks5Version, rep, 0x00, atypIPv4,
		ip4[0], ip4[1], ip4[2], ip4[3],
		byte(bindPort >> 8), byte(bindPort),
	}
	_, err := w.Write(reply)
	return err
}

// DecodeSocks5UDPPacket parses an RFC 1928 UDP relay datagram header.
func DecodeSocks5UDPPacket(pkt []byte) (host string, port int, payload []byte, err error) {
	if len(pkt) < 7 {
		return "", 0, nil, fmt.Errorf("udp packet too short")
	}
	if pkt[2] != 0x00 {
		return "", 0, nil, fmt.Errorf("udp fragmentation not supported")
	}
	offset := 4
	switch pkt[3] {
	case atypIPv4:
		if len(pkt) < offset+4+2 {
			return "", 0, nil, fmt.Errorf("truncated ipv4 udp header")
		}
		host = net.IP(pkt[offset : offset+4]).String()
		offset += 4
	case atypDomain:
		dlen := int(pkt[offset])
		offset++
		if len(pkt) < offset+dlen+2 {
			return "", 0, nil, fmt.Errorf("truncated domain udp header")
		}
		host = string(pkt[offset : offset+dlen])
		offset += dlen
	case atypIPv6:
		if len(pkt) < offset+16+2 {
			return "", 0, nil, fmt.Errorf("truncated ipv6 udp header")
		}
		host = net.IP(pkt[offset : offset+16]).String()
		offset += 16
	default:
		return "", 0, nil, fmt.Errorf("unsupported udp atyp %d", pkt[3])
	}
	port = int(binary.BigEndian.Uint16(pkt[offset : offset+2]))
	offset += 2
	return host, port, pkt[offset:], nil
}

// EncodeSocks5UDPPacket wraps payload with an RFC 1928 UDP relay header.
func EncodeSocks5UDPPacket(addr net.Addr, payload []byte) ([]byte, error) {
	uaddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return nil, fmt.Errorf("expected *net.UDPAddr")
	}
	if ip4 := uaddr.IP.To4(); ip4 != nil {
		out := make([]byte, 4+4+2+len(payload))
		out[3] = atypIPv4
		copy(out[4:8], ip4)
		binary.BigEndian.PutUint16(out[8:10], uint16(uaddr.Port))
		copy(out[10:], payload)
		return out, nil
	}
	ip16 := uaddr.IP.To16()
	if ip16 == nil {
		return nil, fmt.Errorf("invalid udp ip")
	}
	out := make([]byte, 4+16+2+len(payload))
	out[3] = atypIPv6
	copy(out[4:20], ip16)
	binary.BigEndian.PutUint16(out[20:22], uint16(uaddr.Port))
	copy(out[22:], payload)
	return out, nil
}

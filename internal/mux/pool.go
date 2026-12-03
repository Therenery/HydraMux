package mux

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hydramux/internal/domain"
)

const defaultBlacklistTTL = 2 * time.Minute

type nicCounters struct {
	activeConns atomic.Int64
	totalConns  atomic.Uint64
	failedConns atomic.Uint64
	rxBytes     atomic.Uint64
	txBytes     atomic.Uint64
	latencyMs   atomic.Int64
}

type nicEntry struct {
	info     domain.NICInfo
	counters nicCounters
}

type blacklistKey struct {
	ifIndex uint32
	host    string
}

// NICPool stores active NICs, atomic traffic counters, routing rules, and per-NIC domain blacklists.
type NICPool struct {
	mu           sync.RWMutex
	entries      map[uint32]*nicEntry
	order        []uint32
	rules        []domain.RouteRule
	blacklist    map[blacklistKey]time.Time
	blacklistTTL time.Duration
}

// NewNICPool creates an empty NICPool.
func NewNICPool() *NICPool {
	return &NICPool{
		entries:      make(map[uint32]*nicEntry),
		blacklist:    make(map[blacklistKey]time.Time),
		blacklistTTL: defaultBlacklistTTL,
	}
}

// Upsert adds or updates a NIC in the pool while preserving existing atomic counters.
func (p *NICPool) Upsert(nic domain.NICInfo) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if nic.Weight <= 0 {
		nic.Weight = 1
	}
	if entry, ok := p.entries[nic.IfIndex]; ok {
		entry.info = nic
		return
	}
	p.entries[nic.IfIndex] = &nicEntry{info: nic}
	p.order = append(p.order, nic.IfIndex)
}

// Remove deletes a NIC from the pool by its interface index.
func (p *NICPool) Remove(ifIndex uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()

	delete(p.entries, ifIndex)
	for i, idx := range p.order {
		if idx == ifIndex {
			p.order = append(p.order[:i], p.order[i+1:]...)
			break
		}
	}
}

// SetRules replaces the active routing rules.
func (p *NICPool) SetRules(rules []domain.RouteRule) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rules = append([]domain.RouteRule(nil), rules...)
}

// MatchRule returns the first matching RouteRule for targetHost, if any.
func (p *NICPool) MatchRule(targetHost string) (domain.RouteRule, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	host := strings.ToLower(strings.TrimSpace(targetHost))
	ip := net.ParseIP(host)

	for _, rule := range p.rules {
		pat := strings.ToLower(strings.TrimSpace(rule.Pattern))
		if pat == "" {
			continue
		}
		if strings.Contains(pat, "/") {
			if ip != nil {
				if _, cidr, err := net.ParseCIDR(pat); err == nil && cidr.Contains(ip) {
					return rule, true
				}
			}
			continue
		}
		if host == pat || (strings.HasPrefix(pat, ".") && strings.HasSuffix(host, pat)) || strings.HasSuffix(host, "."+pat) {
			return rule, true
		}
	}
	return domain.RouteRule{}, false
}

// Get returns a snapshot of a NIC by interface index.
func (p *NICPool) Get(ifIndex uint32) (domain.NICInfo, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	e, ok := p.entries[ifIndex]
	if !ok {
		return domain.NICInfo{}, false
	}
	return e.info, true
}

// Eligible returns all enabled, online NICs and their current active connection counts + latency.
func (p *NICPool) Eligible(targetHost string) (candidates []domain.NICInfo, fallback []domain.NICInfo) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	now := time.Now()
	host := strings.ToLower(targetHost)

	for _, idx := range p.order {
		e := p.entries[idx]
		if e == nil || !e.info.Enabled || e.info.AuthState != domain.AuthStateOnline || e.info.IPv4 == nil {
			continue
		}
		fallback = append(fallback, e.info)
		if host != "" {
			if exp, blocked := p.blacklist[blacklistKey{ifIndex: idx, host: host}]; blocked && exp.After(now) {
				continue
			}
		}
		candidates = append(candidates, e.info)
	}
	return candidates, fallback
}

// ActiveConns returns the current active connection count for ifIndex.
func (p *NICPool) ActiveConns(ifIndex uint32) int64 {
	p.mu.RLock()
	e := p.entries[ifIndex]
	p.mu.RUnlock()
	if e == nil {
		return 0
	}
	return e.counters.activeConns.Load()
}

// LatencyMs returns the last recorded latency in milliseconds for ifIndex.
func (p *NICPool) LatencyMs(ifIndex uint32) int64 {
	p.mu.RLock()
	e := p.entries[ifIndex]
	p.mu.RUnlock()
	if e == nil {
		return 0
	}
	return e.counters.latencyMs.Load()
}

// AcquireConn increments active and total connection counters for ifIndex.
func (p *NICPool) AcquireConn(ifIndex uint32) {
	p.mu.RLock()
	e := p.entries[ifIndex]
	p.mu.RUnlock()
	if e != nil {
		e.counters.activeConns.Add(1)
		e.counters.totalConns.Add(1)
	}
}

// ReleaseConn decrements the active connection counter for ifIndex.
func (p *NICPool) ReleaseConn(ifIndex uint32) {
	p.mu.RLock()
	e := p.entries[ifIndex]
	p.mu.RUnlock()
	if e != nil {
		e.counters.activeConns.Add(-1)
	}
}

// AddBytes records transmitted and received byte counts for ifIndex.
func (p *NICPool) AddBytes(ifIndex uint32, rx, tx uint64) {
	p.mu.RLock()
	e := p.entries[ifIndex]
	p.mu.RUnlock()
	if e != nil {
		if rx > 0 {
			e.counters.rxBytes.Add(rx)
		}
		if tx > 0 {
			e.counters.txBytes.Add(tx)
		}
	}
}

// MarkDomainFailed temporarily blacklists targetHost on ifIndex.
func (p *NICPool) MarkDomainFailed(ifIndex uint32, targetHost string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if e := p.entries[ifIndex]; e != nil {
		e.counters.failedConns.Add(1)
	}
	if host := strings.ToLower(strings.TrimSpace(targetHost)); host != "" {
		p.blacklist[blacklistKey{ifIndex: ifIndex, host: host}] = time.Now().Add(p.blacklistTTL)
	}
}

// RecordSuccess updates the latency estimate and clears any domain blacklist entry.
func (p *NICPool) RecordSuccess(ifIndex uint32, targetHost string, rttMs int64) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if e := p.entries[ifIndex]; e != nil && rttMs >= 0 {
		e.counters.latencyMs.Store(rttMs)
	}
	if host := strings.ToLower(strings.TrimSpace(targetHost)); host != "" {
		delete(p.blacklist, blacklistKey{ifIndex: ifIndex, host: host})
	}
}

// SnapshotStats returns a point-in-time copy of all NICs and their counters.
func (p *NICPool) SnapshotStats() []domain.NICStats {
	p.mu.RLock()
	defer p.mu.RUnlock()

	out := make([]domain.NICStats, 0, len(p.order))
	now := time.Now()
	for _, idx := range p.order {
		e := p.entries[idx]
		if e == nil {
			continue
		}
		out = append(out, domain.NICStats{
			IfIndex:     idx,
			ActiveConns: e.counters.activeConns.Load(),
			TotalConns:  e.counters.totalConns.Load(),
			FailedConns: e.counters.failedConns.Load(),
			RxBytes:     e.counters.rxBytes.Load(),
			TxBytes:     e.counters.txBytes.Load(),
			LatencyMs:   e.counters.latencyMs.Load(),
			LastCheckAt: now,
		})
	}
	return out
}

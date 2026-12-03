package mux

import (
	"fmt"
	"math"
	"sync/atomic"

	"hydramux/internal/domain"
)

// WeightedLeastConnScheduler selects the best available NIC using weighted least-connections
// with a light latency tie-breaker and per-NIC restricted domain fallback.
type WeightedLeastConnScheduler struct {
	pool   *NICPool
	cursor atomic.Uint64
}

// NewWeightedLeastConnScheduler creates a scheduler backed by pool.
func NewWeightedLeastConnScheduler(pool *NICPool) *WeightedLeastConnScheduler {
	return &WeightedLeastConnScheduler{pool: pool}
}

// SelectNIC picks an outbound NIC for targetHost, honoring RouteRules first.
func (s *WeightedLeastConnScheduler) SelectNIC(network, targetHost string) (*domain.NICInfo, error) {
	if rule, matched := s.pool.MatchRule(targetHost); matched {
		if rule.Action == domain.RouteActionPinNIC && rule.TargetIndex > 0 {
			if nic, ok := s.pool.Get(rule.TargetIndex); ok && nic.Enabled && nic.AuthState == domain.AuthStateOnline {
				return &nic, nil
			}
		}
	}

	candidates, fallback := s.pool.Eligible(targetHost)
	if len(candidates) == 0 {
		candidates = fallback
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no online NICs available in mux pool")
	}

	start := int(s.cursor.Add(1) % uint64(len(candidates)))
	bestIdx := -1
	bestScore := math.MaxFloat64

	for i := 0; i < len(candidates); i++ {
		idx := (start + i) % len(candidates)
		nic := candidates[idx]
		weight := float64(nic.Weight)
		if weight < 1 {
			weight = 1
		}
		active := float64(s.pool.ActiveConns(nic.IfIndex))
		lat := float64(s.pool.LatencyMs(nic.IfIndex))
		score := (active+1.0)/weight + lat*0.001
		if score < bestScore {
			bestScore = score
			bestIdx = idx
		}
	}

	chosen := candidates[bestIdx]
	return &chosen, nil
}

// ReportSuccess records a successful dial and its RTT.
func (s *WeightedLeastConnScheduler) ReportSuccess(ifIndex uint32, targetHost string, rttMs int64) {
	s.pool.RecordSuccess(ifIndex, targetHost, rttMs)
}

// ReportFailure records a dial failure and temporarily blacklists targetHost on ifIndex.
func (s *WeightedLeastConnScheduler) ReportFailure(ifIndex uint32, targetHost string, _ error) {
	s.pool.MarkDomainFailed(ifIndex, targetHost)
}

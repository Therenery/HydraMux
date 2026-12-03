package portal

import (
	"context"
	"fmt"
	"sync"
	"time"

	"hydramux/internal/domain"
	"hydramux/internal/mux"
)

// AccountPool manages campus accounts, slot limits, per-NIC bindings, and keepalive re-auth.
type AccountPool struct {
	mu       sync.RWMutex
	accounts map[string]domain.PortalCredential
	bindings map[uint32]string // ifIndex -> accountID
	usage    map[string]map[uint32]bool
}

// NewAccountPool initializes an empty AccountPool.
func NewAccountPool() *AccountPool {
	return &AccountPool{
		accounts: make(map[string]domain.PortalCredential),
		bindings: make(map[uint32]string),
		usage:    make(map[string]map[uint32]bool),
	}
}

// SetAccounts replaces the stored account pool.
func (p *AccountPool) SetAccounts(creds []domain.PortalCredential) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.accounts = make(map[string]domain.PortalCredential, len(creds))
	for _, c := range creds {
		if c.MaxSlots <= 0 {
			c.MaxSlots = 1
		}
		p.accounts[c.ID] = c
		if p.usage[c.ID] == nil {
			p.usage[c.ID] = make(map[uint32]bool)
		}
	}
}

// BindNIC assigns a specific accountID to ifIndex.
func (p *AccountPool) BindNIC(ifIndex uint32, accountID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bindings[ifIndex] = accountID
}

// AllocateForNIC returns the bound credential or selects an account with spare slots.
func (p *AccountPool) AllocateForNIC(ifIndex uint32) (domain.PortalCredential, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if accID, ok := p.bindings[ifIndex]; ok && accID != "" {
		if cred, exists := p.accounts[accID]; exists {
			if p.usage[accID] == nil {
				p.usage[accID] = make(map[uint32]bool)
			}
			if !p.usage[accID][ifIndex] && len(p.usage[accID]) >= cred.MaxSlots {
				return domain.PortalCredential{}, fmt.Errorf("%w: account %s slots full (%d/%d)",
					ErrMaxDevicesReached, cred.Username, len(p.usage[accID]), cred.MaxSlots)
			}
			p.usage[accID][ifIndex] = true
			return cred, nil
		}
	}

	for id, cred := range p.accounts {
		used := p.usage[id]
		if used[ifIndex] || len(used) < cred.MaxSlots {
			if used == nil {
				used = make(map[uint32]bool)
				p.usage[id] = used
			}
			used[ifIndex] = true
			p.bindings[ifIndex] = id
			return cred, nil
		}
	}
	return domain.PortalCredential{}, fmt.Errorf("%w: no campus account with free slots", ErrMaxDevicesReached)
}

// ReleaseNIC frees the slot held by ifIndex.
func (p *AccountPool) ReleaseNIC(ifIndex uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, used := range p.usage {
		delete(used, ifIndex)
	}
	delete(p.bindings, ifIndex)
}

// RunKeepalive periodically probes pooled NICs; if an online NIC drops to PORTAL_REQUIRED,
// it temporarily removes it from mux scheduling, re-authenticates, and restores it once online.
func RunKeepalive(
	ctx context.Context,
	interval time.Duration,
	pool *mux.NICPool,
	auth domain.PortalAuthenticator,
	accounts *AccountPool,
	nics []domain.NICInfo,
) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, nic := range nics {
				cur, ok := pool.Get(nic.IfIndex)
				if !ok || !cur.Enabled {
					continue
				}
				probe, err := auth.Probe(ctx, cur)
				if err != nil || probe == nil {
					continue
				}
				if probe.State == domain.AuthStateOnline {
					if cur.AuthState != domain.AuthStateOnline {
						cur.AuthState = domain.AuthStateOnline
						pool.Upsert(cur)
					}
					continue
				}
				if probe.State == domain.AuthStatePortalRequired {
					// Pull NIC out of active scheduling while re-authenticating.
					cur.AuthState = domain.AuthStatePortalRequired
					pool.Upsert(cur)

					cred, allocErr := accounts.AllocateForNIC(cur.IfIndex)
					if allocErr != nil {
						continue
					}
					if loginErr := auth.Login(ctx, cur, cred, probe); loginErr == nil {
						if verify, _ := auth.Probe(ctx, cur); verify != nil && verify.State == domain.AuthStateOnline {
							cur.AuthState = domain.AuthStateOnline
							pool.Upsert(cur)
						}
					}
				}
			}
		}
	}
}

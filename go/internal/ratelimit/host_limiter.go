// Package ratelimit implements per-host concurrency semaphores, token-bucket
// rate limiting, AIMD 429 cooldowns, and injectable clocks for deterministic tests.
package ratelimit

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
	"golang.org/x/time/rate"
)

// HostLimiter enforces per-host concurrency, RPS, and 429 cooldown windows.
type HostLimiter struct {
	mu             sync.Mutex
	defaultPerHost int
	defaultRPS     float64
	policies       map[string]schema.HostPolicy
	hosts          map[string]*hostState
	now            func() time.Time
}

type hostState struct {
	lim        *rate.Limiter
	sem        chan struct{}
	minDelay   time.Duration
	pauseUntil time.Time
	lastStart  time.Time
	mu         sync.Mutex
}

// New creates a HostLimiter using wall-clock time.
func New(defaultPerHost int, defaultRPS float64, policies map[string]schema.HostPolicy) *HostLimiter {
	return NewWithClock(defaultPerHost, defaultRPS, policies, time.Now)
}

// NewWithClock creates a HostLimiter with an injectable clock (R11 timeline pattern).
func NewWithClock(defaultPerHost int, defaultRPS float64, policies map[string]schema.HostPolicy, now func() time.Time) *HostLimiter {
	if defaultPerHost < 1 {
		defaultPerHost = 2
	}
	if defaultRPS <= 0 {
		defaultRPS = 3.0
	}
	if now == nil {
		now = time.Now
	}
	normPolicies := make(map[string]schema.HostPolicy, len(policies))
	for k, v := range policies {
		normPolicies[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return &HostLimiter{
		defaultPerHost: defaultPerHost,
		defaultRPS:     defaultRPS,
		policies:       normPolicies,
		hosts:          make(map[string]*hostState),
		now:            now,
	}
}

func (h *HostLimiter) stateFor(host string) *hostState {
	key := strings.ToLower(strings.TrimSpace(host))
	h.mu.Lock()
	defer h.mu.Unlock()
	if st, ok := h.hosts[key]; ok {
		return st
	}
	perHost := h.defaultPerHost
	rps := h.defaultRPS
	var minDelay time.Duration
	if pol, ok := h.policies[key]; ok {
		if pol.MaxConcurrent > 0 {
			perHost = pol.MaxConcurrent
		}
		if pol.RPS > 0 {
			rps = pol.RPS
		}
		if pol.MinDelayMS > 0 {
			minDelay = time.Duration(pol.MinDelayMS) * time.Millisecond
		}
	}
	burst := 1
	if rps >= 2.0 {
		burst = int(rps)
		if burst > perHost {
			burst = perHost
		}
		if burst < 1 {
			burst = 1
		}
	}
	st := &hostState{
		lim:      rate.NewLimiter(rate.Limit(rps), burst),
		sem:      make(chan struct{}, perHost),
		minDelay: minDelay,
	}
	h.hosts[key] = st
	return st
}

// Acquire blocks until a per-host concurrency slot, cooldown pause, and rate token are available.
func (h *HostLimiter) Acquire(ctx context.Context, host string) (func(), error) {
	st := h.stateFor(host)
	select {
	case st.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	release := func() { <-st.sem }

	// Respect AIMD 429 pause window and minDelay spacing.
	st.mu.Lock()
	now := h.now()
	var wait time.Duration
	if st.pauseUntil.After(now) {
		wait = st.pauseUntil.Sub(now)
	}
	if st.minDelay > 0 && !st.lastStart.IsZero() {
		nextAllowed := st.lastStart.Add(st.minDelay)
		if nextAllowed.After(now) {
			d := nextAllowed.Sub(now)
			if d > wait {
				wait = d
			}
		}
	}
	st.mu.Unlock()

	if wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			release()
			return nil, ctx.Err()
		}
	}

	if err := st.lim.Wait(ctx); err != nil {
		release()
		return nil, err
	}

	st.mu.Lock()
	st.lastStart = h.now()
	st.mu.Unlock()

	return release, nil
}

// PauseHost pauses all workers targeting host for d (used on HTTP 429 Retry-After).
func (h *HostLimiter) PauseHost(host string, d time.Duration) {
	if d <= 0 {
		return
	}
	st := h.stateFor(host)
	st.mu.Lock()
	until := h.now().Add(d)
	if until.After(st.pauseUntil) {
		st.pauseUntil = until
	}
	st.mu.Unlock()
}

// PauseRemaining returns how much cooldown remains for a host (useful for telemetry/tests).
func (h *HostLimiter) PauseRemaining(host string) time.Duration {
	st := h.stateFor(host)
	st.mu.Lock()
	defer st.mu.Unlock()
	rem := st.pauseUntil.Sub(h.now())
	if rem < 0 {
		return 0
	}
	return rem
}

// HostTimeout returns the host-specific timeout if configured, else fallback.
func (h *HostLimiter) HostTimeout(host string, fallback time.Duration) time.Duration {
	key := strings.ToLower(strings.TrimSpace(host))
	h.mu.Lock()
	pol, ok := h.policies[key]
	h.mu.Unlock()
	if ok && pol.TimeoutMS > 0 {
		return time.Duration(pol.TimeoutMS) * time.Millisecond
	}
	return fallback
}

package ratelimit

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
)

func TestHostLimiterConcurrencyAndPause(t *testing.T) {
	var fakeNowMu sync.Mutex
	fakeNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		fakeNowMu.Lock()
		defer fakeNowMu.Unlock()
		return fakeNow
	}

	hl := NewWithClock(2, 100.0, map[string]schema.HostPolicy{
		"news.google.com": {MaxConcurrent: 1, RPS: 100.0, TimeoutMS: 10000},
	}, clock)

	if got := hl.HostTimeout("news.google.com", 5*time.Second); got != 10*time.Second {
		t.Fatalf("expected host timeout 10s, got %v", got)
	}

	// Verify PauseHost records cooldown cleanly with fake clock.
	hl.PauseHost("news.google.com", 3*time.Second)
	if rem := hl.PauseRemaining("news.google.com"); rem != 3*time.Second {
		t.Fatalf("expected 3s pause remaining, got %v", rem)
	}
	fakeNowMu.Lock()
	fakeNow = fakeNow.Add(4 * time.Second)
	fakeNowMu.Unlock()
	if rem := hl.PauseRemaining("news.google.com"); rem != 0 {
		t.Fatalf("expected 0s pause remaining after clock advance, got %v", rem)
	}

	// Verify per-host semaphore strictly limits concurrent holders to 1 for news.google.com.
	var active int32
	var maxActive int32
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := hl.Acquire(context.Background(), "news.google.com")
			if err != nil {
				t.Errorf("Acquire failed: %v", err)
				return
			}
			cur := atomic.AddInt32(&active, 1)
			for {
				prev := atomic.LoadInt32(&maxActive)
				if cur <= prev || atomic.CompareAndSwapInt32(&maxActive, prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			atomic.AddInt32(&active, -1)
			rel()
		}()
	}
	wg.Wait()
	if maxActive != 1 {
		t.Fatalf("expected maxActive=1 for news.google.com, got %d", maxActive)
	}
}

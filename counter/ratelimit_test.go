package counter

import (
	"testing"
	"time"
)

func TestRateLimiterWaitAndDisable(t *testing.T) {
	lim := NewRateLimiter(100 * 1024) // 100 KB/s
	start := time.Now()
	if err := lim.Wait(150 * 1024); err != nil {
		t.Fatalf("Wait error: %v", err)
	}
	if time.Since(start) < 500*time.Millisecond {
		t.Fatalf("expected throttling delay, got %v", time.Since(start))
	}

	// Disabling rate limit via SetRate(0) keeps limiter usable without closing it.
	lim.SetRate(0)
	if err := lim.Wait(500 * 1024); err != nil {
		t.Fatalf("Wait after SetRate(0) failed: %v", err)
	}

	lim.Close()
	if err := lim.Wait(1); err != ErrLimiterClosed {
		t.Fatalf("expected ErrLimiterClosed, got %v", err)
	}
}

func TestRateLimiterAllowNonBlocking(t *testing.T) {
	lim := NewRateLimiter(64 * 1024)
	// First chunk within burst should be rejected once tokens are depleted, without sleeping.
	lim.tokens = 1024
	lim.last = time.Now()
	ok, err := lim.Allow(512)
	if err != nil || !ok {
		t.Fatalf("expected Allow(512) to pass, ok=%v err=%v", ok, err)
	}
	ok, err = lim.Allow(2048)
	if err != nil || ok {
		t.Fatalf("expected Allow(2048) to be dropped without error, ok=%v err=%v", ok, err)
	}
}

package counter

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultBurstWindow = 200 * time.Millisecond
	maxWriteChunk      = 64 * 1024
	maxReadChunk       = 64 * 1024
)

// RateLimiter is a small token-bucket limiter shared by all connections for a
// node or a user. It is intentionally byte-oriented and dependency-free.
type RateLimiter struct {
	mu           sync.Mutex
	rate         int64
	burst        int64
	tokens       float64
	last         time.Time
	disabled     bool
	closed       bool
	active       atomic.Bool
	closedAtomic atomic.Bool
	closers      map[io.Closer]struct{}
}

func NewRateLimiter(bytesPerSecond int64) *RateLimiter {
	l := &RateLimiter{last: time.Now()}
	l.SetRate(bytesPerSecond)
	return l
}

func (l *RateLimiter) SetRate(bytesPerSecond int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rate = bytesPerSecond
	l.burst = bytesPerSecond * int64(defaultBurstWindow) / int64(time.Second)
	if l.burst < maxWriteChunk {
		l.burst = maxWriteChunk
	}
	if bytesPerSecond <= 0 {
		l.disabled = true
		l.tokens = 0
		l.active.Store(false)
		return
	}
	l.closed = false
	l.disabled = false
	l.closedAtomic.Store(false)
	l.active.Store(true)
	if l.tokens < 0 || l.tokens > float64(l.burst) {
		l.tokens = 0
	}
	l.last = time.Now()
}

func (l *RateLimiter) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.closed = true
	l.disabled = true
	l.closedAtomic.Store(true)
	l.active.Store(false)
	l.rate = 0
	l.burst = 0
	l.tokens = 0
	closers := l.closers
	l.closers = nil
	l.mu.Unlock()
	for c := range closers {
		_ = c.Close()
	}
}

// Track registers a closer (such as an active TCP/UDP connection) to be closed
// immediately when this limiter is permanently closed (e.g. user deleted/banned).
// Zero extra goroutines are spawned. Call the returned untrack func on exit.
func (l *RateLimiter) Track(c io.Closer) func() {
	if l == nil || c == nil {
		return func() {}
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		_ = c.Close()
		return func() {}
	}
	if l.closers == nil {
		l.closers = make(map[io.Closer]struct{})
	}
	l.closers[c] = struct{}{}
	l.mu.Unlock()
	return func() {
		l.mu.Lock()
		delete(l.closers, c)
		l.mu.Unlock()
	}
}

// Active reports whether this limiter is currently enforcing a positive byte rate.
func (l *RateLimiter) Active() bool {
	if l == nil {
		return false
	}
	return l.active.Load()
}

func (l *RateLimiter) Closed() bool {
	if l == nil {
		return true
	}
	return l.closedAtomic.Load()
}

func (l *RateLimiter) Rate() int64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rate
}

func (l *RateLimiter) Wait(n int) error {
	if l == nil || n <= 0 {
		return nil
	}
	remaining := n
	for remaining > 0 {
		chunk := remaining
		l.mu.Lock()
		burst := l.burst
		disabled := l.disabled || l.rate <= 0 || l.closed
		l.mu.Unlock()
		if disabled {
			_, err := l.reserve(0)
			return err
		}
		if burst > 0 && int64(chunk) > burst {
			chunk = int(burst)
		}
		wait, err := l.reserve(chunk)
		if err != nil {
			return err
		}
		if wait > 0 {
			time.Sleep(wait)
		}
		remaining -= chunk
	}
	return nil
}

var ErrLimiterClosed = errors.New("rate limiter closed")

// Allow reports whether n bytes can pass immediately. Unlike Wait, it never
// sleeps. Packet-based protocols such as QUIC/Hysteria2 or UDP streams run
// their own pacing, ACK, and congestion-control loops; blocking the packet
// path with time.Sleep can stall those loops.
func (l *RateLimiter) Allow(n int) (bool, error) {
	if l == nil || n <= 0 {
		return true, nil
	}
	return l.allow(n)
}

func (l *RateLimiter) allow(n int) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false, ErrLimiterClosed
	}
	if l.disabled || l.rate <= 0 || n <= 0 {
		return true, nil
	}
	now := time.Now()
	if l.last.IsZero() {
		l.last = now
	}
	elapsed := now.Sub(l.last).Seconds()
	if elapsed > 0 {
		l.tokens += elapsed * float64(l.rate)
		if l.tokens > float64(l.burst) {
			l.tokens = float64(l.burst)
		}
		l.last = now
	}
	need := float64(n)
	if need > float64(l.burst) {
		need = float64(l.burst)
	}
	if l.tokens < need {
		return false, nil
	}
	l.tokens -= need
	return true, nil
}

func (l *RateLimiter) reserve(n int) (time.Duration, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return 0, ErrLimiterClosed
	}
	if l.disabled || l.rate <= 0 || n <= 0 {
		return 0, nil
	}
	now := time.Now()
	if l.last.IsZero() {
		l.last = now
	}
	elapsed := now.Sub(l.last).Seconds()
	if elapsed > 0 {
		l.tokens += elapsed * float64(l.rate)
		if l.tokens > float64(l.burst) {
			l.tokens = float64(l.burst)
		}
		l.last = now
	}
	need := float64(n)
	if need > float64(l.burst) {
		need = float64(l.burst)
	}
	if l.tokens >= need {
		l.tokens -= need
		return 0, nil
	}
	missing := need - l.tokens
	l.tokens -= need
	return time.Duration(missing / float64(l.rate) * float64(time.Second)), nil
}

type RateLimitedConn struct {
	net.Conn
	readLimiter  *RateLimiter
	writeLimiter *RateLimiter
}

func NewRateLimitedConn(conn net.Conn, readLimiter, writeLimiter *RateLimiter) net.Conn {
	if readLimiter == nil && writeLimiter == nil {
		return conn
	}
	return &RateLimitedConn{Conn: conn, readLimiter: readLimiter, writeLimiter: writeLimiter}
}

func (c *RateLimitedConn) Read(b []byte) (int, error) {
	readBuf := b
	if c.readLimiter != nil && len(readBuf) > maxReadChunk {
		readBuf = readBuf[:maxReadChunk]
	}
	n, err := c.Conn.Read(readBuf)
	if n > 0 && c.readLimiter != nil {
		if waitErr := c.readLimiter.Wait(n); waitErr != nil && err == nil {
			err = waitErr
		}
	}
	return n, err
}

func (c *RateLimitedConn) Write(b []byte) (int, error) {
	if len(b) == 0 || c.writeLimiter == nil {
		return c.Conn.Write(b)
	}
	total := 0
	for total < len(b) {
		end := total + maxWriteChunk
		if end > len(b) {
			end = len(b)
		}
		chunk := b[total:end]
		if err := c.writeLimiter.Wait(len(chunk)); err != nil {
			return total, err
		}
		n, err := c.Conn.Write(chunk)
		total += n
		if err != nil {
			return total, err
		}
		if n != len(chunk) {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func (c *RateLimitedConn) Upstream() any { return c.Conn }

var _ io.Reader = (*RateLimitedConn)(nil)

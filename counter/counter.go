package counter

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
)

type TrafficCounter struct {
	Counters sync.Map // map[string]*TrafficStorage, key is stable panel user id/name
}

type TrafficStorage struct {
	UpCounter     atomic.Int64
	DownCounter   atomic.Int64
	CommittedUp   atomic.Int64
	CommittedDown atomic.Int64
}

func NewTrafficCounter() *TrafficCounter { return &TrafficCounter{} }

func (c *TrafficCounter) GetCounter(user string) *TrafficStorage {
	if v, ok := c.Counters.Load(user); ok {
		return v.(*TrafficStorage)
	}
	s := &TrafficStorage{}
	v, _ := c.Counters.LoadOrStore(user, s)
	return v.(*TrafficStorage)
}

func (c *TrafficCounter) Snapshot(reset bool) map[string][2]int64 {
	out := map[string][2]int64{}
	c.Counters.Range(func(k, v any) bool {
		s := v.(*TrafficStorage)
		up := s.UpCounter.Load()
		down := s.DownCounter.Load()
		if reset {
			s.UpCounter.Store(0)
			s.DownCounter.Store(0)
			s.CommittedUp.Store(0)
			s.CommittedDown.Store(0)
		}
		out[k.(string)] = [2]int64{up, down}
		return true
	})
	return out
}

func (c *TrafficCounter) SnapshotDelta() map[string][2]int64 {
	out := map[string][2]int64{}
	c.Counters.Range(func(k, v any) bool {
		s := v.(*TrafficStorage)
		up := s.UpCounter.Load() - s.CommittedUp.Load()
		down := s.DownCounter.Load() - s.CommittedDown.Load()
		if up > 0 || down > 0 {
			out[k.(string)] = [2]int64{up, down}
		}
		return true
	})
	return out
}

// CommitSnapshot must be called serially and exactly once for a successfully pushed snapshot.
// New traffic arriving between SnapshotDelta and CommitSnapshot is intentionally left for the next snapshot.
func (c *TrafficCounter) CommitSnapshot(snapshot map[string][2]int64) {
	for user, d := range snapshot {
		if v, ok := c.Counters.Load(user); ok {
			s := v.(*TrafficStorage)
			s.CommittedUp.Add(d[0])
			s.CommittedDown.Add(d[1])
		}
	}
}

func (c *TrafficCounter) RemoveAbsent(active map[string]struct{}) {
	c.Counters.Range(func(k, v any) bool {
		user := k.(string)
		if _, ok := active[user]; !ok {
			s := v.(*TrafficStorage)
			if s.UpCounter.Load() == s.CommittedUp.Load() && s.DownCounter.Load() == s.CommittedDown.Load() {
				c.Counters.Delete(user)
			}
		}
		return true
	})
}

type ConnCounter struct {
	net.Conn
	storage *TrafficStorage
}

func NewConnCounter(conn net.Conn, s *TrafficStorage) net.Conn {
	return &ConnCounter{Conn: conn, storage: s}
}

func (c *ConnCounter) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.storage != nil {
		c.storage.UpCounter.Add(int64(n))
	}
	return n, err
}

func (c *ConnCounter) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 && c.storage != nil {
		c.storage.DownCounter.Add(int64(n))
	}
	return n, err
}

// ReadFrom forwards to the underlying net.Conn's io.ReaderFrom (triggering
// Linux splice(2) zero-copy for *net.TCPConn -> *net.TCPConn when no rate
// limiter wraps the connection) while keeping DownCounter accurate.
func (c *ConnCounter) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		n, err := rf.ReadFrom(r)
		if n > 0 && c.storage != nil {
			c.storage.DownCounter.Add(n)
		}
		return n, err
	}
	type writerOnly struct{ io.Writer }
	return io.Copy(writerOnly{c}, r)
}

func (c *ConnCounter) Upstream() any { return c.Conn }

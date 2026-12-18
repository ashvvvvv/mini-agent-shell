package core

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"sync"

	"mini-agent-shell/counter"
	"mini-agent-shell/panelapi"
)

// limiterPair holds separate read (rx) and write (tx) rate limiters so that
// upstream and downstream traffic do not compete for the same token bucket.
// This prevents ACK / control-packet starvation: a saturated download no
// longer blocks the upload direction (and vice versa).
type limiterPair struct {
	rx *counter.RateLimiter // applied on the Read / uplink path
	tx *counter.RateLimiter // applied on the Write / downlink path
}

func newLimiterPair(bytesPerSecond int64) limiterPair {
	return limiterPair{
		rx: counter.NewRateLimiter(bytesPerSecond),
		tx: counter.NewRateLimiter(bytesPerSecond),
	}
}

func (p limiterPair) SetRate(bytesPerSecond int64) {
	p.rx.SetRate(bytesPerSecond)
	p.tx.SetRate(bytesPerSecond)
}

func (p limiterPair) Close() {
	p.rx.Close()
	p.tx.Close()
}

// UserManager keeps per-inbound user snapshots so that multiple nodes of the
// same protocol never share credentials, and applies authentication deltas
// only (speed-limit changes must not disconnect live sessions).
//
// Locking: applyMu serializes apply operations; m.mu guards the state maps and
// is NEVER held while Engine.ApplyUsersByInbound is called, because inbound
// methods may in turn invoke callbacks that resolve users.
type UserManager struct {
	applyMu       sync.Mutex
	mu            sync.Mutex
	users         map[int]panelapi.User
	bySecret      map[string]*panelapi.User
	byInbound     map[string]map[string]*panelapi.User
	nodeLimit     *limiterPair
	limiters      map[int]*limiterPair
	userLimitFlag bool
}

func NewUserManager(nodeMbps int) *UserManager {
	return NewUserManagerWithOptions(nodeMbps, true)
}

func NewUserManagerWithOptions(nodeMbps int, enableUserRateLimit bool) *UserManager {
	nodeLim := newLimiterPair(MbpsToBytes(nodeMbps))
	return &UserManager{
		users:         make(map[int]panelapi.User),
		nodeLimit:     &nodeLim,
		limiters:      make(map[int]*limiterPair),
		userLimitFlag: enableUserRateLimit,
	}
}

func MbpsToBytes(mbps int) int64 {
	if mbps <= 0 {
		return 0
	}
	return int64(mbps) * 1000 * 1000 / 8
}

// ApplyEngine applies one shared user list to every inbound in engine
// (single- or dual-node mode). If engine is nil or has no inbounds, it
// refreshes global state only.
func (m *UserManager) ApplyEngine(engine Engine, users []panelapi.User) error {
	var tags []string
	if engine != nil {
		tags = engine.InboundTags()
	}
	if len(tags) == 0 {
		return m.ApplyEngineByInbound(nil, map[string][]panelapi.User{"": users})
	}
	byInbound := make(map[string][]panelapi.User, len(tags))
	for _, tag := range tags {
		byInbound[tag] = users
	}
	return m.ApplyEngineByInbound(engine, byInbound)
}

// ApplyEngineByInbound applies an independent user list per inbound tag.
// Tags not present in usersByInbound end up with no users.
func (m *UserManager) ApplyEngineByInbound(engine Engine, usersByInbound map[string][]panelapi.User) error {
	return m.ApplyEngineByInboundContext(context.Background(), engine, usersByInbound)
}
func (m *UserManager) ApplyEngineByInboundContext(ctx context.Context, engine Engine, usersByInbound map[string][]panelapi.User) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	var tags []string
	if engine != nil {
		tags = engine.InboundTags()
	}
	if len(tags) == 0 {
		for tag := range usersByInbound {
			tags = append(tags, tag)
		}
	}

	oldByInbound := make(map[string]map[int]panelapi.User, len(tags))
	m.mu.Lock()
	for _, tag := range tags {
		oldByInbound[tag] = m.snapshotLocked(tag)
	}
	m.mu.Unlock()

	// Index only admitted credentials. Snapshots retain engine IDs, while
	// accounting and limiters are keyed by the real panel user.
	normalizedByInbound := make(map[string][]panelapi.User, len(tags))
	inbounds := make(map[string]map[string]*panelapi.User, len(tags))
	global := make(map[string]*panelapi.User)
	union := make(map[int]panelapi.User)
	for _, tag := range tags {
		norm := slices.Clone(usersByInbound[tag])
		index := make(map[string]*panelapi.User, 2*len(norm))
		for i := range norm {
			u := &norm[i]
			if u.ID == 0 {
				continue
			}
			id := strconv.Itoa(u.ID)
			if u.ID > 0 && u.Name == "" {
				u.Name = id
			}
			if u.Password == "" {
				u.Password = u.UUID
			}
			if u.ID > 0 {
				union[u.ID] = *u
			}
			for _, key := range []string{id, u.UUID, u.Password, u.Name} {
				if key == "" {
					continue
				}
				if prev := index[key]; prev != nil && prev != u {
					return fmt.Errorf("duplicate identity on inbound %q", tag)
				}
				index[key], global[key] = u, u
			}
		}
		inbounds[tag], normalizedByInbound[tag] = index, norm
	}

	if engine != nil {
		var err error
		if a, ok := engine.(ContextUserApplier); ok {
			err = a.ApplyUsersByInboundContext(ctx, normalizedByInbound, oldByInbound)
		} else {
			err = engine.ApplyUsersByInbound(normalizedByInbound, oldByInbound)
		}
		if err != nil {
			return err
		}
	}

	var toClose []*limiterPair
	m.mu.Lock()
	if len(tags) == 1 && tags[0] == "" {
		inbounds = nil // legacy global snapshot
	}
	m.byInbound, m.users, m.bySecret = inbounds, union, global
	for id := range m.limiters {
		if _, ok := union[id]; !ok {
			toClose = append(toClose, m.detachLimiterLocked(id))
		}
	}
	for _, u := range union {
		m.updateLimiterLocked(u)
	}
	m.mu.Unlock()
	for _, l := range toClose {
		l.Close()
	}
	return nil
}

func (m *UserManager) updateLimiterLocked(u panelapi.User) {
	if !m.userLimitFlag {
		return
	}
	bytesPerSecond := MbpsToBytes(u.SpeedLimit)
	if l, ok := m.limiters[u.ID]; ok {
		l.SetRate(bytesPerSecond)
		return
	}
	p := newLimiterPair(bytesPerSecond)
	m.limiters[u.ID] = &p
}

func (m *UserManager) detachLimiterLocked(id int) *limiterPair {
	l := m.limiters[id]
	delete(m.limiters, id)
	return l
}

func (m *UserManager) lookup(tag, key string) *panelapi.User {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byInbound == nil {
		return m.bySecret[key]
	}
	return m.byInbound[tag][key]
}

func (m *UserManager) ResolveRoute(tag, raw string) (int, string, int64, bool, bool) {
	u := m.lookup(tag, raw)
	if u == nil {
		return 0, "", 0, false, false
	}
	return u.PanelID(), u.OutboundRef, u.OutboundID, u.ID == -1, true
}

func (m *UserManager) Resolve(user string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u := m.bySecret[user]; u != nil {
		return u.Identity()
	}
	return user
}

func (m *UserManager) IsActive(user string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bySecret[user] != nil
}
func (m *UserManager) IsActiveOnInbound(tag, raw string) bool {
	return m.lookup(tag, raw) != nil
}

// External authentication accepts only real secrets, never display names or IDs.
func authenticate(u *panelapi.User, secret string) (string, bool) {
	if u == nil || secret == "" || secret != u.UUID && secret != u.Password {
		return "", false
	}
	return u.Identity(), true
}
func authenticateRoute(u *panelapi.User, secret string) (string, int64, bool, bool) {
	id, ok := authenticate(u, secret)
	if !ok {
		return "", 0, false, false
	}
	return id, u.OutboundID, u.ID <= -2, true
}
func (m *UserManager) AuthenticateRoute(secret string) (string, int64, bool, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return authenticateRoute(m.bySecret[secret], secret)
}
func (m *UserManager) AuthenticateRouteOnInbound(tag, secret string) (string, int64, bool, bool) {
	return authenticateRoute(m.lookup(tag, secret), secret)
}

func (m *UserManager) AuthenticateCredential(secret string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return authenticate(m.bySecret[secret], secret)
}
func (m *UserManager) AuthenticateCredentialOnInbound(tag, secret string) (string, bool) {
	return authenticate(m.lookup(tag, secret), secret)
}

func (m *UserManager) ActiveIDs() map[string]struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]struct{}, len(m.users))
	for id := range m.users {
		out[fmt.Sprint(id)] = struct{}{}
	}
	return out
}

// InboundSnapshot returns the committed user snapshot for one inbound tag.
func (m *UserManager) InboundSnapshot(tag string) map[int]panelapi.User {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshotLocked(tag)
}
func (m *UserManager) snapshotLocked(tag string) map[int]panelapi.User {
	out := make(map[int]panelapi.User)
	for _, u := range m.byInbound[tag] {
		out[u.ID] = *u
	}
	return out
}

// DirectionalLimiters returns separate read and write limiters for both the
// node level and the per-user level.
func (m *UserManager) DirectionalLimiters(user string) (nodeRead, nodeWrite, userRead, userWrite *counter.RateLimiter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.nodeLimit != nil {
		nodeRead = m.nodeLimit.rx
		nodeWrite = m.nodeLimit.tx
	}
	if u := m.bySecret[user]; u != nil {
		if p := m.limiters[u.PanelID()]; p != nil {
			userRead, userWrite = p.rx, p.tx
		}
	}
	return
}

// Limiters returns a representative limiter for inspection / testing.
func (m *UserManager) Limiters(user string) (*counter.RateLimiter, *counter.RateLimiter) {
	node, _, perUser, _ := m.DirectionalLimiters(user)
	return node, perUser
}

func (m *UserManager) SetNodeRate(mbps int) { m.nodeLimit.SetRate(MbpsToBytes(mbps)) }

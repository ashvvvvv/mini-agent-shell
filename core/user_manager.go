package core

import (
	"context"
	"fmt"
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
	applyMu        sync.Mutex
	mu             sync.Mutex
	users          map[int]panelapi.User
	bySecret       map[string]int // identity lookup (ID / UUID / Password / Name) for trusted internal stats & loopback passthrough
	byCredential   map[string]int // strict authentication lookup (real secret UUID / Password ONLY; never numeric ID or display Name)
	inboundMembers map[string]map[int]struct{}
	nodeLimit      *limiterPair
	limiters       map[int]*limiterPair
	userLimitFlag  bool
}

func NewUserManager(nodeMbps int) *UserManager {
	return NewUserManagerWithOptions(nodeMbps, true)
}

func NewUserManagerWithOptions(nodeMbps int, enableUserRateLimit bool) *UserManager {
	nodeLim := newLimiterPair(MbpsToBytes(nodeMbps))
	return &UserManager{
		users:          make(map[int]panelapi.User),
		bySecret:       make(map[string]int),
		byCredential:   make(map[string]int),
		inboundMembers: nil,
		nodeLimit:      &nodeLim,
		limiters:       make(map[int]*limiterPair),
		userLimitFlag:  enableUserRateLimit,
	}
}

func MbpsToBytes(mbps int) int64 {
	if mbps <= 0 {
		return 0
	}
	return int64(mbps) * 1000 * 1000 / 8
}

func usersByID(users []panelapi.User) map[int]panelapi.User {
	m := make(map[int]panelapi.User, len(users))
	for _, u := range users {
		if u.ID > 0 {
			if u.Name == "" {
				u.Name = strconv.Itoa(u.ID)
			}
			if u.Password == "" {
				u.Password = u.UUID
			}
			m[u.ID] = u
		}
	}
	return m
}

func secretsFrom(users map[int]panelapi.User) map[string]int {
	out := make(map[string]int, len(users)*4)
	for id, u := range users {
		out[strconv.Itoa(id)] = id
		for _, secret := range []string{u.UUID, u.Password, u.Name} {
			if secret != "" {
				out[secret] = id
			}
		}
	}
	return out
}

// credentialsFrom indexes ONLY genuine secret credentials (UUID and Password)
// for external client authentication. Predictable identifiers such as numeric
// panel IDs or display Names are strictly excluded.
func credentialsFrom(users map[int]panelapi.User) map[string]int {
	out := make(map[string]int, len(users)*2)
	for id, u := range users {
		for _, secret := range []string{u.UUID, u.Password} {
			if secret != "" {
				out[secret] = id
			}
		}
	}
	return out
}

// ApplyEngine applies one shared user list to every inbound in engine
// (single- or dual-node mode). If engine is nil or has no inbounds, it
// refreshes global state only.
func (m *UserManager) ApplyEngine(engine Engine, users []panelapi.User) error {
	if engine == nil {
		return m.applyGlobal(users)
	}
	tags := engine.InboundTags()
	if len(tags) == 0 {
		return m.applyGlobal(users)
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

	// Normalize user Name/Password fields before passing to engine.
	normalizedByInbound := make(map[string][]panelapi.User, len(tags))
	for _, tag := range tags {
		src := usersByInbound[tag]
		norm := make([]panelapi.User, len(src))
		for i, u := range src {
			if u.ID > 0 && u.Name == "" {
				u.Name = strconv.Itoa(u.ID)
			}
			if u.Password == "" {
				u.Password = u.UUID
			}
			norm[i] = u
		}
		normalizedByInbound[tag] = norm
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

	nextByInbound := make(map[string]map[int]struct{}, len(normalizedByInbound))
	union := make(map[int]panelapi.User)
	for tag, users := range normalizedByInbound {
		members := make(map[int]struct{}, len(users))
		nextByInbound[tag] = members
		for _, u := range users {
			if u.ID <= 0 {
				continue
			}
			members[u.ID] = struct{}{}
			union[u.ID] = u
		}
	}

	var toClose []*limiterPair
	m.mu.Lock()
	m.inboundMembers = nextByInbound
	m.users = union
	m.bySecret = secretsFrom(union)
	m.byCredential = credentialsFrom(union)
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

func (m *UserManager) applyGlobal(users []panelapi.User) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	next := usersByID(users)
	var toClose []*limiterPair
	m.mu.Lock()
	for id := range m.limiters {
		if _, ok := next[id]; !ok {
			toClose = append(toClose, m.detachLimiterLocked(id))
		}
	}
	for _, u := range next {
		m.updateLimiterLocked(u)
	}
	m.inboundMembers = nil
	m.users = next
	m.bySecret = secretsFrom(next)
	m.byCredential = credentialsFrom(next)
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

func (m *UserManager) Resolve(user string) string {
	if user == "" {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if id, ok := m.bySecret[user]; ok {
		return fmt.Sprint(id)
	}
	return user
}

// IsActive reports whether rawUser matches an active user in the current
// panel snapshot (by numeric ID, UUID, password, or custom username).
// Intended for trusted internal identity resolution (e.g. stats attribution
// or loopback egress passthrough after inbound authentication).
func (m *UserManager) IsActive(rawUser string) bool {
	if rawUser == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.bySecret[rawUser]
	if !ok {
		return false
	}
	_, active := m.users[id]
	return active
}

// AuthenticateCredential validates an untrusted external client secret
// (such as Hysteria 2 HTTP auth `auth` token). It ONLY accepts real per-user
// secrets (UUID or Password) and strictly rejects predictable identifiers such
// as numeric panel user IDs or display Names.
func (m *UserManager) AuthenticateCredential(secret string) (string, bool) {
	if secret == "" {
		return "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byCredential[secret]
	if !ok {
		return "", false
	}
	if _, active := m.users[id]; !active {
		return "", false
	}
	return strconv.Itoa(id), true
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
	out := make(map[int]panelapi.User, len(m.inboundMembers[tag]))
	for id := range m.inboundMembers[tag] {
		out[id] = m.users[id]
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
	if m.userLimitFlag {
		if id, ok := m.bySecret[user]; ok {
			if p := m.limiters[id]; p != nil {
				userRead = p.rx
				userWrite = p.tx
			}
		}
	}
	return
}

// Limiters returns a representative limiter for inspection / testing.
func (m *UserManager) Limiters(user string) (*counter.RateLimiter, *counter.RateLimiter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var nodeLim, userLim *counter.RateLimiter
	if m.nodeLimit != nil {
		nodeLim = m.nodeLimit.rx
	}
	if m.userLimitFlag {
		if id, ok := m.bySecret[user]; ok {
			if p := m.limiters[id]; p != nil {
				userLim = p.rx
			}
		}
	}
	return nodeLim, userLim
}

func (m *UserManager) SetNodeRate(mbps int) { m.nodeLimit.SetRate(MbpsToBytes(mbps)) }

// Only legacy global snapshots may authenticate without a membership table.
func (m *UserManager) memberLocked(tag string, id int) bool {
	if m.inboundMembers == nil {
		_, ok := m.users[id]
		return ok
	}
	_, ok := m.inboundMembers[tag][id]
	return ok
}
func (m *UserManager) IsActiveOnInbound(tag, rawUser string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.bySecret[rawUser]
	return ok && m.memberLocked(tag, id)
}
func (m *UserManager) AuthenticateCredentialOnInbound(tag, secret string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byCredential[secret]
	if !ok || !m.memberLocked(tag, id) {
		return "", false
	}
	return strconv.Itoa(id), true
}

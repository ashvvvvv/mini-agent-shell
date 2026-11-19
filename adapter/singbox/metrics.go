package singbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"mini-agent-shell/core"
)

const maxClashBodyBytes = 8 << 20

type clashConnection struct {
	ID       string
	Inbound  string
	User     string
	Upload   int64
	Download int64
}

// ParseClashConnectionsJSON extracts per-connection byte counters and metadata
// from sing-box's Clash API `GET /connections` JSON payload.
func ParseClashConnectionsJSON(raw []byte) ([]clashConnection, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) {
		return nil, nil
	}
	var payload struct {
		Connections []struct {
			ID       string `json:"id"`
			Upload   int64  `json:"upload"`
			Download int64  `json:"download"`
			Metadata struct {
				Inbound     string `json:"inbound"`
				InboundName string `json:"inboundName"`
				User        string `json:"user"`
				AuthUser    string `json:"auth_user"`
			} `json:"metadata"`
		} `json:"connections"`
	}
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return nil, fmt.Errorf("parse clash /connections json: %w", err)
	}
	out := make([]clashConnection, 0, len(payload.Connections))
	for _, c := range payload.Connections {
		if c.ID == "" {
			continue
		}
		inTag := firstNonEmpty(c.Metadata.Inbound, c.Metadata.InboundName)
		user := firstNonEmpty(c.Metadata.User, c.Metadata.AuthUser)
		if user == "" {
			continue
		}
		out = append(out, clashConnection{
			ID:       c.ID,
			Inbound:  inTag,
			User:     user,
			Upload:   c.Upload,
			Download: c.Download,
		})
	}
	return out, nil
}

// ConnectionTracker converts per-connection cumulative byte counters from
// sing-box's Clash API `/connections` endpoint into incremental deltas,
// automatically pruning closed connection IDs so memory remains bounded.
type ConnectionTracker struct {
	mu   sync.Mutex
	last map[string][2]int64
}

func NewConnectionTracker() *ConnectionTracker {
	return &ConnectionTracker{
		last: make(map[string][2]int64),
	}
}

// Seed records already-open connections on attach so pre-attach traffic is not billed.
func (t *ConnectionTracker) Seed(conns []clashConnection) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range conns {
		t.last[c.ID] = [2]int64{c.Upload, c.Download}
	}
}

// Apply computes monotonic byte deltas for each active connection, credits them
// to hook, and prunes disappeared connection IDs.
func (t *ConnectionTracker) Apply(conns []clashConnection, hook *core.TrafficHook, defaultTag string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	seen := make(map[string]struct{}, len(conns))
	for _, c := range conns {
		seen[c.ID] = struct{}{}
		prev, ok := t.last[c.ID]
		var dUp, dDown int64
		if !ok {
			dUp = c.Upload
			dDown = c.Download
		} else {
			if c.Upload >= prev[0] {
				dUp = c.Upload - prev[0]
			} else {
				dUp = c.Upload
			}
			if c.Download >= prev[1] {
				dDown = c.Download - prev[1]
			} else {
				dDown = c.Download
			}
		}
		t.last[c.ID] = [2]int64{c.Upload, c.Download}

		if hook != nil && (dUp > 0 || dDown > 0) {
			tag := c.Inbound
			rawUser := c.User
			if prefix, rest, hasPrefix := strings.Cut(rawUser, "|"); hasPrefix && prefix != "" && rest != "" {
				tag = prefix
				rawUser = rest
			}
			if tag == "" {
				tag = defaultTag
			}
			st := hook.Storage(tag, rawUser)
			if dUp > 0 {
				st.UpCounter.Add(dUp)
			}
			if dDown > 0 {
				st.DownCounter.Add(dDown)
			}
		}
	}

	// Prune closed connections so map size stays proportional to active conns.
	for id := range t.last {
		if _, alive := seen[id]; !alive {
			delete(t.last, id)
		}
	}
}

// fetchClashConnections performs a minimal pure-stdlib HTTP/1.1 GET /connections
// against sing-box's Clash API controller without importing net/http.
func fetchClashConnections(ctx context.Context, addr, secret string) ([]byte, error) {
	hostPort := strings.TrimSpace(addr)
	hostPort = strings.TrimPrefix(hostPort, "http://")
	hostPort = strings.TrimSuffix(hostPort, "/")
	if hostPort == "" {
		return nil, fmt.Errorf("empty clash api address")
	}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return nil, fmt.Errorf("dial clash api %s: %w", hostPort, err)
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}

	var req strings.Builder
	req.WriteString("GET /connections HTTP/1.1\r\nHost: ")
	req.WriteString(hostPort)
	req.WriteString("\r\nConnection: close\r\nAccept: application/json\r\n")
	if secret != "" {
		req.WriteString("Authorization: Bearer ")
		req.WriteString(secret)
		req.WriteString("\r\n")
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 4096)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("read clash api status: %w", err)
	}
	fields := strings.Fields(statusLine)
	if len(fields) < 2 {
		return nil, fmt.Errorf("malformed clash api status %q", strings.TrimSpace(statusLine))
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil || code != 200 {
		return nil, fmt.Errorf("clash api returned status %q", strings.TrimSpace(statusLine))
	}

	var chunked bool
	contentLen := -1
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read clash api headers: %w", err)
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "transfer-encoding":
			if strings.Contains(strings.ToLower(v), "chunked") {
				chunked = true
			}
		case "content-length":
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
				contentLen = n
			}
		}
	}

	if chunked {
		return readChunkedBody(br, maxClashBodyBytes)
	}
	if contentLen >= 0 {
		if contentLen > maxClashBodyBytes {
			return nil, fmt.Errorf("clash api response too large (%d bytes)", contentLen)
		}
		body := make([]byte, contentLen)
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, err
		}
		return body, nil
	}
	body, err := io.ReadAll(io.LimitReader(br, maxClashBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxClashBodyBytes {
		return nil, fmt.Errorf("clash api response exceeded %d bytes", maxClashBodyBytes)
	}
	return body, nil
}

func readChunkedBody(br *bufio.Reader, limit int) ([]byte, error) {
	var out bytes.Buffer
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		sizeHex := strings.TrimSpace(line)
		if semi := strings.IndexByte(sizeHex, ';'); semi >= 0 {
			sizeHex = strings.TrimSpace(sizeHex[:semi])
		}
		sz, err := strconv.ParseInt(sizeHex, 16, 64)
		if err != nil || sz < 0 {
			return nil, fmt.Errorf("invalid chunk size %q", sizeHex)
		}
		if sz == 0 {
			return out.Bytes(), nil
		}
		if int64(out.Len())+sz > int64(limit) {
			return nil, fmt.Errorf("chunked clash api response exceeded %d bytes", limit)
		}
		if _, err := io.CopyN(&out, br, sz); err != nil {
			return nil, err
		}
		// Consume trailing CRLF after chunk payload.
		if _, err := br.ReadString('\n'); err != nil {
			return nil, err
		}
	}
}

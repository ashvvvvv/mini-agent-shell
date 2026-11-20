package hysteria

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

const maxAPIBodyBytes = 8 << 20

// userTrafficEntry mirrors Hysteria 2 `GET /traffic` per-user JSON object.
// From the server perspective:
//   - RX = bytes received from client (client upload -> UpCounter)
//   - TX = bytes transmitted to client (client download -> DownCounter)
type userTrafficEntry struct {
	TX int64 `json:"tx"`
	RX int64 `json:"rx"`
}

// ParseTrafficJSON parses the JSON response of Hysteria 2 `GET /traffic`.
func ParseTrafficJSON(raw []byte) (map[string][2]int64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) {
		return map[string][2]int64{}, nil
	}
	var m map[string]userTrafficEntry
	if err := json.Unmarshal(trimmed, &m); err != nil {
		return nil, fmt.Errorf("parse hysteria /traffic json: %w", err)
	}
	out := make(map[string][2]int64, len(m))
	for id, v := range m {
		if id == "" {
			continue
		}
		// [0] = client upload (server RX), [1] = client download (server TX)
		out[id] = [2]int64{v.RX, v.TX}
	}
	return out, nil
}

// MetricsTracker converts Hysteria 2's cumulative per-user traffic counters
// into monotonic deltas fed into core.TrafficHook, with baseline seeding on
// attach and restart-zero protection.
type MetricsTracker struct {
	mu   sync.Mutex
	last map[string][2]int64
}

func NewMetricsTracker() *MetricsTracker {
	return &MetricsTracker{
		last: make(map[string][2]int64),
	}
}

func (t *MetricsTracker) Seed(initial map[string][2]int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, vals := range initial {
		t.last[id] = vals
	}
}

func (t *MetricsTracker) Apply(current map[string][2]int64, hook *core.TrafficHook, inboundTag string) {
	if hook == nil || len(current) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	for id, cur := range current {
		prev, seen := t.last[id]
		var dUp, dDown int64
		if !seen {
			dUp = cur[0]
			dDown = cur[1]
		} else {
			if cur[0] >= prev[0] {
				dUp = cur[0] - prev[0]
			} else {
				// Hysteria server restarted and counters reset from 0.
				dUp = cur[0]
			}
			if cur[1] >= prev[1] {
				dDown = cur[1] - prev[1]
			} else {
				dDown = cur[1]
			}
		}
		t.last[id] = cur
		if dUp > 0 || dDown > 0 {
			st := hook.Storage(inboundTag, id)
			if dUp > 0 {
				st.UpCounter.Add(dUp)
			}
			if dDown > 0 {
				st.DownCounter.Add(dDown)
			}
		}
	}
}

// doHysteriaAPI performs a minimal pure-stdlib HTTP/1.1 request against
// Hysteria 2's `trafficStats` API (using raw `Authorization: <secret>`).
func doHysteriaAPI(ctx context.Context, addr, secret, method, path string, body []byte) ([]byte, error) {
	hostPort := normalizeDialAddr(addr)
	if hostPort == "" {
		return nil, fmt.Errorf("empty hysteria trafficStats address")
	}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return nil, fmt.Errorf("dial hysteria trafficStats %s: %w", hostPort, err)
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}

	var req bytes.Buffer
	req.WriteString(method)
	req.WriteByte(' ')
	req.WriteString(path)
	req.WriteString(" HTTP/1.1\r\nHost: ")
	req.WriteString(hostPort)
	req.WriteString("\r\nConnection: close\r\n")
	if secret != "" {
		// Hysteria 2 trafficStats API expects the raw secret in Authorization header.
		req.WriteString("Authorization: ")
		req.WriteString(secret)
		req.WriteString("\r\n")
	}
	if len(body) > 0 {
		req.WriteString("Content-Type: application/json\r\nContent-Length: ")
		req.WriteString(strconv.Itoa(len(body)))
		req.WriteString("\r\n")
	}
	req.WriteString("\r\n")
	if len(body) > 0 {
		req.Write(body)
	}
	if _, err := conn.Write(req.Bytes()); err != nil {
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 4096)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("read hysteria api status: %w", err)
	}
	fields := strings.Fields(statusLine)
	if len(fields) < 2 {
		return nil, fmt.Errorf("malformed hysteria api status %q", strings.TrimSpace(statusLine))
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil || code/100 != 2 {
		return nil, fmt.Errorf("hysteria api %s %s returned %q", method, path, strings.TrimSpace(statusLine))
	}

	chunked := false
	contentLen := -1
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read hysteria api headers: %w", err)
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
		return readChunked(br, maxAPIBodyBytes)
	}
	if contentLen >= 0 {
		if contentLen > maxAPIBodyBytes {
			return nil, fmt.Errorf("hysteria api response too large (%d bytes)", contentLen)
		}
		resp := make([]byte, contentLen)
		if _, err := io.ReadFull(br, resp); err != nil {
			return nil, err
		}
		return resp, nil
	}
	resp, err := io.ReadAll(io.LimitReader(br, maxAPIBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(resp) > maxAPIBodyBytes {
		return nil, fmt.Errorf("hysteria api response exceeded %d bytes", maxAPIBodyBytes)
	}
	return resp, nil
}

func fetchTraffic(ctx context.Context, addr, secret string) (map[string][2]int64, error) {
	raw, err := doHysteriaAPI(ctx, addr, secret, "GET", "/traffic", nil)
	if err != nil {
		return nil, err
	}
	return ParseTrafficJSON(raw)
}

// ParseOnlineJSON parses Hysteria 2's `GET /online` response (`{"<id>": <conns>}`).
func ParseOnlineJSON(raw []byte) (map[string]int, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) {
		return map[string]int{}, nil
	}
	var m map[string]int
	if err := json.Unmarshal(trimmed, &m); err != nil {
		return nil, fmt.Errorf("parse hysteria /online json: %w", err)
	}
	return m, nil
}

func fetchOnline(ctx context.Context, addr, secret string) (map[string]int, error) {
	raw, err := doHysteriaAPI(ctx, addr, secret, "GET", "/online", nil)
	if err != nil {
		return nil, err
	}
	return ParseOnlineJSON(raw)
}

func kickUsers(ctx context.Context, addr, secret string, ids []string) error {
	if len(ids) == 0 || strings.TrimSpace(addr) == "" {
		return nil
	}
	payload, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	_, err = doHysteriaAPI(ctx, addr, secret, "POST", "/kick", payload)
	return err
}

func readChunked(br *bufio.Reader, limit int) ([]byte, error) {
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
			return nil, fmt.Errorf("chunked body exceeded %d bytes", limit)
		}
		if _, err := io.CopyN(&out, br, sz); err != nil {
			return nil, err
		}
		if _, err := br.ReadString('\n'); err != nil {
			return nil, err
		}
	}
}

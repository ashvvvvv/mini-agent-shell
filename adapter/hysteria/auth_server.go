package hysteria

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

const maxAuthReqBodyBytes = 64 << 10

// authServer is a pure-stdlib zero-net/http HTTP/1.1 callback server
// implementing Hysteria 2's `auth.type: http` protocol with persistent
// keep-alive support for sub-millisecond authentication latency.
type authServer struct {
	inboundTag   string
	routeChains  bool
	ln           net.Listener
	expectedPath string
	hook         *core.TrafficHook
	wg           sync.WaitGroup

	revMu        sync.RWMutex
	revoked      map[string]struct{} // deleted user IDs marked revoked before POST /kick
	revokedCreds map[string]struct{} // rotated old secrets blocked before POST /kick while allowing new secrets (H-01)
}

func formatAuthID(panelID string, outboundID int64, isChain, routeChains bool) string {
	if !routeChains || !isChain {
		return panelID
	}
	return panelID + "@" + strconv.FormatInt(outboundID, 10)
}

func userAuthID(u panelapi.User, routeChains bool) string {
	return formatAuthID(u.Identity(), u.OutboundID, u.ID <= -2, routeChains)
}

func startAuthServer(listenAddr, expectedPath string, hook *core.TrafficHook, tags ...string) (*authServer, error) {
	var tag string
	if len(tags) > 0 {
		tag = tags[0]
	}
	return startAuthServerWithChains(listenAddr, expectedPath, hook, tag, false)
}

func startAuthServerWithChains(listenAddr, expectedPath string, hook *core.TrafficHook, tag string, routeChains bool) (*authServer, error) {
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = defaultAuthListen
	}
	if strings.TrimSpace(expectedPath) == "" {
		expectedPath = defaultAuthPath
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen hysteria auth callback %q: %w", listenAddr, err)
	}
	s := &authServer{
		inboundTag:   tag,
		routeChains:  routeChains,
		ln:           ln,
		expectedPath: expectedPath,
		hook:         hook,
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

func (s *authServer) Addr() string {
	return s.ln.Addr().String()
}

func (s *authServer) URL() string {
	return "http://" + s.Addr() + s.expectedPath
}

func (s *authServer) Close() error {
	err := s.ln.Close()
	s.wg.Wait()
	return err
}

func (s *authServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *authServer) handleConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReaderSize(conn, 4096)

	for {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		reqLine, err := br.ReadString('\n')
		if err != nil {
			return
		}
		fields := strings.Fields(strings.TrimSpace(reqLine))
		if len(fields) < 3 {
			writeAuthHTTP(conn, "400 Bad Request", `{"ok":false}`, true)
			return
		}
		method := fields[0]
		target := fields[1]
		proto := fields[2]
		closeAfter := strings.EqualFold(proto, "HTTP/1.0")

		contentLen := 0
		chunked := false
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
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
			case "content-length":
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
					contentLen = n
				}
			case "transfer-encoding":
				if strings.Contains(strings.ToLower(v), "chunked") {
					chunked = true
				}
			case "connection":
				lv := strings.ToLower(v)
				if strings.Contains(lv, "close") {
					closeAfter = true
				} else if strings.Contains(lv, "keep-alive") {
					closeAfter = false
				}
			}
		}

		var body []byte
		if chunked {
			body, err = readChunked(br, maxAuthReqBodyBytes)
			if err != nil {
				writeAuthHTTP(conn, "400 Bad Request", `{"ok":false}`, true)
				return
			}
		} else if contentLen > 0 {
			if contentLen > maxAuthReqBodyBytes {
				writeAuthHTTP(conn, "413 Payload Too Large", `{"ok":false}`, true)
				return
			}
			body = make([]byte, contentLen)
			if _, err := io.ReadFull(br, body); err != nil {
				return
			}
		}

		pathOnly := target
		if q := strings.IndexByte(pathOnly, '?'); q >= 0 {
			pathOnly = pathOnly[:q]
		}
		if method != "POST" || (s.expectedPath != "" && pathOnly != s.expectedPath) {
			writeAuthHTTP(conn, "404 Not Found", `{"ok":false}`, closeAfter)
			if closeAfter {
				return
			}
			continue
		}

		respBody := s.authenticate(body)
		if err := writeAuthHTTP(conn, "200 OK", respBody, closeAfter); err != nil || closeAfter {
			return
		}
	}
}

func (s *authServer) setRevoked(deletedIDs, activeIDs, rotatedOldCreds []string) {
	if s == nil {
		return
	}
	s.revMu.Lock()
	defer s.revMu.Unlock()
	if s.revoked == nil && len(deletedIDs) > 0 {
		s.revoked = make(map[string]struct{}, len(deletedIDs))
	}
	for _, id := range deletedIDs {
		s.revoked[id] = struct{}{}
	}
	for _, id := range activeIDs {
		delete(s.revoked, id)
	}
	if len(rotatedOldCreds) == 0 {
		s.revokedCreds = nil
	} else {
		creds := make(map[string]struct{}, len(rotatedOldCreds))
		for _, c := range rotatedOldCreds {
			if c != "" {
				creds[c] = struct{}{}
			}
		}
		s.revokedCreds = creds
	}
}

func (s *authServer) isRevoked(resolvedID, matchedSecret string) bool {
	s.revMu.RLock()
	_, badID := s.revoked[resolvedID]
	_, badCred := s.revokedCreds[matchedSecret]
	s.revMu.RUnlock()
	return badID || badCred
}

func (s *authServer) authenticate(body []byte) string {
	if s.hook == nil || s.hook.Users() == nil {
		return `{"ok":false}`
	}
	var req struct {
		Addr string `json:"addr"`
		Auth string `json:"auth"`
		TX   uint64 `json:"tx"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return `{"ok":false}`
	}
	credential := strings.TrimSpace(req.Auth)
	if credential == "" {
		return `{"ok":false}`
	}

	users := s.hook.Users()
	matchedSecret := credential
	authenticate := func(secret string) (string, int64, bool, bool) {
		if s.inboundTag == "" {
			return users.AuthenticateRoute(secret)
		}
		return users.AuthenticateRouteOnInbound(s.inboundTag, secret)
	}
	panelID, outboundID, isChain, ok := authenticate(credential)
	if !ok {
		// Support optional "<label>:<secret>" format while still strictly
		// authenticating ONLY genuine per-user secrets (never numeric ID or Name).
		if label, pass, hasColon := strings.Cut(credential, ":"); hasColon && pass != "" {
			if id, obID, chain, passOK := authenticate(pass); passOK {
				// If a non-empty label matches some OTHER active user, reject cross-user spoofing.
				if label != "" && users.IsActive(label) && s.hook.ResolveUser(label) != id {
					return `{"ok":false}`
				}
				panelID = id
				outboundID = obID
				isChain = chain
				matchedSecret = pass
				ok = true
			}
		}
	}
	authID := formatAuthID(panelID, outboundID, isChain, s.routeChains)
	if !ok || panelID == "" || s.isRevoked(authID, matchedSecret) {
		return `{"ok":false}`
	}
	out, err := json.Marshal(struct {
		OK bool   `json:"ok"`
		ID string `json:"id"`
	}{
		OK: true,
		ID: authID,
	})
	if err != nil {
		return `{"ok":false}`
	}
	return string(out)
}

func writeAuthHTTP(conn net.Conn, status, body string, closeConn bool) error {
	connHdr := "keep-alive"
	if closeConn {
		connHdr = "close"
	}
	var buf bytes.Buffer
	buf.WriteString("HTTP/1.1 ")
	buf.WriteString(status)
	buf.WriteString("\r\nContent-Type: application/json\r\nContent-Length: ")
	buf.WriteString(strconv.Itoa(len(body)))
	buf.WriteString("\r\nConnection: ")
	buf.WriteString(connHdr)
	buf.WriteString("\r\n\r\n")
	buf.WriteString(body)
	_, err := conn.Write(buf.Bytes())
	return err
}

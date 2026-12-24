package panelapi

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	streamMaxRedirects = 6
	streamReadBufSize  = 32 << 10
	streamDialTimeout  = 20 * time.Second
)

// OpenStreamGET performs a streaming HTTP/1.1 GET without importing net/http,
// following up to 6 redirects (disallowing HTTPS -> HTTP downgrades). Callers
// must close the returned ReadCloser to release the underlying connection.
func OpenStreamGET(ctx context.Context, rawURL, userAgent string) (io.ReadCloser, error) {
	if userAgent == "" {
		userAgent = "mini-agent-shell/2"
	}
	curURL := strings.TrimSpace(rawURL)
	wasHTTPS := false
	for hops := 0; hops <= streamMaxRedirects; hops++ {
		u, err := url.Parse(curURL)
		if err != nil {
			return nil, fmt.Errorf("invalid download url: %w", err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("unsupported download scheme %q", u.Scheme)
		}
		if wasHTTPS && u.Scheme != "https" {
			return nil, fmt.Errorf("refusing https to http redirect downgrade")
		}
		if u.Scheme == "https" {
			wasHTTPS = true
		}

		rc, redirectURL, err := openSingleStreamGET(ctx, u, userAgent)
		if err != nil {
			return nil, err
		}
		if redirectURL != "" {
			next, err := u.Parse(redirectURL)
			if err != nil {
				return nil, fmt.Errorf("invalid redirect location %q: %w", redirectURL, err)
			}
			curURL = next.String()
			continue
		}
		return rc, nil
	}
	return nil, fmt.Errorf("too many redirects (%d)", streamMaxRedirects)
}

func openSingleStreamGET(ctx context.Context, u *url.URL, userAgent string) (io.ReadCloser, string, error) {
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	d := net.Dialer{Timeout: streamDialTimeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, "", err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	closeConn := func() {
		stop()
		_ = conn.Close()
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if u.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: u.Hostname(),
			NextProtos: []string{"http/1.1"},
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			closeConn()
			return nil, "", err
		}
		conn = tlsConn
	}

	hostHeader := u.Host
	if u.Port() != "" {
		hostHeader = net.JoinHostPort(u.Hostname(), u.Port())
	}
	req := "GET " + u.RequestURI() + " HTTP/1.1\r\n" +
		"Host: " + hostHeader + "\r\n" +
		"User-Agent: " + userAgent + "\r\n" +
		"Accept: */*\r\n" +
		"Accept-Encoding: identity\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		closeConn()
		return nil, "", err
	}

	reader := bufio.NewReaderSize(conn, streamReadBufSize)
	left := 32 << 10
	statusLine, err := boundedLine(reader, &left)
	if err != nil {
		closeConn()
		return nil, "", err
	}
	fields := strings.Fields(strings.TrimSpace(statusLine))
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		closeConn()
		return nil, "", fmt.Errorf("malformed http status line %q", strings.TrimSpace(statusLine))
	}
	statusCode, err := strconv.Atoi(fields[1])
	if err != nil {
		closeConn()
		return nil, "", fmt.Errorf("malformed http status code in %q", strings.TrimSpace(statusLine))
	}
	respHeaders := make(map[string]string, 12)
	for {
		line, err := boundedLine(reader, &left)
		if err != nil {
			closeConn()
			return nil, "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if idx := strings.IndexByte(line, ':'); idx > 0 {
			respHeaders[strings.ToLower(strings.TrimSpace(line[:idx]))] = strings.TrimSpace(line[idx+1:])
		}
	}

	switch statusCode {
	case 301, 302, 303, 307, 308:
		loc := respHeaders["location"]
		closeConn()
		if loc == "" {
			return nil, "", fmt.Errorf("http %d redirect missing Location header", statusCode)
		}
		return nil, loc, nil
	case 200:
	default:
		closeConn()
		return nil, "", fmt.Errorf("unexpected http status %d", statusCode)
	}

	var body io.Reader
	if strings.Contains(strings.ToLower(respHeaders["transfer-encoding"]), "chunked") {
		body = &chunkedStreamReader{r: reader}
	} else if cl := respHeaders["content-length"]; cl != "" {
		n, err := strconv.ParseInt(cl, 10, 64)
		if err != nil || n < 0 {
			closeConn()
			return nil, "", fmt.Errorf("invalid content-length %q", cl)
		}
		body = &exactLengthReader{r: reader, remaining: n}
	} else {
		body = reader
	}

	return &streamReadCloser{r: body, closeFn: closeConn}, "", nil
}

type streamReadCloser struct {
	r       io.Reader
	closeFn func()
	closed  bool
}

func (s *streamReadCloser) Read(p []byte) (int, error) {
	return s.r.Read(p)
}

func (s *streamReadCloser) Close() error {
	if !s.closed {
		s.closed = true
		s.closeFn()
	}
	return nil
}

type exactLengthReader struct {
	r         io.Reader
	remaining int64
}

func (e *exactLengthReader) Read(p []byte) (int, error) {
	if e.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > e.remaining {
		p = p[:e.remaining]
	}
	n, err := e.r.Read(p)
	e.remaining -= int64(n)
	if err == io.EOF && e.remaining > 0 {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

type chunkedStreamReader struct {
	r         *bufio.Reader
	remaining int64
	eof       bool
}

func (c *chunkedStreamReader) Read(p []byte) (int, error) {
	if c.eof {
		return 0, io.EOF
	}
	for c.remaining == 0 {
		left := 32 << 10
		sizeLine, err := boundedLine(c.r, &left)
		if err != nil {
			return 0, err
		}
		sizeText := strings.TrimSpace(sizeLine)
		if idx := strings.IndexByte(sizeText, ';'); idx >= 0 {
			sizeText = sizeText[:idx]
		}
		size, err := strconv.ParseInt(sizeText, 16, 64)
		if err != nil || size < 0 {
			return 0, fmt.Errorf("malformed chunk size %q", sizeText)
		}
		if size == 0 {
			for {
				line, err := boundedLine(c.r, &left)
				if err != nil {
					return 0, err
				}
				if strings.TrimRight(line, "\r\n") == "" {
					c.eof = true
					return 0, io.EOF
				}
			}
		}
		c.remaining = size
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.r.Read(p)
	c.remaining -= int64(n)
	if c.remaining == 0 && err == nil {
		var crlf [2]byte
		if _, cerr := io.ReadFull(c.r, crlf[:]); cerr != nil {
			return n, cerr
		}
		if crlf != [2]byte{'\r', '\n'} {
			return n, fmt.Errorf("invalid chunk terminator")
		}
	}
	if err == io.EOF && !c.eof {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

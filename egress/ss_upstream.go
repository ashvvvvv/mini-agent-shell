package egress

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	ssMaxPayloadLen = 0x3FFF // 16383 bytes per Shadowsocks AEAD TCP chunk
	ssNonceSize     = 12
	ssTagSize       = 16
	ssSubkeyInfo    = "ss-subkey"
	ssMaxUDPPacket  = 65536
)

type ssCipherSpec struct {
	canonical string
	keySize   int
	saltSize  int
	newAEAD   func(key []byte) (cipher.AEAD, error)
}

var (
	ssAES128GCM = &ssCipherSpec{
		canonical: "aes-128-gcm",
		keySize:   16,
		saltSize:  16,
		newAEAD:   newAESGCM,
	}
	ssAES256GCM = &ssCipherSpec{
		canonical: "aes-256-gcm",
		keySize:   32,
		saltSize:  32,
		newAEAD:   newAESGCM,
	}
	ssChaCha20Poly1305 = &ssCipherSpec{
		canonical: "chacha20-ietf-poly1305",
		keySize:   32,
		saltSize:  32,
		newAEAD:   chacha20poly1305.New,
	}
)

var ssUDPBufPool = sync.Pool{
	New: func() any {
		// Enough headroom for salt + max UDP payload + AEAD tag.
		b := make([]byte, ssMaxUDPPacket+128)
		return &b
	},
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func lookupSSCipher(method string) *ssCipherSpec {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "aes-128-gcm", "aead_aes_128_gcm":
		return ssAES128GCM
	case "aes-256-gcm", "aead_aes_256_gcm":
		return ssAES256GCM
	case "chacha20-ietf-poly1305", "aead_chacha20_poly1305":
		return ssChaCha20Poly1305
	default:
		return nil
	}
}

// IsNativeSSMethod reports whether a Shadowsocks cipher is natively supported
// by egress without spawning an external companion process.
func IsNativeSSMethod(method string) bool {
	return lookupSSCipher(method) != nil
}

// CanonicalSSMethod returns the normalized cipher name for a natively supported
// Shadowsocks AEAD method, or "" if unsupported.
func CanonicalSSMethod(method string) string {
	if spec := lookupSSCipher(method); spec != nil {
		return spec.canonical
	}
	return ""
}

func parseSSUpstream(u *url.URL, raw string) (upstreamDialer, error) {
	if u.Host == "" {
		return nil, fmt.Errorf("upstream %q missing host:port", raw)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	port, portErr := strconv.Atoi(portStr)
	if err != nil || host == "" || portErr != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("upstream %q requires explicit host:port", raw)
	}
	if strings.TrimSpace(u.Query().Get("plugin")) != "" {
		return nil, fmt.Errorf("ss upstream plugins are not supported natively")
	}
	if u.User == nil {
		return nil, fmt.Errorf("ss upstream missing method and password")
	}
	var method, password string
	if pass, hasPass := u.User.Password(); hasPass {
		method = u.User.Username()
		password = pass
	} else {
		decoded, ok := decodeSIP002UserInfo(u.User.Username())
		if !ok {
			return nil, fmt.Errorf("ss upstream requires method:password credentials")
		}
		var hasColon bool
		method, password, hasColon = strings.Cut(decoded, ":")
		if !hasColon {
			return nil, fmt.Errorf("ss upstream credentials missing ':' separator")
		}
	}
	spec := lookupSSCipher(method)
	if spec == nil {
		return nil, fmt.Errorf("unsupported native ss cipher %q", method)
	}
	if password == "" {
		return nil, fmt.Errorf("ss upstream requires non-empty password")
	}
	return &ssUpstream{
		addr:      u.Host,
		host:      host,
		port:      port,
		spec:      spec,
		masterKey: evpBytesToKey(password, spec.keySize),
		dialer:    net.Dialer{Timeout: 10 * time.Second},
	}, nil
}

func decodeSIP002UserInfo(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) > 0 {
			return string(raw), true
		}
	}
	return "", false
}

// evpBytesToKey derives the legacy Shadowsocks master key via iterative MD5.
func evpBytesToKey(password string, keyLen int) []byte {
	var prev []byte
	out := make([]byte, 0, keyLen+md5.Size)
	h := md5.New()
	for len(out) < keyLen {
		h.Reset()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(prev[:0])
		out = append(out, prev...)
	}
	return out[:keyLen]
}

func deriveSSAEAD(spec *ssCipherSpec, masterKey, salt []byte) (cipher.AEAD, error) {
	subkey := make([]byte, spec.keySize)
	r := hkdf.New(sha1.New, masterKey, salt, []byte(ssSubkeyInfo))
	if _, err := io.ReadFull(r, subkey); err != nil {
		return nil, err
	}
	return spec.newAEAD(subkey)
}

func incSSNonce(nonce *[ssNonceSize]byte) {
	for i := range nonce {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
}

func encodeSocks5Addr(host string, port int) ([]byte, error) {
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %d", port)
	}
	var buf [300]byte
	off := 0
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf[off] = socks5AtypIPv4
			copy(buf[off+1:off+5], ip4)
			off += 5
		} else {
			buf[off] = socks5AtypIPv6
			copy(buf[off+1:off+17], ip.To16())
			off += 17
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid target domain length: %d", len(host))
		}
		buf[off] = socks5AtypDomain
		buf[off+1] = byte(len(host))
		copy(buf[off+2:off+2+len(host)], host)
		off += 2 + len(host)
	}
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(port))
	off += 2
	out := make([]byte, off)
	copy(out, buf[:off])
	return out, nil
}

// --- Native Shadowsocks AEAD Upstream (TCP + UDP) ---

type ssUpstream struct {
	addr      string
	host      string
	port      int
	spec      *ssCipherSpec
	masterKey []byte
	dialer    net.Dialer
}

func (u *ssUpstream) DialTCP(ctx context.Context, dstHost string, dstPort int) (net.Conn, error) {
	targetAddr, err := encodeSocks5Addr(dstHost, dstPort)
	if err != nil {
		return nil, err
	}
	conn, err := u.dialer.DialContext(ctx, "tcp", u.addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(dl)
	} else {
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	}

	salt := make([]byte, u.spec.saltSize)
	if _, err := rand.Read(salt); err != nil {
		_ = conn.Close()
		return nil, err
	}
	writeAEAD, err := deriveSSAEAD(u.spec, u.masterKey, salt)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	sc := &ssTCPConn{
		conn:      conn,
		spec:      u.spec,
		masterKey: u.masterKey,
		writeAEAD: writeAEAD,
	}

	// Send [salt][encrypted target address chunk] immediately (0-RTT, no wait
	// for server reply) so server-first protocols such as SSH/SMTP never stall.
	frame := make([]byte, 0, len(salt)+2+ssTagSize+len(targetAddr)+ssTagSize)
	frame = append(frame, salt...)
	frame = sc.appendEncryptedChunkLocked(frame, targetAddr)
	if _, err := writeFull(conn, frame); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Time{})
	return sc, nil
}

func (u *ssUpstream) OpenUDP(ctx context.Context) (udpTargetRelay, error) {
	remoteAddr, err := resolveUDPAddr(ctx, u.host, u.port)
	if err != nil {
		return nil, err
	}
	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	_ = udpConn.SetReadBuffer(1 << 20)
	_ = udpConn.SetWriteBuffer(1 << 20)
	return &ssUDPRelay{
		conn:       udpConn,
		remoteAddr: remoteAddr,
		spec:       u.spec,
		masterKey:  u.masterKey,
	}, nil
}

type ssTCPConn struct {
	conn      net.Conn
	spec      *ssCipherSpec
	masterKey []byte

	readMu       sync.Mutex
	readAEAD     cipher.AEAD
	readNonce    [ssNonceSize]byte
	readCipher   []byte
	readPlain    []byte
	readLeftover []byte

	writeMu    sync.Mutex
	writeAEAD  cipher.AEAD
	writeNonce [ssNonceSize]byte
	writeBuf   []byte
}

func (c *ssTCPConn) appendEncryptedChunkLocked(dst, plain []byte) []byte {
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(plain)))
	dst = c.writeAEAD.Seal(dst, c.writeNonce[:], lenBuf[:], nil)
	incSSNonce(&c.writeNonce)
	dst = c.writeAEAD.Seal(dst, c.writeNonce[:], plain, nil)
	incSSNonce(&c.writeNonce)
	return dst
}

func (c *ssTCPConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.writeBuf == nil {
		c.writeBuf = make([]byte, 0, 2+ssTagSize+ssMaxPayloadLen+ssTagSize)
	}
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > ssMaxPayloadLen {
			n = ssMaxPayloadLen
		}
		frame := c.appendEncryptedChunkLocked(c.writeBuf[:0], p[:n])
		if _, err := writeFull(c.conn, frame); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (c *ssTCPConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.readLeftover) > 0 {
		n := copy(p, c.readLeftover)
		c.readLeftover = c.readLeftover[n:]
		return n, nil
	}

	if c.readAEAD == nil {
		salt := make([]byte, c.spec.saltSize)
		if _, err := io.ReadFull(c.conn, salt); err != nil {
			return 0, err
		}
		aead, err := deriveSSAEAD(c.spec, c.masterKey, salt)
		if err != nil {
			return 0, err
		}
		c.readAEAD = aead
	}

	var encLen [2 + ssTagSize]byte
	if _, err := io.ReadFull(c.conn, encLen[:]); err != nil {
		return 0, err
	}
	var lenPlainBuf [2]byte
	lenPlain, err := c.readAEAD.Open(lenPlainBuf[:0], c.readNonce[:], encLen[:], nil)
	if err != nil {
		return 0, fmt.Errorf("ss aead decrypt chunk length: %w", err)
	}
	incSSNonce(&c.readNonce)

	rawLen := binary.BigEndian.Uint16(lenPlain)
	if rawLen == 0 || rawLen > ssMaxPayloadLen {
		return 0, fmt.Errorf("ss aead invalid chunk length %d", rawLen)
	}
	needCipher := int(rawLen) + ssTagSize
	if cap(c.readCipher) < needCipher {
		c.readCipher = make([]byte, needCipher)
	} else {
		c.readCipher = c.readCipher[:needCipher]
	}
	if _, err := io.ReadFull(c.conn, c.readCipher); err != nil {
		return 0, err
	}
	if cap(c.readPlain) < int(rawLen) {
		c.readPlain = make([]byte, 0, int(rawLen))
	}
	plain, err := c.readAEAD.Open(c.readPlain[:0], c.readNonce[:], c.readCipher, nil)
	if err != nil {
		return 0, fmt.Errorf("ss aead decrypt chunk payload: %w", err)
	}
	incSSNonce(&c.readNonce)
	c.readPlain = plain

	n := copy(p, plain)
	c.readLeftover = plain[n:]
	return n, nil
}

func (c *ssTCPConn) CloseWrite() error {
	if tc, ok := c.conn.(interface{ CloseWrite() error }); ok {
		return tc.CloseWrite()
	}
	return nil
}

func (c *ssTCPConn) Close() error                       { return c.conn.Close() }
func (c *ssTCPConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *ssTCPConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *ssTCPConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *ssTCPConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *ssTCPConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

type ssUDPRelay struct {
	conn       *net.UDPConn
	remoteAddr *net.UDPAddr
	spec       *ssCipherSpec
	masterKey  []byte
	closeOnce  sync.Once
}

func (r *ssUDPRelay) SendTo(_ context.Context, _ net.IP, _ string, _ int, rawClientPacket []byte, hdrLen int) (int, error) {
	if len(rawClientPacket) <= 3 || rawClientPacket[0] != 0 || rawClientPacket[1] != 0 || rawClientPacket[2] != 0 {
		return 0, fmt.Errorf("invalid socks5 udp datagram")
	}
	plain := rawClientPacket[3:]
	saltSize := r.spec.saltSize
	if saltSize+len(plain)+ssTagSize > ssMaxUDPPacket+128 {
		return 0, fmt.Errorf("ss udp packet too large: %d", len(plain))
	}

	bufPtr := ssUDPBufPool.Get().(*[]byte)
	defer ssUDPBufPool.Put(bufPtr)
	out := *bufPtr

	salt := out[:saltSize]
	if _, err := rand.Read(salt); err != nil {
		return 0, err
	}
	aead, err := deriveSSAEAD(r.spec, r.masterKey, salt)
	if err != nil {
		return 0, err
	}
	var zeroNonce [ssNonceSize]byte
	sealed := aead.Seal(out[saltSize:saltSize], zeroNonce[:], plain, nil)
	if _, err := r.conn.WriteToUDP(out[:saltSize+len(sealed)], r.remoteAddr); err != nil {
		return 0, err
	}
	return len(rawClientPacket) - hdrLen, nil
}

func (r *ssUDPRelay) RecvFrom(buf []byte) (int, int, int, error) {
	rawPtr := ssUDPBufPool.Get().(*[]byte)
	defer ssUDPBufPool.Put(rawPtr)
	raw := *rawPtr

	saltSize := r.spec.saltSize
	minLen := saltSize + ssTagSize + 7 // minimum ATYP(1) + IPv4(4) + PORT(2)
	var zeroNonce [ssNonceSize]byte

	for {
		n, _, err := r.conn.ReadFromUDP(raw)
		if err != nil {
			return 0, 0, 0, err
		}
		if n < minLen {
			continue
		}
		plainCap := n - saltSize - ssTagSize
		if len(buf) < 3+plainCap {
			continue
		}
		aead, err := deriveSSAEAD(r.spec, r.masterKey, raw[:saltSize])
		if err != nil {
			continue
		}
		plain, err := aead.Open(buf[3:3], zeroNonce[:], raw[saltSize:n], nil)
		if err != nil {
			continue
		}
		buf[0], buf[1], buf[2] = 0, 0, 0
		end := 3 + len(plain)
		_, _, _, hdrLen, err := parseSocks5UDPDatagram(buf[:end])
		if err != nil {
			continue
		}
		return 0, end, end - hdrLen, nil
	}
}

func (r *ssUDPRelay) SetReadDeadline(t time.Time) error {
	return r.conn.SetReadDeadline(t)
}

func (r *ssUDPRelay) Close() error {
	var err error
	r.closeOnce.Do(func() {
		err = r.conn.Close()
	})
	return err
}

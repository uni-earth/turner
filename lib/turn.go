// Package turner implements a minimal TURN client (RFC 6062, TCP relay only)
// plus a SOCKS5 front-end. Connection setup and keep-alive follow the flow used
// by vl+turn.txt: Allocate/CreatePermission/Connect batched on the control
// connection, ConnectionBind on a second connection, then Refresh + permission
// refresh timers with a shared nonce cache.
package turner

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	magicCookie uint32 = 0x2112A442

	msgAllocate     uint16 = 0x0003
	msgAllocateOK   uint16 = 0x0103
	msgRefresh      uint16 = 0x0004
	msgRefreshOK    uint16 = 0x0104
	msgPermission   uint16 = 0x0008
	msgPermissionOK uint16 = 0x0108
	msgConnect      uint16 = 0x000A
	msgConnectOK    uint16 = 0x010A
	msgBind         uint16 = 0x000B
	msgBindOK       uint16 = 0x010B

	attrUsername     uint16 = 0x0006
	attrIntegrity    uint16 = 0x0008
	attrErrorCode    uint16 = 0x0009
	attrLifetime     uint16 = 0x000D
	attrXorPeer      uint16 = 0x0012
	attrRealm        uint16 = 0x0014
	attrNonce        uint16 = 0x0015
	attrReqTransport uint16 = 0x0019
	attrConnID       uint16 = 0x002A

	transportTCP = 6
)

const (
	dialTimeout      = 5 * time.Second
	readTimeout      = 5 * time.Second
	defaultLifetime  = 300 * time.Second
	maxLifetime      = 3600 * time.Second
	permissionPeriod = 220 * time.Second
	nonceTTL         = 5 * time.Minute
)

var (
	errNotSTUN  = errors.New("turn: not a stun message")
	errOversize = errors.New("turn: oversized stun frame")
)

// Config describes the TURN server and long-term credentials.
type Config struct {
	Server   string // host:port of the TURN server
	Username string
	Password string
}

// stunError carries a TURN error response so the caller can react to 401/438/437.
type stunError struct {
	code  int
	attrs map[uint16][]byte
}

func (e *stunError) Error() string { return fmt.Sprintf("turn: stun error %d", e.code) }

type message struct {
	typ   uint16
	tid   [12]byte
	attrs map[uint16][]byte
}

func (m *message) isError() bool { return m.typ&0x0110 == 0x0110 }

func errorCode(v []byte) int {
	if len(v) < 4 {
		return 0
	}
	return 100*int(v[2]&0x07) + int(v[3])
}

func pad4(n int) int { return (4 - n%4) % 4 }

func attr(t uint16, v []byte) []byte {
	b := make([]byte, 4+len(v)+pad4(len(v)))
	binary.BigEndian.PutUint16(b[0:2], t)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(v)))
	copy(b[4:], v)
	return b
}

func newTID() [12]byte {
	var t [12]byte
	_, _ = rand.Read(t[:])
	return t
}

func encode(t uint16, tid [12]byte, attrs ...[]byte) []byte {
	n := 0
	for _, a := range attrs {
		n += len(a)
	}
	b := make([]byte, 20, 20+n)
	binary.BigEndian.PutUint16(b[0:2], t)
	binary.BigEndian.PutUint16(b[2:4], uint16(n))
	binary.BigEndian.PutUint32(b[4:8], magicCookie)
	copy(b[8:20], tid[:])
	for _, a := range attrs {
		b = append(b, a...)
	}
	return b
}

// sign appends MESSAGE-INTEGRITY: the HMAC covers the header with the length
// field already counting the 24 byte integrity attribute.
func sign(m, key []byte) []byte {
	if len(key) == 0 {
		return m
	}
	h := make([]byte, len(m))
	copy(h, m)
	binary.BigEndian.PutUint16(h[2:4], binary.BigEndian.Uint16(h[2:4])+24)
	mac := hmac.New(sha1.New, key)
	mac.Write(h)
	return append(h, attr(attrIntegrity, mac.Sum(nil))...)
}

func longTermKey(user, realm, pass string) []byte {
	sum := md5.Sum([]byte(user + ":" + realm + ":" + pass))
	return sum[:]
}

// buildSigned 拼一条请求：属性 + 鉴权属性，有 key 时追加 MESSAGE-INTEGRITY。
func buildSigned(key []byte, auth [][]byte, t uint16, tid [12]byte, attrs ...[]byte) []byte {
	all := make([][]byte, 0, len(attrs)+len(auth))
	all = append(all, attrs...)
	all = append(all, auth...)
	return sign(encode(t, tid, all...), key)
}

// deriveAuth 用错误响应里带的 REALM/NONCE 派生长期凭证 key。
func deriveAuth(cfg Config, a map[uint16][]byte) ([]byte, [][]byte, error) {
	realm := string(a[attrRealm])
	nonce := a[attrNonce]
	if len(nonce) == 0 || cfg.Username == "" {
		return nil, nil, errors.New("turn: missing realm/nonce")
	}
	nonce = append([]byte(nil), nonce...)
	key := longTermKey(cfg.Username, realm, cfg.Password)
	return key, [][]byte{
		attr(attrUsername, []byte(cfg.Username)),
		attr(attrRealm, []byte(realm)),
		attr(attrNonce, nonce),
	}, nil
}

func parse(b []byte) (*message, error) {
	if len(b) < 20 || binary.BigEndian.Uint32(b[4:8]) != magicCookie {
		return nil, errNotSTUN
	}
	m := &message{typ: binary.BigEndian.Uint16(b[0:2]), attrs: make(map[uint16][]byte, 8)}
	copy(m.tid[:], b[8:20])
	end := 20 + int(binary.BigEndian.Uint16(b[2:4]))
	if end > len(b) {
		end = len(b)
	}
	for p := 20; p+4 <= end; {
		t := binary.BigEndian.Uint16(b[p : p+2])
		l := int(binary.BigEndian.Uint16(b[p+2 : p+4]))
		if p+4+l > end {
			break
		}
		m.attrs[t] = b[p+4 : p+4+l]
		p += 4 + l + pad4(l)
	}
	return m, nil
}

// frameReader splits a TCP stream into STUN frames, keeping any extra bytes.
type frameReader struct {
	r   io.Reader
	buf []byte
	tmp []byte
}

func (f *frameReader) read(deadline time.Time) (*message, error) {
	if f.tmp == nil {
		f.tmp = make([]byte, 4096)
	}
	for {
		if len(f.buf) >= 20 {
			if binary.BigEndian.Uint32(f.buf[4:8]) != magicCookie {
				return nil, errNotSTUN
			}
			total := 20 + int(binary.BigEndian.Uint16(f.buf[2:4]))
			if total > 8192 {
				return nil, errOversize
			}
			if len(f.buf) >= total {
				frame := make([]byte, total)
				copy(frame, f.buf[:total])
				// 就地压缩而不是 f.buf = f.buf[total:]：后者让起点一路后移，
				// cap 很快耗尽，高频收包时反复换底层数组
				n := copy(f.buf, f.buf[total:])
				f.buf = f.buf[:n]
				return parse(frame)
			}
		}
		if c, ok := f.r.(net.Conn); ok && !deadline.IsZero() {
			_ = c.SetReadDeadline(deadline)
		}
		n, err := f.r.Read(f.tmp)
		if n > 0 {
			f.buf = append(f.buf, f.tmp[:n]...)
		}
		if err != nil {
			return nil, err
		}
	}
}

// ---------- nonce cache ----------

type authState struct {
	key   []byte
	attrs [][]byte
	until time.Time
}

var (
	authMu    sync.Mutex
	authCache = make(map[string]*authState)
)

func cacheGet(server string) *authState {
	authMu.Lock()
	defer authMu.Unlock()
	st := authCache[server]
	if st == nil || time.Now().After(st.until) {
		return nil
	}
	return st
}

func cachePut(server string, st *authState) {
	authMu.Lock()
	authCache[server] = st
	authMu.Unlock()
}

func cacheDel(server string) {
	authMu.Lock()
	delete(authCache, server)
	authMu.Unlock()
}

// ---------- client ----------

type client struct {
	cfg    Config
	ctrl   net.Conn
	ctrlR  *frameReader
	key    []byte
	auth   [][]byte
	peer   []byte
	life   time.Duration
	pend   map[string]*message
	closed chan struct{}
	once   sync.Once
}

func (c *client) frame(t uint16, tid [12]byte, attrs ...[]byte) []byte {
	return buildSigned(c.key, c.auth, t, tid, attrs...)
}

func (c *client) write(b []byte) error {
	_ = c.ctrl.SetWriteDeadline(time.Now().Add(readTimeout))
	_, err := c.ctrl.Write(b)
	_ = c.ctrl.SetWriteDeadline(time.Time{})
	return err
}

func (c *client) recvTID(tid [12]byte) (*message, error) {
	k := string(tid[:])
	if m, ok := c.pend[k]; ok {
		delete(c.pend, k)
		return m, nil
	}
	for {
		m, err := c.ctrlR.read(time.Now().Add(readTimeout))
		if err != nil {
			return nil, err
		}
		if string(m.tid[:]) == k {
			return m, nil
		}
		// 401 重发前可能残留旧响应，按 TID 归档而不是直接丢掉
		if c.pend != nil {
			c.pend[string(m.tid[:])] = m
		}
	}
}

func (c *client) req(t, expect uint16, attrs ...[]byte) (*message, error) {
	tid := newTID()
	if err := c.write(c.frame(t, tid, attrs...)); err != nil {
		return nil, err
	}
	r, err := c.recvTID(tid)
	if err != nil {
		return nil, err
	}
	if r.isError() {
		return nil, &stunError{code: errorCode(r.attrs[attrErrorCode]), attrs: r.attrs}
	}
	if r.typ != expect {
		return nil, fmt.Errorf("turn: unexpected response 0x%04x", r.typ)
	}
	return r, nil
}

func (c *client) authenticate(a map[uint16][]byte) bool {
	key, auth, err := deriveAuth(c.cfg, a)
	if err != nil {
		return false
	}
	c.key, c.auth = key, auth
	cachePut(c.cfg.Server, &authState{key: key, attrs: auth, until: time.Now().Add(nonceTTL)})
	return true
}

func (c *client) stop() {
	c.once.Do(func() {
		close(c.closed)
		_ = c.ctrl.Close()
	})
}

func lifetime(a map[uint16][]byte, def time.Duration) time.Duration {
	b := a[attrLifetime]
	if len(b) < 4 {
		return def
	}
	s := time.Duration(binary.BigEndian.Uint32(b[:4])) * time.Second
	if s > maxLifetime {
		return maxLifetime
	}
	if s <= 0 {
		return def
	}
	return s
}

// refreshInterval = 0.8 * lifetime, floored at 1s.
func (c *client) refreshInterval() time.Duration {
	d := c.life * 8 / 10
	if d < time.Second {
		return time.Second
	}
	return d
}

func (c *client) nextWait(ra, rp time.Time) time.Duration {
	next := ra.Add(c.refreshInterval())
	if p := rp.Add(permissionPeriod); p.Before(next) {
		next = p
	}
	d := time.Until(next)
	if d < time.Second {
		return time.Second
	}
	return d
}

func (c *client) keepalive() {
	ra, rp := time.Now(), time.Now()
	for {
		t := time.NewTimer(c.nextWait(ra, rp))
		select {
		case <-c.closed:
			t.Stop()
			return
		case <-t.C:
		}
		now := time.Now()
		if now.Sub(ra) >= c.refreshInterval() {
			r, err := c.req(msgRefresh, msgRefreshOK)
			if err != nil {
				if !c.reauth(err) {
					c.stop()
					return
				}
				ra, rp = time.Time{}, time.Time{}
				continue
			}
			c.life = lifetime(r.attrs, c.life)
			ra = time.Now()
		}
		if now.Sub(rp) >= permissionPeriod {
			if _, err := c.req(msgPermission, msgPermissionOK, attr(attrXorPeer, c.peer)); err != nil {
				if !c.reauth(err) {
					c.stop()
					return
				}
				ra, rp = time.Time{}, time.Time{}
				continue
			}
			rp = time.Now()
		}
	}
}

// reauth handles 438 (stale nonce) by rebuilding the key; everything else is fatal.
func (c *client) reauth(err error) bool {
	se, ok := err.(*stunError)
	if !ok {
		return false
	}
	if se.code == 438 && c.authenticate(se.attrs) {
		return true
	}
	cacheDel(c.cfg.Server)
	return false
}

func xorPeer(ip net.IP, port int) []byte {
	b := make([]byte, 8)
	b[1] = 1
	binary.BigEndian.PutUint16(b[2:4], uint16(port)^0x2112)
	v4 := ip.To4()
	for i := 0; i < 4; i++ {
		b[4+i] = v4[i] ^ byte(magicCookie>>(24-8*i))
	}
	return b
}

// ---------- DNS 缓存（UDP 每个包都要解析，必须缓存） ----------

type dnsEntry struct {
	ip  net.IP
	exp time.Time
}

var (
	dnsMu    sync.Mutex
	dnsCache = make(map[string]dnsEntry)
)

func resolveCached(ctx context.Context, host string) (net.IP, error) {
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
		return nil, fmt.Errorf("turn: peer %s is not IPv4", host)
	}
	dnsMu.Lock()
	if e, ok := dnsCache[host]; ok && time.Now().Before(e.exp) {
		dnsMu.Unlock()
		return e.ip, nil
	}
	dnsMu.Unlock()

	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ip, err := resolveIPv4(c, host)
	if err != nil {
		return nil, err
	}
	dnsMu.Lock()
	if len(dnsCache) > 512 {
		dnsCache = make(map[string]dnsEntry)
	}
	dnsCache[host] = dnsEntry{ip: ip, exp: time.Now().Add(5 * time.Minute)}
	dnsMu.Unlock()
	return ip, nil
}

func resolveIPv4(ctx context.Context, host string) (net.IP, error) {
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
		return nil, fmt.Errorf("turn: peer %s is not IPv4", host)
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return nil, fmt.Errorf("turn: resolve %s: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("turn: resolve %s: no A record", host)
	}
	return ips[0].To4(), nil
}

// Conn is a relayed TCP stream: reads come from the bound data connection,
// writes go straight back out the same connection.
type Conn struct {
	conn net.Conn
	rd   io.Reader
	c    *client
	once sync.Once
}

func (t *Conn) Read(b []byte) (int, error)  { return t.rd.Read(b) }
func (t *Conn) Write(b []byte) (int, error) { return t.conn.Write(b) }
func (t *Conn) LocalAddr() net.Addr         { return t.conn.LocalAddr() }
func (t *Conn) RemoteAddr() net.Addr        { return t.conn.RemoteAddr() }

func (t *Conn) SetDeadline(tm time.Time) error      { return t.conn.SetDeadline(tm) }
func (t *Conn) SetReadDeadline(tm time.Time) error  { return t.conn.SetReadDeadline(tm) }
func (t *Conn) SetWriteDeadline(tm time.Time) error { return t.conn.SetWriteDeadline(tm) }

// CloseWrite half-closes the relayed stream when the platform supports it.
func (t *Conn) CloseWrite() error {
	if cw, ok := t.conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return t.Close()
}

func (t *Conn) Close() error {
	t.once.Do(func() {
		_ = t.conn.Close()
		t.c.stop()
	})
	return nil
}

// Dial allocates a TCP relay through the TURN server and connects it to host:port.
func Dial(ctx context.Context, cfg Config, host string, port int) (net.Conn, error) {
	ip, err := resolveCached(ctx, host)
	if err != nil {
		return nil, err
	}

	d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 15 * time.Second}
	type dialResult struct {
		c   net.Conn
		err error
	}
	// ctrl / data 并行建连，总延迟取 max 而非相加
	dataCh := make(chan dialResult, 1)
	go func() {
		c, err := d.DialContext(ctx, "tcp", cfg.Server)
		dataCh <- dialResult{c, err}
	}()

	ctrl, err := d.DialContext(ctx, "tcp", cfg.Server)
	if err != nil {
		if r := <-dataCh; r.c != nil {
			_ = r.c.Close()
		}
		return nil, err
	}

	c := &client{
		cfg:    cfg,
		ctrl:   ctrl,
		ctrlR:  &frameReader{r: ctrl},
		peer:   xorPeer(ip, port),
		life:   defaultLifetime,
		pend:   make(map[string]*message),
		closed: make(chan struct{}),
	}

	ok := false
	var (
		dataConn  net.Conn
		dataTaken bool
	)
	defer func() {
		if ok {
			return
		}
		c.stop()
		if dataTaken {
			if dataConn != nil {
				_ = dataConn.Close()
			}
			return
		}
		// data 连接可能还在建连中，等它落地后关掉，避免半成品连接泄漏
		go func() {
			if r := <-dataCh; r.c != nil {
				_ = r.c.Close()
			}
		}()
	}()

	tp := attr(attrReqTransport, []byte{transportTCP, 0, 0, 0})
	peerAttr := attr(attrXorPeer, c.peer)
	atid, ptid, ctid := newTID(), newTID(), newTID()

	cold := false
	if cfg.Username != "" {
		if st := cacheGet(cfg.Server); st != nil {
			c.key, c.auth = st.key, st.attrs
		} else {
			// 无 nonce：先裸发一次 Allocate，用返回的 REALM/NONCE 起鉴权
			cold = true
			if err := c.write(encode(msgAllocate, atid, tp)); err != nil {
				return nil, err
			}
		}
	}

	writeBatch := func() error {
		buf := append(c.frame(msgAllocate, atid, tp), c.frame(msgPermission, ptid, peerAttr)...)
		buf = append(buf, c.frame(msgConnect, ctid, peerAttr)...)
		return c.write(buf)
	}
	writePair := func() error {
		buf := append(c.frame(msgPermission, ptid, peerAttr), c.frame(msgConnect, ctid, peerAttr)...)
		return c.write(buf)
	}

	if !cold {
		if err := writeBatch(); err != nil {
			return nil, err
		}
	}

	r, err := c.recvTID(atid)
	if err != nil {
		return nil, err
	}
	switch {
	case r.isError():
		code := errorCode(r.attrs[attrErrorCode])
		if cfg.Username == "" || (code != 401 && code != 438) {
			return nil, fmt.Errorf("turn: allocate rejected (%d)", code)
		}
		cacheDel(cfg.Server)
		if !c.authenticate(r.attrs) {
			return nil, errors.New("turn: authentication failed")
		}
		atid, ptid, ctid = newTID(), newTID(), newTID()
		if err := writeBatch(); err != nil {
			return nil, err
		}
		if r, err = c.recvTID(atid); err != nil {
			return nil, err
		}
	case cold && r.typ == msgAllocateOK:
		// 服务端不要求鉴权，补发 permission + connect
		ptid, ctid = newTID(), newTID()
		if err := writePair(); err != nil {
			return nil, err
		}
	}

	if r.typ != msgAllocateOK {
		return nil, fmt.Errorf("turn: unexpected allocate response 0x%04x", r.typ)
	}
	c.life = lifetime(r.attrs, c.life)

	if r, err = c.recvTID(ptid); err != nil {
		return nil, err
	}
	if r.typ != msgPermissionOK {
		return nil, errors.New("turn: create permission failed")
	}
	if r, err = c.recvTID(ctid); err != nil {
		return nil, err
	}
	if r.typ != msgConnectOK || len(r.attrs[attrConnID]) < 4 {
		return nil, errors.New("turn: connect failed")
	}
	connID := append([]byte(nil), r.attrs[attrConnID]...)

	dr := <-dataCh
	dataTaken = true
	dataConn = dr.c
	if dr.err != nil {
		return nil, dr.err
	}
	dataR := &frameReader{r: dr.c}
	bindTID := newTID()
	_ = dr.c.SetWriteDeadline(time.Now().Add(readTimeout))
	bind := c.frame(msgBind, bindTID, attr(attrConnID, connID))
	_, werr := dr.c.Write(bind)
	_ = dr.c.SetWriteDeadline(time.Time{})
	if werr != nil {
		return nil, werr
	}
	br, err := dataR.read(time.Now().Add(readTimeout))
	if err != nil {
		return nil, err
	}
	if br.typ != msgBindOK {
		return nil, errors.New("turn: connection bind failed")
	}
	_ = dr.c.SetReadDeadline(time.Time{})

	// bind 响应之后同一段里可能就是首个载荷，必须原样交出去
	leftover := append([]byte(nil), dataR.buf...)

	tc := &Conn{
		conn: dr.c,
		rd:   io.MultiReader(bytes.NewReader(leftover), dr.c),
		c:    c,
	}
	ok = true
	// 建连后不再有并发请求，残留响应表可以丢掉
	c.pend = nil
	go c.keepalive()
	return tc, nil
}

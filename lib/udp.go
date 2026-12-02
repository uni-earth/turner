package turner

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

const (
	msgSendIndication uint16 = 0x0016
	msgDataIndication uint16 = 0x0017

	attrData     uint16 = 0x0013
	transportUDP        = 17

	permRefresh   = 200 * time.Second
	udpRxQueueLen = 256
)

// Datagram 是中继回来的一枚 UDP 包。
type Datagram struct {
	Peer net.IP
	Port int
	Data []byte
}

// UDPRelay 是一条 TURN UDP 中继（RFC 5766）。与 TCP 中继不同，一条 allocation
// 可以同时服务任意多个目标：CreatePermission 按目标 IP 建，数据走 Send/Data Indication。
type UDPRelay struct {
	cfg  Config
	ctrl net.Conn
	fr   *frameReader
	once sync.Once

	wmu sync.Mutex

	mu    sync.Mutex
	key   []byte
	auth  [][]byte
	life  time.Duration
	pend  map[string]chan *message
	perms map[string]time.Time

	rx     chan Datagram
	closed chan struct{}
}

func (s *UDPRelay) creds() ([]byte, [][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.key, s.auth
}

func (s *UDPRelay) setAuth(key []byte, auth [][]byte) {
	s.mu.Lock()
	s.key, s.auth = key, auth
	s.mu.Unlock()
}

func (s *UDPRelay) write(b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_ = s.ctrl.SetWriteDeadline(time.Now().Add(readTimeout))
	_, err := s.ctrl.Write(b)
	_ = s.ctrl.SetWriteDeadline(time.Time{})
	return err
}

func (s *UDPRelay) frame(t uint16, tid [12]byte, attrs ...[]byte) []byte {
	key, auth := s.creds()
	return buildSigned(key, auth, t, tid, attrs...)
}

// roundTrip 发请求并按 TID 等响应；读循环独立跑，不会吞掉别的包。
func (s *UDPRelay) roundTrip(t, expect uint16, attrs ...[]byte) (*message, error) {
	tid := newTID()
	k := string(tid[:])
	ch := make(chan *message, 1)
	s.mu.Lock()
	s.pend[k] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pend, k)
		s.mu.Unlock()
	}()

	if err := s.write(s.frame(t, tid, attrs...)); err != nil {
		return nil, err
	}
	select {
	case m := <-ch:
		if m.isError() {
			return nil, &stunError{code: errorCode(m.attrs[attrErrorCode]), attrs: m.attrs}
		}
		if m.typ != expect {
			return nil, fmt.Errorf("turn: unexpected response 0x%04x", m.typ)
		}
		return m, nil
	case <-time.After(readTimeout):
		return nil, errors.New("turn: response timeout")
	case <-s.closed:
		return nil, errors.New("turn: closed")
	}
}

func (s *UDPRelay) readLoop() {
	for {
		m, err := s.fr.read(time.Time{})
		if err != nil {
			s.Close()
			return
		}
		if m.typ == msgDataIndication {
			ip, port := parseXorPeer(m.attrs[attrXorPeer])
			if ip == nil {
				continue
			}
			d := Datagram{Peer: ip, Port: port, Data: append([]byte(nil), m.attrs[attrData]...)}
			select {
			case s.rx <- d:
			default: // 队列满了就丢，UDP 本来也可能丢
			}
			continue
		}
		k := string(m.tid[:])
		s.mu.Lock()
		ch := s.pend[k]
		s.mu.Unlock()
		if ch != nil {
			select {
			case ch <- m:
			default:
			}
		}
	}
}

// NewUDPRelay 建一条 UDP allocation。
func NewUDPRelay(ctx context.Context, cfg Config) (*UDPRelay, error) {
	d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 15 * time.Second}
	ctrl, err := d.DialContext(ctx, "tcp", cfg.Server)
	if err != nil {
		return nil, err
	}
	s := &UDPRelay{
		cfg:    cfg,
		ctrl:   ctrl,
		fr:     &frameReader{r: ctrl},
		life:   defaultLifetime,
		pend:   make(map[string]chan *message),
		perms:  make(map[string]time.Time),
		rx:     make(chan Datagram, udpRxQueueLen),
		closed: make(chan struct{}),
	}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()

	go s.readLoop()
	if err := s.allocate(); err != nil {
		return nil, err
	}
	go s.keepalive()
	ok = true
	return s, nil
}

func (s *UDPRelay) allocate() error {
	tp := attr(attrReqTransport, []byte{transportUDP, 0, 0, 0})
	if s.cfg.Username != "" {
		if st := cacheGet(s.cfg.Server); st != nil {
			s.setAuth(st.key, st.attrs)
		}
	}
	r, err := s.roundTrip(msgAllocate, msgAllocateOK, tp)
	if err != nil {
		se, isErr := err.(*stunError)
		if !isErr || s.cfg.Username == "" || (se.code != 401 && se.code != 438) {
			return err
		}
		cacheDel(s.cfg.Server)
		key, auth, aerr := deriveAuth(s.cfg, se.attrs)
		if aerr != nil {
			return aerr
		}
		s.setAuth(key, auth)
		cachePut(s.cfg.Server, &authState{key: key, attrs: auth, until: time.Now().Add(nonceTTL)})
		if r, err = s.roundTrip(msgAllocate, msgAllocateOK, tp); err != nil {
			return err
		}
	}
	s.life = lifetime(r.attrs, s.life)
	return nil
}

func (s *UDPRelay) refreshInterval() time.Duration {
	d := s.life * 8 / 10
	if d < time.Second {
		return time.Second
	}
	return d
}

// fixAuth 处理 438：换 nonce 后调用方立即重试。
func (s *UDPRelay) fixAuth(err error) bool {
	se, ok := err.(*stunError)
	if !ok || se.code != 438 {
		return false
	}
	key, auth, aerr := deriveAuth(s.cfg, se.attrs)
	if aerr != nil {
		return false
	}
	s.setAuth(key, auth)
	cachePut(s.cfg.Server, &authState{key: key, attrs: auth, until: time.Now().Add(nonceTTL)})
	return true
}

func (s *UDPRelay) keepalive() {
	ra, rp := time.Now(), time.Now()
	for {
		next := ra.Add(s.refreshInterval())
		if p := rp.Add(permRefresh); p.Before(next) {
			next = p
		}
		d := time.Until(next)
		if d < time.Second {
			d = time.Second
		}
		t := time.NewTimer(d)
		select {
		case <-s.closed:
			t.Stop()
			return
		case <-t.C:
		}
		now := time.Now()
		if now.Sub(ra) >= s.refreshInterval() {
			r, err := s.roundTrip(msgRefresh, msgRefreshOK)
			if err != nil {
				if s.fixAuth(err) {
					ra, rp = time.Time{}, time.Time{}
					continue
				}
				s.Close()
				return
			}
			s.life = lifetime(r.attrs, s.life)
			ra = time.Now()
		}
		if now.Sub(rp) >= permRefresh {
			if peers := s.peerList(); len(peers) > 0 {
				attrs := make([][]byte, 0, len(peers))
				for _, ip := range peers {
					attrs = append(attrs, attr(attrXorPeer, xorPeer(ip, 0)))
				}
				if _, err := s.roundTrip(msgPermission, msgPermissionOK, attrs...); err != nil {
					if !s.fixAuth(err) {
						s.Close()
						return
					}
				}
				s.mu.Lock()
				for _, ip := range peers {
					s.perms[ip.String()] = time.Now().Add(permRefresh)
				}
				s.mu.Unlock()
			}
			rp = time.Now()
		}
	}
}

func (s *UDPRelay) peerList() []net.IP {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	out := make([]net.IP, 0, len(s.perms))
	for k, exp := range s.perms {
		if now.Before(exp) {
			out = append(out, net.ParseIP(k).To4())
		}
	}
	return out
}

// permission 保证到 peer 的权限存在；首个包会等 PO，避免首包被服务端丢掉。
func (s *UDPRelay) permission(peer net.IP) error {
	k := peer.String()
	s.mu.Lock()
	exp, ok := s.perms[k]
	s.mu.Unlock()
	if ok && time.Now().Before(exp) {
		return nil
	}
	if _, err := s.roundTrip(msgPermission, msgPermissionOK, attr(attrXorPeer, xorPeer(peer, 0))); err != nil {
		if !s.fixAuth(err) {
			return err
		}
		if _, err = s.roundTrip(msgPermission, msgPermissionOK, attr(attrXorPeer, xorPeer(peer, 0))); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.perms[k] = time.Now().Add(permRefresh)
	s.mu.Unlock()
	return nil
}

// Send 把一枚 UDP 包发到 peer:port。Send Indication 按 RFC 5766 不签名。
func (s *UDPRelay) Send(peer net.IP, port int, data []byte) error {
	if err := s.permission(peer); err != nil {
		return err
	}
	buf := encode(msgSendIndication, newTID(),
		attr(attrXorPeer, xorPeer(peer, port)),
		attr(attrData, data),
	)
	return s.write(buf)
}

// Read 取一枚中继回来的包。
func (s *UDPRelay) Read() (Datagram, error) {
	select {
	case d := <-s.rx:
		return d, nil
	case <-s.closed:
		return Datagram{}, errors.New("turn: closed")
	}
}

func (s *UDPRelay) Close() error {
	s.once.Do(func() {
		close(s.closed)
		_ = s.ctrl.Close()
	})
	return nil
}

// parseXorPeer 解 8 字节的 XOR-PEER-ADDRESS（IPv4）。
func parseXorPeer(b []byte) (net.IP, int) {
	if len(b) < 8 || b[1] != 1 {
		return nil, 0
	}
	port := int(binary.BigEndian.Uint16(b[2:4]) ^ 0x2112)
	ip := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		ip[i] = b[4+i] ^ byte(magicCookie>>(24-8*i))
	}
	return ip, port
}

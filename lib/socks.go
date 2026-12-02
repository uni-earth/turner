package turner

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"
)

const (
	socksVersion = 5

	cmdConnect      = 1
	cmdUDPAssociate = 3

	atypIPv4   = 1
	atypDomain = 3
	atypIPv6   = 4

	repSuccess       = 0
	repFailure       = 1
	repCmdNotSupport = 7
	repAtypNotSup    = 8

	// 客户端半关后对端迟迟不收尾的强拆时间
	lingerTimeout = 60 * time.Second

	udpBufSize = 8192 // SOCKS5 UDP 实际载荷基本在 MTU 内，8KB 足够且不白占内存
)

// ServeSOCKS5 在 l 上提供 SOCKS5（CONNECT + UDP ASSOCIATE），出口固定为该 TURN 服务器。
func ServeSOCKS5(l net.Listener, cfg Config) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go serveSocks(c, cfg)
	}
}

func socksReply(c net.Conn, rep byte) {
	_, _ = c.Write([]byte{socksVersion, rep, 0, atypIPv4, 0, 0, 0, 0, 0, 0})
}

func socksReplyAddr(c net.Conn, rep byte, addr *net.UDPAddr) {
	ip := addr.IP.To4()
	if ip == nil {
		ip = net.IPv4zero.To4()
	}
	b := []byte{socksVersion, rep, 0, atypIPv4, ip[0], ip[1], ip[2], ip[3], 0, 0}
	binary.BigEndian.PutUint16(b[8:10], uint16(addr.Port))
	_, _ = c.Write(b)
}

func serveSocks(c net.Conn, cfg Config) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	// 握手期最多读约 520 字节，默认 4KB 缓冲白白挂到连接结束
	br := bufio.NewReaderSize(c, 512)

	// 方法协商：只接受无鉴权
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != socksVersion {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	noAuth := false
	for _, m := range methods {
		if m == 0 {
			noAuth = true
		}
	}
	if !noAuth {
		_, _ = c.Write([]byte{socksVersion, 0xff})
		return
	}
	if _, err := c.Write([]byte{socksVersion, 0}); err != nil {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != socksVersion {
		return
	}

	var host string
	switch req[3] {
	case atypIPv4:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case atypIPv6:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case atypDomain:
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			return
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	default:
		socksReply(c, repAtypNotSup)
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb))

	switch req[1] {
	case cmdConnect:
		serveConnect(c, br, cfg, host, port)
	case cmdUDPAssociate:
		serveUDPAssociate(c, br, cfg)
	default:
		socksReply(c, repCmdNotSupport)
	}
}

func serveConnect(c net.Conn, br *bufio.Reader, cfg Config, host string, port int) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	rc, err := Dial(ctx, cfg, host, port)
	if err != nil {
		socksReply(c, repFailure)
		return
	}
	defer rc.Close()

	socksReply(c, repSuccess)
	_ = c.SetDeadline(time.Time{})

	done := make(chan struct{})
	go func() {
		copyStream(rc, br)
		if cw, ok := rc.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = rc.Close()
		}
		// 客户端已收尾；对端一直不回 FIN 时兜底强拆，否则隧道会空占一条 allocation
		t := time.NewTimer(lingerTimeout)
		defer t.Stop()
		select {
		case <-done:
		case <-t.C:
			_ = rc.Close()
		}
	}()
	copyStream(c, rc)
	close(done)
}

// serveUDPAssociate：一条 TURN UDP allocation 复用该客户端的所有 UDP 目标。
func serveUDPAssociate(c net.Conn, br *bufio.Reader, cfg Config) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	relay, err := NewUDPRelay(ctx, cfg)
	cancel()
	if err != nil {
		socksReply(c, repFailure)
		return
	}
	defer relay.Close()

	lip := c.LocalAddr().(*net.TCPAddr).IP
	if lip.To4() == nil { // 通配/回环 v6 一律落到 127.0.0.1，客户端也只支持 v4 目标
		lip = net.IPv4(127, 0, 0, 1)
	}
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: lip})
	if err != nil {
		socksReply(c, repFailure)
		return
	}
	defer uc.Close()

	socksReplyAddr(c, repSuccess, uc.LocalAddr().(*net.UDPAddr))
	_ = c.SetDeadline(time.Time{})

	// TCP 连接关闭 == 关联结束（RFC 1928）
	go func() {
		_, _ = io.Copy(io.Discard, br)
		_ = uc.Close()
	}()

	var (
		cmu    sync.Mutex
		client *net.UDPAddr
	)
	// 中继 -> 客户端；这条协程独占 out，每包重置头部即可，不必每包分配
	out := make([]byte, 10, 10+udpBufSize)
	go func() {
		for {
			d, err := relay.Read()
			if err != nil {
				_ = uc.Close()
				return
			}
			cmu.Lock()
			dst := client
			cmu.Unlock()
			if dst == nil {
				continue
			}
			out = out[:10]
			out[3] = atypIPv4
			copy(out[4:8], d.Peer.To4())
			binary.BigEndian.PutUint16(out[8:10], uint16(d.Port))
			out = append(out, d.Data...)
			_, _ = uc.WriteToUDP(out, dst)
		}
	}()

	buf := make([]byte, udpBufSize)
	for {
		n, src, err := uc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		cmu.Lock()
		client = src
		cmu.Unlock()
		if n < 4 || buf[2] != 0 { // FRAG != 0 不支持分片
			continue
		}
		host, port, off, ok := parseSocksUDP(buf[:n])
		if !ok {
			continue
		}
		ip, err := resolveCached(context.Background(), host)
		if err != nil {
			continue
		}
		_ = relay.Send(ip, port, buf[off:n])
	}
}

// parseSocksUDP 解 SOCKS5 UDP 请求头：RSV(2) FRAG(1) ATYP(1) ADDR PORT DATA
func parseSocksUDP(b []byte) (host string, port int, off int, ok bool) {
	if len(b) < 4 {
		return
	}
	switch b[3] {
	case atypIPv4:
		if len(b) < 10 {
			return
		}
		host, off = net.IP(b[4:8]).String(), 8
	case atypIPv6:
		if len(b) < 22 {
			return
		}
		host, off = net.IP(b[4:20]).String(), 20
	case atypDomain:
		l := int(b[4])
		if len(b) < 5+l+2 {
			return
		}
		host, off = string(b[5:5+l]), 5+l
	default:
		return
	}
	port = int(binary.BigEndian.Uint16(b[off : off+2]))
	return host, port, off + 2, true
}

// ---------- 小缓冲池 ----------

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// copyStream 复用 32KB 缓冲：连接 churn 大时不再每条流各自分配。
func copyStream(dst io.Writer, src io.Reader) {
	bp := copyBufPool.Get().(*[]byte)
	_, _ = io.CopyBuffer(dst, src, *bp)
	copyBufPool.Put(bp)
}

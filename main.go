package main

import (
	"flag"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	turner "tugo/lib"
)

const defaultTurnPort = "3478"

var (
	server    = flag.String("server", "localhost:3478", "TURN server address (host:port)")
	username  = flag.String("u", "", "TURN username")
	password  = flag.String("p", "", "TURN password")
	socksPort = flag.Int("sp", 8000, "local SOCKS5 listen port")
	socksHost = flag.String("sh", "127.0.0.1", "local SOCKS5 listen address")
)

func main() {
	flag.Parse()

	// 没写端口就补 3478，裸 IPv6 也走这条
	host, port, err := net.SplitHostPort(*server)
	if err != nil {
		host = strings.Trim(*server, "[]")
	}
	if port == "" {
		port = defaultTurnPort
	}
	*server = net.JoinHostPort(host, port)

	// 启动前预检：地址格式错或连不上就直接退出，不留半死状态在后台挂着
	c, err := net.DialTimeout("tcp", *server, 5*time.Second)
	if err != nil {
		log.Fatalf("turn server %q: %v", *server, err)
	}
	_ = c.Close()

	cfg := turner.Config{Server: *server, Username: *username, Password: *password}

	l, err := net.Listen("tcp", net.JoinHostPort(*socksHost, strconv.Itoa(*socksPort)))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	log.Printf("socks5 %s -> turn %s", l.Addr(), *server)
	if err := turner.ServeSOCKS5(l, cfg); err != nil {
		log.Fatalf("serve: %v", err)
	}
}

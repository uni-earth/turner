package main

import (
	"flag"
	"log"
	"net"
	"strconv"

	turner "tugo/lib"
)

var (
	server    = flag.String("server", "localhost:3478", "TURN server address (host:port)")
	username  = flag.String("u", "", "TURN username")
	password  = flag.String("p", "", "TURN password")
	socksPort = flag.Int("sp", 8000, "local SOCKS5 listen port")
	socksHost = flag.String("sh", "127.0.0.1", "local SOCKS5 listen address")
)

func main() {
	flag.Parse()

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

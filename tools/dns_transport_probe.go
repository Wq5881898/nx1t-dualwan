// Source-bound, bounded DNS exchanges for the NX1-T live TCP/UDP test.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const rounds = 3

var question = []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}

type flow struct {
	protocol string
	local    net.Addr
	port     int
}

type exchange struct {
	ID        uint16 `json:"id"`
	SentNS    int64  `json:"sent_ns"`
	ReplyNS   int64  `json:"reply_ns"`
	Answers   uint16 `json:"answers"`
	ReplySize int    `json:"reply_bytes"`
}

type result struct {
	Protocol  string     `json:"protocol"`
	Local     string     `json:"local"`
	Remote    string     `json:"remote"`
	StartedNS int64      `json:"started_ns"`
	EndedNS   int64      `json:"ended_ns"`
	Exchanges []exchange `json:"exchanges"`
	Error     string     `json:"error,omitempty"`
}

func address(input string) (net.IP, int, error) {
	host, portText, err := net.SplitHostPort(input)
	if err != nil {
		return nil, 0, err
	}
	ip := net.ParseIP(host).To4()
	port, err := strconv.Atoi(portText)
	if err != nil || ip == nil || ip.IsUnspecified() || port < 1 || port > 65535 {
		return nil, 0, fmt.Errorf("expected a numeric IPv4 address and port: %q", input)
	}
	return ip, port, nil
}

func makeQuery(id uint16) []byte {
	dns := make([]byte, 12, 12+len(question))
	binary.BigEndian.PutUint16(dns, id)
	dns[2] = 1 // recursion desired
	dns[5] = 1 // one question
	return append(dns, question...)
}

func readReply(conn net.Conn, tcp bool) ([]byte, error) {
	if !tcp {
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		return buf[:n], err
	}
	size := make([]byte, 2)
	if _, err := io.ReadFull(conn, size); err != nil {
		return nil, err
	}
	buf := make([]byte, int(binary.BigEndian.Uint16(size)))
	_, err := io.ReadFull(conn, buf)
	return buf, err
}

func query(conn net.Conn, tcp bool, id uint16) (exchange, error) {
	dns := makeQuery(id)
	wire := dns
	if tcp {
		length := []byte{0, 0}
		binary.BigEndian.PutUint16(length, uint16(len(dns)))
		wire = append(length, dns...)
	}
	if err := conn.SetDeadline(time.Now().Add(2300 * time.Millisecond)); err != nil {
		return exchange{}, err
	}
	x := exchange{ID: id, SentNS: time.Now().UnixNano()}
	if n, err := conn.Write(wire); err != nil {
		return x, err
	} else if n != len(wire) {
		return x, io.ErrShortWrite
	}
	reply, err := readReply(conn, tcp)
	x.ReplyNS = time.Now().UnixNano()
	if err != nil {
		return x, err
	}
	if len(reply) < len(dns) || binary.BigEndian.Uint16(reply) != id || reply[2]&0x82 != 0x80 ||
		reply[3]&15 != 0 || binary.BigEndian.Uint16(reply[4:]) != 1 || !bytes.Equal(reply[12:len(dns)], question) {
		return x, fmt.Errorf("unexpected DNS reply for message %d", id)
	}
	x.Answers, x.ReplySize = binary.BigEndian.Uint16(reply[6:]), len(reply)
	if x.Answers == 0 {
		return x, fmt.Errorf("DNS reply provided no answer for message %d", id)
	}
	return x, nil
}

func probe(f flow, remote string) (out result) {
	out = result{Protocol: f.protocol, Local: f.local.String(), Remote: remote, StartedNS: time.Now().UnixNano()}
	defer func() { out.EndedNS = time.Now().UnixNano() }()
	dialer := net.Dialer{LocalAddr: f.local, Timeout: 2300 * time.Millisecond}
	conn, err := dialer.Dial(f.protocol+"4", remote)
	if err != nil {
		out.Error = err.Error()
		return
	}
	defer conn.Close()
	if conn.LocalAddr().String() != f.local.String() {
		out.Error = "socket source is not the requested IPv4 address and port"
		return
	}
	for round := 0; round < rounds; round++ {
		x, err := query(conn, f.protocol == "tcp", uint16(f.port+round))
		if err != nil {
			out.Error = err.Error()
			return
		}
		out.Exchanges = append(out.Exchanges, x)
		if round < rounds-1 {
			time.Sleep(250 * time.Millisecond)
		}
	}
	return
}

func run(args []string) error {
	if len(args) < 2 || len(args) > 5 {
		return fmt.Errorf("usage: dns-transport-probe resolver:port tcp=source:port [udp=source:port ...]")
	}
	remoteIP, remotePort, err := address(args[0])
	if err != nil {
		return err
	}
	remote := net.JoinHostPort(remoteIP.String(), strconv.Itoa(remotePort))
	var flows []flow
	for _, arg := range args[1:] {
		protocol, endpoint, ok := strings.Cut(arg, "=")
		if !ok || (protocol != "tcp" && protocol != "udp") {
			return fmt.Errorf("expected tcp=source:port or udp=source:port")
		}
		ip, port, err := address(endpoint)
		if err != nil {
			return err
		}
		var local net.Addr = &net.UDPAddr{IP: ip, Port: port}
		if protocol == "tcp" {
			local = &net.TCPAddr{IP: ip, Port: port}
		}
		flows = append(flows, flow{protocol, local, port})
	}
	start := make(chan struct{})
	results := make(chan result, len(flows))
	for _, f := range flows {
		go func(f flow) { <-start; results <- probe(f, remote) }(f)
	}
	close(start)
	ok := true
	enc := json.NewEncoder(os.Stdout)
	for range flows {
		out := <-results
		if err := enc.Encode(out); err != nil {
			return err
		}
		ok = ok && out.Error == ""
	}
	if !ok {
		return fmt.Errorf("one or more probes failed")
	}
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

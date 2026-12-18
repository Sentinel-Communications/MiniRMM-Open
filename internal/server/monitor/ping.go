// Package monitor checks devices that have no agent: ping, and SNMP
// readings of switches, UPS units, servers and printers. It only reads;
// nothing here ever sends an SNMP SET.
package monitor

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

// ErrPingNotAllowed means this system doesn't let the server send pings.
// It says nothing about the device.
var ErrPingNotAllowed = errors.New("this server isn't allowed to send pings: set net.ipv4.ping_group_range (see docs/install.md, Monitoring devices)")

// PingResult is the outcome of a few echo requests.
type PingResult struct {
	Sent, Received int
	RTT            time.Duration // average of the answers
}

const (
	icmpEcho4, icmpReply4 = 8, 0
	icmpEcho6, icmpReply6 = 128, 129
)

// Ping sends count echo requests, one after another, and waits up to
// timeout for each answer. It uses Linux's ping sockets, which need no
// privileges but must be allowed by net.ipv4.ping_group_range.
func Ping(ctx context.Context, address string, count int, timeout time.Duration) (PingResult, error) {
	var res PingResult
	ip, err := resolve(ctx, address)
	if err != nil {
		return res, err
	}
	v4 := ip.IP.To4() != nil
	family, proto, echo, reply := syscall.AF_INET, syscall.IPPROTO_ICMP, byte(icmpEcho4), byte(icmpReply4)
	if !v4 {
		family, proto, echo, reply = syscall.AF_INET6, syscall.IPPROTO_ICMPV6, icmpEcho6, icmpReply6
	}
	fd, err := syscall.Socket(family, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, proto)
	if err != nil {
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return res, ErrPingNotAllowed
		}
		return res, fmt.Errorf("ping socket: %w", err)
	}
	f := os.NewFile(uintptr(fd), "ping")
	c, err := net.FilePacketConn(f)
	f.Close()
	if err != nil {
		return res, fmt.Errorf("ping socket: %w", err)
	}
	defer c.Close()

	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return res, err
	}
	var total time.Duration
	var lastErr error
	buf := make([]byte, 1500)
	for seq := 1; seq <= count && ctx.Err() == nil; seq++ {
		// type, code, checksum (2), id (2, set by the kernel), seq (2), data
		msg := make([]byte, 8, 8+len(token))
		msg[0] = echo
		binary.BigEndian.PutUint16(msg[6:], uint16(seq))
		msg = append(msg, token[:]...)
		if v4 {
			binary.BigEndian.PutUint16(msg[2:], checksum(msg))
		}
		res.Sent++
		start := time.Now()
		if _, err := c.WriteTo(msg, &net.UDPAddr{IP: ip.IP, Zone: ip.Zone}); err != nil {
			lastErr = err // "network is unreachable" and the like: an unanswered ping
			continue
		}
		_ = c.SetReadDeadline(start.Add(timeout))
		for {
			n, _, err := c.ReadFrom(buf)
			if err != nil {
				break
			}
			if n >= 8+len(token) && buf[0] == reply && binary.BigEndian.Uint16(buf[6:]) == uint16(seq) &&
				string(buf[8:8+len(token)]) == string(token[:]) {
				res.Received++
				total += time.Since(start)
				break
			}
		}
	}
	if res.Received > 0 {
		res.RTT = total / time.Duration(res.Received)
		return res, nil
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	return res, lastErr
}

func resolve(ctx context.Context, address string) (net.IPAddr, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, address)
	if err != nil {
		return net.IPAddr{}, fmt.Errorf("can't find the address of %s: %w", address, err)
	}
	for _, ip := range ips { // IPv4 first: most LAN devices have only that
		if ip.IP.To4() != nil {
			return ip, nil
		}
	}
	if len(ips) == 0 {
		return net.IPAddr{}, fmt.Errorf("%s has no address", address)
	}
	return ips[0], nil
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

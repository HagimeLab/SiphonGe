//go:build !windows

// 非 Windows 平台没有 WinTun，这里只是保证代码可编译、错误信息明确。
package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

type Handler interface {
	DialTCP(ctx context.Context, src, dst netip.AddrPort, host string) (net.Conn, func(), error)
	OpenUDP(ctx context.Context, src, dst netip.AddrPort, host string) (UDPSession, func(), error)
}

type UDPSession interface {
	WriteTo(p []byte, addr string) error
	ReadFrom(p []byte) (int, string, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

type Config struct {
	Name        string
	MTU         int
	Addr        string
	PrefixLen   int
	DNS         string
	IPv6        bool
	IPv6Addr    string
	Timeout     time.Duration
	Verbose     bool
	MaxUDP      int
	MaxTCP      int
	DNSBypass   bool
	FakeIP      bool
	FakeIPRange string
	Logf        func(format string, a ...any)
	OnFatal     func(string)
}

type Tun struct{}

func Check(Config) []string { return []string{"TUN 目前只实现了 Windows"} }

func Start(Config, Handler) (*Tun, error) {
	return nil, errors.New("TUN 目前只实现了 Windows")
}

func (t *Tun) Close() error { return nil }

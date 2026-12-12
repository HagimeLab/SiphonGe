package netx

import (
	"net"
	"testing"
	"time"
)

func TestWithIdlePassThrough(t *testing.T) {
	c, peer := net.Pipe()
	defer c.Close()
	defer peer.Close()

	if got := WithIdle(c, 0); got != c {
		t.Fatal("idle<=0 时应原样返回")
	}
	if got := WithIdle(nil, time.Second); got != nil {
		t.Fatal("nil 连接应原样返回")
	}
}

// 空闲连接必须被砍掉：这是 TUN TCP 侧"僵尸连接吃满 MaxTCP"的修复点。
func TestIdleConnTimesOut(t *testing.T) {
	c, peer := net.Pipe()
	defer c.Close()
	defer peer.Close()

	ic := WithIdle(c, 80*time.Millisecond)
	start := time.Now()
	if _, err := ic.Read(make([]byte, 8)); err == nil {
		t.Fatal("空闲连接应该超时")
	}
	if el := time.Since(start); el < 40*time.Millisecond || el > 3*time.Second {
		t.Fatalf("超时时间不对: %v", el)
	}
}

// 有流量时不能被砍：每次读写都要把 deadline 往后推。
func TestIdleConnRefreshesOnTraffic(t *testing.T) {
	c, peer := net.Pipe()
	defer c.Close()
	defer peer.Close()

	ic := WithIdle(c, 120*time.Millisecond)
	go func() {
		for i := 0; i < 10; i++ {
			time.Sleep(30 * time.Millisecond)
			if _, err := peer.Write([]byte("x")); err != nil {
				return
			}
		}
		_ = peer.Close()
	}()

	buf := make([]byte, 1)
	for i := 0; i < 10; i++ {
		if _, err := ic.Read(buf); err != nil {
			t.Fatalf("第 %d 次读失败（不该超时）: %v", i, err)
		}
	}
	if _, err := ic.Read(buf); err == nil {
		t.Fatal("对端关闭后应该读到错误")
	}
}

// CloseWrite 必须透传：Bidirectional 靠它做半关闭。
// net.Pipe 本身没有 CloseWrite，所以用一个带 CloseWrite 的假连接验证透传。
type cwConn struct {
	net.Conn
	cw bool
}

func (c *cwConn) CloseWrite() error { c.cw = true; return nil }

func TestIdleConnCloseWrite(t *testing.T) {
	c, peer := net.Pipe()
	defer c.Close()
	defer peer.Close()

	base := &cwConn{Conn: c}
	ic := WithIdle(base, time.Second)
	cw, ok := ic.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("包装后必须仍然满足 closeWriter")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite 失败: %v", err)
	}
	if !base.cw {
		t.Fatal("CloseWrite 没有透传给底层连接")
	}

	// 底层不支持 CloseWrite 时不能 panic，返回 nil 即可（与包装前的行为一致）。
	if err := WithIdle(c, time.Second).(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatalf("底层不支持时应返回 nil: %v", err)
	}
}

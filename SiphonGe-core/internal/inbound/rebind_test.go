package inbound

import (
	"net"
	"testing"
	"time"
)

// waitAccept 反复 dial 直到成功或超时，用来避免"监听刚起、还没进 Accept"的假失败。
func waitAccept(t *testing.T, addr string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if err == nil {
			return c
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s 一直连不上", addr)
	return nil
}

// freeAddr 拿一个空闲端口（先监听再关掉，交给 Rebind 去真正监听）。
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("取空闲端口失败: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// TestRebindKeepsServing 是运行期换端口的核心保证：
// 旧地址不再接受、新地址能接受、Serve 循环没退出、在途连接不受影响。
func TestRebindKeepsServing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	m := NewMixed(ln, nil)
	go func() { _ = m.Serve() }()
	defer m.Close()

	oldAddr := ln.Addr().String()
	inflight := waitAccept(t, oldAddr) // 换端口前建立的连接
	defer inflight.Close()

	newAddr := freeAddr(t)
	if err := m.Rebind(newAddr); err != nil {
		t.Fatalf("Rebind 失败: %v", err)
	}
	if got := m.Addr(); got != newAddr {
		t.Fatalf("Addr() = %q want %q", got, newAddr)
	}

	// 旧地址必须不再接受连接（否则说明旧 listener 没关，端口泄漏）
	if c, err := net.DialTimeout("tcp", oldAddr, 500*time.Millisecond); err == nil {
		c.Close()
		t.Fatalf("旧地址 %s 仍在接受连接", oldAddr)
	}

	// 新地址要能接受，且 Serve 循环仍然在跑
	c := waitAccept(t, newAddr)
	c.Close()

	// 在途连接没被波及：还能正常写（handler 会回 0x05 之外的东西或直接关，
	// 这里只验证写不报错，足够说明底层 conn 没被 Rebind 关掉）
	if _, err := inflight.Write([]byte{0x05, 0x00}); err != nil {
		t.Fatalf("在途连接被换端口打断: %v", err)
	}
}

// TestRebindFailureKeepsOld 换端口失败时必须保留旧监听器。
func TestRebindFailureKeepsOld(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	m := NewMixed(ln, nil)
	go func() { _ = m.Serve() }()
	defer m.Close()
	oldAddr := ln.Addr().String()

	// 先占住一个端口，再拿它当目标 → Rebind 必然失败
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("占位监听失败: %v", err)
	}
	defer blocker.Close()

	if err := m.Rebind(blocker.Addr().String()); err == nil {
		t.Fatal("端口被占用时 Rebind 应该返回错误")
	}
	if got := m.Addr(); got != oldAddr {
		t.Fatalf("失败后 Addr() = %q，应仍为 %q", got, oldAddr)
	}
	c := waitAccept(t, oldAddr) // 旧监听器继续服务
	c.Close()
}

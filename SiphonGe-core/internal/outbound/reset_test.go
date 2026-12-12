package outbound

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

// 换网清理的核心契约：ResetNetwork 之后出站必须还能用（不能变成"已关闭"），
// 且下次拨号要重新握手（新的 QUIC/TLS 会话、新的 socket），而不是复用旧路径。

func TestTuicResetNetworkRedials(t *testing.T) {
	srv := newTestTuicServer(t, testTuicUUID, testTuicPass)
	echo := startHelloEcho(t)

	ob, err := NewTUIC(tuicProxy(t, srv, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()

	first, err := ob.Dial(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatalf("首次 Dial 失败: %v", err)
	}
	_ = first.Close()

	ob.mu.Lock()
	beforeEpoch := ob.epoch
	ob.mu.Unlock()

	ob.ResetNetwork() // 等价于换网：丢掉旧 QUIC 会话

	ob.mu.Lock()
	afterEpoch, sess := ob.epoch, ob.sess
	ob.mu.Unlock()
	if sess != nil {
		t.Error("ResetNetwork 后不该保留 QUIC 会话")
	}
	if afterEpoch == beforeEpoch {
		t.Error("ResetNetwork 应推进 epoch，避免拨号中的旧会话被留下")
	}

	second, err := ob.Dial(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatalf("ResetNetwork 后应能重新握手拨号，实际: %v", err)
	}
	defer second.Close()
	_ = second.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	n, err := second.Read(buf)
	if err != nil || string(buf[:n]) != "HELLO\n" {
		t.Fatalf("重置后隧道数据不对: %q %v", buf[:n], err)
	}
}

func TestHysteria2ResetNetworkKeepsUsable(t *testing.T) {
	// 没有真实 hy2 服务端：只验证"清掉会话但不置死"。
	ob, err := NewHysteria2(config.Proxy{
		Name:     "hy2-reset",
		Type:     "hysteria2",
		Server:   "127.0.0.1",
		Port:     1,
		Password: "pw",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()

	ob.ResetNetwork()
	ob.ResetNetwork() // 幂等

	ob.mu.Lock()
	sess, epoch := ob.sess, ob.epoch
	ob.mu.Unlock()
	if sess != nil {
		t.Error("ResetNetwork 后不该保留 QUIC 会话")
	}
	if epoch == 0 {
		t.Error("ResetNetwork 应推进 epoch")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	_, err = ob.Dial(ctx, "tcp", "example.com:443")
	if err == nil {
		t.Fatal("指向 127.0.0.1:1 的 Dial 不应成功")
	}
	if strings.Contains(err.Error(), "已关闭") || strings.Contains(err.Error(), "closed") {
		t.Fatalf("ResetNetwork 不该把出站置为关闭态: %v", err)
	}
}

func TestWireGuardResetNetworkRebuildsTunnel(t *testing.T) {
	cPriv, cPub := wgKeypair(t, 41)
	sPriv, sPub := wgKeypair(t, 43)
	port := freeUDPPort(t)
	sNet := startWGServer(t, sPriv, cPub, port)

	ln, err := sNet.ListenTCPAddrPort(netip.MustParseAddrPort("10.66.0.2:18090"))
	if err != nil {
		t.Fatalf("服务端监听失败: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("WG-OK"))
			_ = c.Close()
		}
	}()

	w := newTestWireGuard(t, cPriv, sPub, port)

	readOK := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, err := w.Dial(ctx, "tcp", "10.66.0.2:18090")
		if err != nil {
			t.Fatalf("Dial 失败: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 16)
		n, _ := c.Read(buf)
		if string(buf[:n]) != "WG-OK" {
			t.Fatalf("隧道数据不对: %q", buf[:n])
		}
	}
	readOK()

	w.mu.Lock()
	oldNet, oldBind := w.net, w.bind
	w.mu.Unlock()

	w.ResetNetwork()

	w.mu.Lock()
	dev, bindPtr, netPtr, endpoint, started, closed := w.dev, w.bind, w.net, w.endpoint, w.started, w.closed
	w.mu.Unlock()
	if closed {
		t.Fatal("ResetNetwork 不该置 closed")
	}
	if dev != nil || bindPtr != nil || netPtr != nil {
		t.Error("ResetNetwork 后设备/bind/netstack 都应被释放")
	}
	if endpoint.IsValid() {
		t.Errorf("ResetNetwork 后应清掉 endpoint（换网后要重新解析），实际 %v", endpoint)
	}
	if started {
		t.Error("ResetNetwork 后应退回未启动状态")
	}
	if bindPtr == oldBind || netPtr == oldNet {
		t.Error("应换成新对象")
	}

	readOK() // 重新解析 endpoint + 新 bind + 新握手

	w.mu.Lock()
	newNet, newBind := w.net, w.bind
	w.mu.Unlock()
	if newNet == nil || newBind == nil {
		t.Fatal("重新拨号后应重建隧道")
	}
	if newNet == oldNet || newBind == oldBind {
		t.Error("重建后的隧道必须是新对象")
	}

	// 关闭后 ResetNetwork 不能把设备重新拉起来。
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w.ResetNetwork()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.net != nil || !w.closed {
		t.Error("Close 之后的 ResetNetwork 应保持关闭态")
	}
}

func TestNetworkResetterCoverage(t *testing.T) {
	// 文档化"哪些出站需要换网清理"：没有池的一律不实现，避免调用方以为清过。
	cases := []struct {
		name string
		ob   Outbound
		want bool
	}{
		{"direct", NewDirect("DIRECT"), false},
		{"reject", NewReject("REJECT"), false},
		{"unsupported", NewUnsupported("x", "理由"), false},
	}
	for _, c := range cases {
		if got := SupportsNetworkReset(c.ob); got != c.want {
			t.Errorf("%s: SupportsNetworkReset = %v, want %v", c.name, got, c.want)
		}
	}
}

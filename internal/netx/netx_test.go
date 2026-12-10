package netx

import (
	"net"
	"testing"
	"time"
)

// TestBidirectionalWatchdog 复现真实故障：客户端先走、对端是 keep-alive 不关连接，
// 隧道必须靠宽限期自己拆掉，否则连接和出站引用一起挂在 CloseWait 上。
func TestBidirectionalWatchdog(t *testing.T) {
	old := Grace
	Grace = 150 * time.Millisecond
	defer func() { Grace = old }()

	client, proxyClient := net.Pipe() // 客户端 ↔ 代理
	remote, proxyRemote := net.Pipe() // 代理 ↔ 远端
	defer remote.Close()

	// 客户端立刻断开，远端一声不响（模拟 keep-alive 的 HTTP 服务）。
	_ = client.Close()

	done := make(chan struct{})
	start := time.Now()
	go func() {
		Bidirectional(proxyClient, proxyRemote)
		close(done)
	}()

	select {
	case <-done:
		if el := time.Since(start); el < Grace {
			t.Fatalf("提前退出（%s < 宽限期 %s），不会泄漏但也说明逻辑不对", el, Grace)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("宽限期到仍未关闭隧道：连接会一直挂在 CloseWait 上")
	}
}

// 方向必须对上：a 是客户端侧，up = a→b，down = b→a。
// Copy 的签名是 (dst, src)，早先把 Copy(a, b) 标成上行，两个返回值整体反了，
// 面板上"上行"其实是下载量。
func TestBidirectionalDirections(t *testing.T) {
	ca, client := net.Pipe() // ca 交给 Bidirectional 当 a（客户端侧）
	cb, remote := net.Pipe() // cb 交给 Bidirectional 当 b（远端侧）

	var up, down int64
	done := make(chan struct{})
	go func() {
		up, down = Bidirectional(ca, cb)
		close(done)
	}()

	go func() { _, _ = client.Write([]byte("up!")) }()
	go func() { _, _ = remote.Write([]byte("down!")) }()

	buf := make([]byte, 16)
	n, err := remote.Read(buf)
	if err != nil || string(buf[:n]) != "up!" {
		t.Fatalf("远端应该收到上行 3 字节: n=%d err=%v got=%q", n, err, buf[:n])
	}
	n, err = client.Read(buf)
	if err != nil || string(buf[:n]) != "down!" {
		t.Fatalf("客户端应该收到下行 5 字节: n=%d err=%v got=%q", n, err, buf[:n])
	}

	_ = client.Close()
	_ = remote.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Bidirectional 没有返回")
	}

	if up != 3 {
		t.Fatalf("up 应为 3（客户端发出），实际 %d", up)
	}
	if down != 5 {
		t.Fatalf("down 应为 5（客户端收到），实际 %d", down)
	}
}

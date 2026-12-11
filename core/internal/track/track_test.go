package track

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestAddSnapshotClose(t *testing.T) {
	tr := New()
	closerCalls := 0
	c1 := tr.Add(Meta{Network: "tcp", Type: "Socks5", DstPort: 443, Host: "a.com"}, func() error {
		closerCalls++
		return nil
	})
	c2 := tr.Add(Meta{Network: "udp", Type: "Socks5-UDP", DstPort: 53}, nil)

	if tr.Len() != 2 {
		t.Fatalf("应有 2 条连接，实际 %d", tr.Len())
	}
	c1.AddUp(100)
	c1.AddDown(200)

	snap := tr.Snapshot()
	if len(snap) != 2 {
		t.Fatalf("快照应有 2 条，实际 %d", len(snap))
	}
	var got *Info
	for i := range snap {
		if snap[i].ID == c1.ID() {
			got = &snap[i]
		}
	}
	if got == nil {
		t.Fatal("快照里找不到 c1")
	}
	if got.Upload != 100 || got.Download != 200 {
		t.Fatalf("字节数错误: up=%d down=%d", got.Upload, got.Download)
	}
	if got.Meta.Host != "a.com" || got.Meta.Type != "Socks5" {
		t.Fatalf("元信息错误: %+v", got.Meta)
	}

	if err := c1.Close(); err != nil {
		t.Fatalf("关闭失败: %v", err)
	}
	if closerCalls != 1 {
		t.Fatalf("closer 应被调用 1 次，实际 %d", closerCalls)
	}
	if tr.Len() != 1 {
		t.Fatalf("关闭后应剩 1 条，实际 %d", tr.Len())
	}
	if _, ok := tr.Get(c1.ID()); ok {
		t.Fatal("关闭后仍能查到")
	}

	// 幂等：再关一次不能再调 closer（否则会 double close 底层连接）。
	if err := c1.Close(); err != nil {
		t.Fatalf("二次关闭不该报错: %v", err)
	}
	if closerCalls != 1 {
		t.Fatalf("closer 被调用了 %d 次", closerCalls)
	}

	if !tr.Close(c2.ID()) {
		t.Fatal("按 id 关闭应返回 true")
	}
	if tr.Len() != 0 {
		t.Fatalf("应全部关闭，剩 %d", tr.Len())
	}
	if tr.Close("不存在的 id") {
		t.Fatal("不存在的 id 应返回 false")
	}

	up, down := tr.Totals()
	if up != 100 || down != 200 {
		t.Fatalf("累计流量错误: up=%d down=%d", up, down)
	}
}

func TestCloseAllAndDone(t *testing.T) {
	tr := New()
	for i := 0; i < 5; i++ {
		tr.Add(Meta{Network: "tcp"}, nil)
	}
	if n := tr.CloseAll(); n != 5 {
		t.Fatalf("CloseAll 应关 5 条，实际 %d", n)
	}
	if tr.Len() != 0 {
		t.Fatalf("CloseAll 后应为空，剩 %d", tr.Len())
	}

	c := tr.Add(Meta{Network: "tcp"}, nil)
	c.Done()
	if tr.Len() != 0 {
		t.Fatal("Done 应把条目摘掉")
	}
}

func TestSnapshotSpeed(t *testing.T) {
	tr := New()
	c := tr.Add(Meta{Network: "tcp"}, nil)
	c.AddUp(1000)
	tr.Snapshot() // 第一次采样只记基准

	time.Sleep(100 * time.Millisecond)
	c.AddUp(1000)
	snap := tr.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("快照应有 1 条，实际 %d", len(snap))
	}
	// 1000 字节 / 0.1 秒 ≈ 10 KB/s，留足余量只判方向与量级。
	if snap[0].UpSpeed < 1000 || snap[0].UpSpeed > 200000 {
		t.Fatalf("上行速率不合理: %d B/s", snap[0].UpSpeed)
	}
	if snap[0].DownSpeed != 0 {
		t.Fatalf("没有下行流量，速率应为 0，实际 %d", snap[0].DownSpeed)
	}
}

func TestWrapClientDirection(t *testing.T) {
	tr := New()
	tc := tr.Add(Meta{Network: "tcp"}, nil)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	w := WrapClient(a, tc)

	// 客户端侧"读"是上行
	go func() { _, _ = b.Write([]byte("hello")) }()
	if _, err := io.ReadFull(w, make([]byte, 5)); err != nil {
		t.Fatalf("读失败: %v", err)
	}
	if tc.Up() != 5 {
		t.Fatalf("上行应为 5，实际 %d", tc.Up())
	}

	// 客户端侧"写"是下行。
	// net.Pipe 是同步的：读方拿够字节就返回，写方的 Write 可能还没返回，
	// 所以必须等写协程收尾再断言计数。
	done := make(chan struct{})
	go func() { _, _ = w.Write([]byte("world!")); close(done) }()
	if _, err := io.ReadFull(b, make([]byte, 6)); err != nil {
		t.Fatalf("读失败: %v", err)
	}
	<-done
	if tc.Down() != 6 {
		t.Fatalf("下行应为 6，实际 %d", tc.Down())
	}
}

func TestWrapRemoteDirection(t *testing.T) {
	tr := New()
	tc := tr.Add(Meta{Network: "tcp"}, nil)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	w := WrapRemote(a, tc)

	// 远端侧"写"是上行（同样要等写协程收尾再断言）
	done := make(chan struct{})
	go func() { _, _ = w.Write([]byte("1234")); close(done) }()
	if _, err := io.ReadFull(b, make([]byte, 4)); err != nil {
		t.Fatalf("读失败: %v", err)
	}
	<-done
	if tc.Up() != 4 {
		t.Fatalf("上行应为 4，实际 %d", tc.Up())
	}

	// 远端侧"读"是下行
	go func() { _, _ = b.Write([]byte("1234567")) }()
	if _, err := io.ReadFull(w, make([]byte, 7)); err != nil {
		t.Fatalf("读失败: %v", err)
	}
	if tc.Down() != 7 {
		t.Fatalf("下行应为 7，实际 %d", tc.Down())
	}
}

// closeWriterConn 模拟支持半关闭的连接，用来验证包装层没有把 CloseWrite 吞掉。
type closeWriterConn struct {
	net.Conn
	halfClosed bool
}

func (c *closeWriterConn) CloseWrite() error {
	c.halfClosed = true
	return nil
}

func TestWrapForwardsCloseWrite(t *testing.T) {
	tr := New()
	tc := tr.Add(Meta{Network: "tcp"}, nil)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	inner := &closeWriterConn{Conn: a}
	w := WrapClient(inner, tc)

	cw, ok := w.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("包装层必须暴露 CloseWrite（netx 靠类型断言决定半关闭）")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite 失败: %v", err)
	}
	if !inner.halfClosed {
		t.Fatal("CloseWrite 没有透传到底层连接")
	}
}

func TestWrapCloseWriteUnsupported(t *testing.T) {
	tr := New()
	tc := tr.Add(Meta{Network: "tcp"}, nil)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	// net.Pipe 的连接没有 CloseWrite：包装层必须明确失败，不能假装成功。
	w := WrapClient(a, tc)
	if err := w.(interface{ CloseWrite() error }).CloseWrite(); err == nil {
		t.Fatal("底层不支持半关闭时应报错")
	}
}

type fakeSession struct {
	in       chan []byte
	lastAddr string
	closed   bool
}

func (f *fakeSession) WriteTo(p []byte, addr string) error {
	f.lastAddr = addr
	return nil
}

func (f *fakeSession) ReadFrom(p []byte) (int, string, error) {
	b, ok := <-f.in
	if !ok {
		return 0, "", io.EOF
	}
	return copy(p, b), f.lastAddr, nil
}

func (f *fakeSession) SetReadDeadline(time.Time) error { return nil }
func (f *fakeSession) Close() error                    { f.closed = true; return nil }

func TestWrapSession(t *testing.T) {
	tr := New()
	tc := tr.Add(Meta{Network: "udp"}, nil)
	fs := &fakeSession{in: make(chan []byte, 1)}
	w := WrapSession(fs, tc)

	if err := w.WriteTo([]byte("abc"), "1.1.1.1:53"); err != nil {
		t.Fatalf("写失败: %v", err)
	}
	if tc.Up() != 3 {
		t.Fatalf("上行应为 3，实际 %d", tc.Up())
	}

	fs.in <- []byte("12345")
	buf := make([]byte, 16)
	n, addr, err := w.ReadFrom(buf)
	if err != nil {
		t.Fatalf("读失败: %v", err)
	}
	if n != 5 || addr != "1.1.1.1:53" {
		t.Fatalf("读结果错误: n=%d addr=%s", n, addr)
	}
	if tc.Down() != 5 {
		t.Fatalf("下行应为 5，实际 %d", tc.Down())
	}

	if err := w.Close(); err != nil || !fs.closed {
		t.Fatalf("Close 应透传到底层会话（err=%v closed=%v）", err, fs.closed)
	}
}

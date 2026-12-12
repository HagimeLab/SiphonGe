package logbuf

import (
	"testing"
	"time"
)

func TestRingWrapsAndKeepsOrder(t *testing.T) {
	b := New(3)
	for _, s := range []string{"a", "b", "c", "d"} {
		if _, err := b.Write([]byte(s + "\n")); err != nil {
			t.Fatalf("写失败: %v", err)
		}
	}
	snap := b.Snapshot()
	if len(snap) != 3 {
		t.Fatalf("环形缓冲应保留 3 条，实际 %d", len(snap))
	}
	if snap[0].Payload != "b" || snap[1].Payload != "c" || snap[2].Payload != "d" {
		t.Fatalf("顺序错误: %+v", snap)
	}
}

func TestSnapshotEmpty(t *testing.T) {
	if snap := New(4).Snapshot(); len(snap) != 0 {
		t.Fatalf("空缓冲应返回空切片，实际 %+v", snap)
	}
}

func TestSubscribeAndUnsubscribe(t *testing.T) {
	b := New(8)
	id, ch := b.Subscribe()

	if _, err := b.Write([]byte("hello\n")); err != nil {
		t.Fatalf("写失败: %v", err)
	}
	select {
	case e := <-ch:
		if e.Payload != "hello" {
			t.Fatalf("收到错误内容: %q", e.Payload)
		}
		if e.Level != LevelInfo {
			t.Fatalf("应判为 info，实际 %s", e.Level)
		}
		if e.Time.IsZero() {
			t.Fatal("时间戳为空")
		}
	case <-time.After(time.Second):
		t.Fatal("订阅者没收到日志")
	}

	b.Unsubscribe(id)
	if _, ok := <-ch; ok {
		t.Fatal("Unsubscribe 后通道应已关闭")
	}
	// 再写一条不应该 panic（订阅者已摘掉）。
	if _, err := b.Write([]byte("after\n")); err != nil {
		t.Fatalf("写失败: %v", err)
	}
}

func TestSlowSubscriberDoesNotBlock(t *testing.T) {
	b := New(8)
	id, ch := b.Subscribe()
	defer b.Unsubscribe(id)

	done := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			_, _ = b.Write([]byte("line\n"))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("慢订阅者把写入方阻塞了（日志不能反压转发热路径）")
	}
	if len(ch) > 256 {
		t.Fatalf("订阅通道应封顶 256，实际 %d", len(ch))
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]string{
		"节点握手失败: timeout":        LevelError,
		"dial error: refused":    LevelError,
		"[fatal] 配置为空":           LevelError,
		"panic: nil map":         LevelError,
		"警告：节点不可用":               LevelWarning,
		"warn: retrying":         LevelWarning,
		"混合入站已监听 127.0.0.1:7890": LevelInfo,
	}
	for line, want := range cases {
		if got := Classify(line); got != want {
			t.Fatalf("Classify(%q) = %s，应为 %s", line, got, want)
		}
	}
}

func TestAtLeast(t *testing.T) {
	if !AtLeast(LevelError, LevelWarning) {
		t.Fatal("error 应不低于 warning")
	}
	if AtLeast(LevelInfo, LevelWarning) {
		t.Fatal("info 不应不低于 warning")
	}
	if !AtLeast(LevelWarning, LevelWarning) {
		t.Fatal("同级应通过")
	}
	if !AtLeast(LevelInfo, "不认识的级别") {
		t.Fatal("未知 want 应按 info 处理")
	}
	if !AtLeast("不认识的级别", LevelInfo) {
		t.Fatal("未知 level 应按 info 处理")
	}
}

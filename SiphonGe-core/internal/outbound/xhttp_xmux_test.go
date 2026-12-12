package outbound

import (
	"testing"
	"time"
)

func newTestPool() *xhttpPool {
	return &xhttpPool{x: &XHTTP{tag: "t"}}
}

// 不设上限：所有流挤在一条连接上。
func TestXMuxUnlimitedReusesOneEntry(t *testing.T) {
	p := newTestPool()
	var first *xhttpEntry
	for i := 0; i < 8; i++ {
		e := p.get()
		if first == nil {
			first = e
		}
		if e != first {
			t.Fatalf("第 %d 次 get 换了条目，期望一直复用同一条", i)
		}
	}
	if len(p.entries) != 1 {
		t.Fatalf("entries=%d，期望 1", len(p.entries))
	}
	if first.openUsage != 8 || first.reuseCount != 7 {
		t.Fatalf("openUsage=%d reuseCount=%d，期望 8 / 7", first.openUsage, first.reuseCount)
	}
}

// max-concurrency：一条连接上的并发流到顶就再开一条。
func TestXMuxMaxConcurrency(t *testing.T) {
	p := newTestPool()
	p.maxConcurrency = 2
	e1 := p.get()
	e2 := p.get()
	if e1 != e2 {
		t.Fatal("前两次应复用同一条")
	}
	e3 := p.get()
	if e3 == e1 {
		t.Fatal("并发到上限后应新建条目")
	}
	if len(p.entries) != 2 {
		t.Fatalf("entries=%d，期望 2", len(p.entries))
	}
	// 归还一条后又能复用
	p.release(e1)
	if e4 := p.get(); e4 != e1 {
		t.Fatal("归还后应重新复用 e1")
	}
}

// max-connections：连接数封顶后只能复用，不能再开。
func TestXMuxMaxConnections(t *testing.T) {
	p := newTestPool()
	p.maxConnections = 1
	first := p.get()
	for i := 0; i < 5; i++ {
		if e := p.get(); e != first {
			t.Fatal("max-connections=1 时不应新建条目")
		}
	}
	if len(p.entries) != 1 {
		t.Fatalf("entries=%d，期望 1", len(p.entries))
	}
}

// h-max-request-times：请求数用完且占用归零就关掉，下次 get 换新的。
func TestXMuxMaxRequestTimes(t *testing.T) {
	p := newTestPool()
	p.hMaxRequestTimes = [2]int{2, 2}
	e := p.get()
	if e.leftRequests != 1 {
		t.Fatalf("leftRequests=%d，期望 1（2 次里用掉 1 次）", e.leftRequests)
	}
	p.release(e)
	p.get() // 第二次，用完
	p.release(e)
	if !e.closed {
		t.Fatal("请求数用完且占用归零后应关闭")
	}
	if n := p.get(); n == e {
		t.Fatal("旧条目已关，应新建")
	}
}

// c-max-reuse-times：复用次数到上限后不再复用。
func TestXMuxMaxReuseTimes(t *testing.T) {
	p := newTestPool()
	p.cMaxReuseTimes = [2]int{1, 1}
	e := p.get() // 新建，reuseCount=0
	p.release(e)
	if e.closed {
		t.Fatal("还没到复用上限，不应关闭")
	}
	e2 := p.get() // 复用，reuseCount=1
	if e2 != e {
		t.Fatal("未到上限应复用")
	}
	p.release(e)
	if !e.closed {
		t.Fatal("复用次数到上限后应关闭")
	}
	if n := p.get(); n == e {
		t.Fatal("已关闭的条目不应再被选中")
	}
}

// h-max-reusable-secs：寿命到了就不再用。
func TestXMuxMaxReusableSecs(t *testing.T) {
	p := newTestPool()
	p.hMaxReusableSecs = [2]int{5, 5}
	e := p.get()
	p.release(e)
	e.unreusableAt = time.Now().Add(-time.Second)
	if n := p.get(); n == e {
		t.Fatal("过期条目应被 cleanup 掉并新建")
	}
	if len(p.entries) != 1 {
		t.Fatalf("entries=%d，期望只剩新建的那条", len(p.entries))
	}
}

// 占用未归零时不能因为过期/用尽就关连接：新流会开新条目，老条目等 release 时再收。
func TestXMuxKeepsBusyEntry(t *testing.T) {
	p := newTestPool()
	p.hMaxReusableSecs = [2]int{1, 1}
	e := p.get()
	e.unreusableAt = time.Now().Add(-time.Second)
	e.leftRequests = 0
	if n := p.get(); n == e {
		t.Fatal("用尽的条目不该再接新流")
	}
	if e.closed {
		t.Fatal("还有流在用时不能关连接")
	}
	p.release(e)
	if !e.closed {
		t.Fatal("占用归零后过期条目应关闭")
	}
}

func TestRandRange(t *testing.T) {
	if v := randRange([2]int{7, 7}); v != 7 {
		t.Fatalf("固定值应原样返回，得到 %d", v)
	}
	for i := 0; i < 200; i++ {
		v := randRange([2]int{10, 20})
		if v < 10 || v > 20 {
			t.Fatalf("越界: %d", v)
		}
	}
}

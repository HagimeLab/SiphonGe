package tun

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// 缓存命中 / single-flight 等待者拿到的应答带着"第一个查询"的 transaction ID，
// 必须改写成自己的，否则解析器按 ID 不匹配丢包，然后换端口重试又是一轮会话风暴。
func TestWithTxID(t *testing.T) {
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	resp := []byte{0xAB, 0xCD, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}

	out := withTxID(resp, q)
	if binary.BigEndian.Uint16(out[:2]) != 0x1234 {
		t.Fatalf("ID 没改写: %x", out[:2])
	}
	if len(out) != len(resp) {
		t.Fatalf("长度变了: %d != %d", len(out), len(resp))
	}
	if binary.BigEndian.Uint16(resp[:2]) != 0xABCD {
		t.Fatal("原报文被就地改了（缓存是所有查询共享的，不能就地改）")
	}
	// 报文太短时原样返回，不能 panic
	if got := withTxID([]byte{1}, q); len(got) != 1 {
		t.Fatalf("短报文应原样返回: %x", got)
	}
}

// single-flight：leader 的结果要广播给等待者，并且写进缓存。
func TestDNSCacheSingleFlight(t *testing.T) {
	c := newDNSCache()
	key := "example.com|1|1"

	cached, wait, leader := c.begin(key)
	if cached != nil || wait == nil || !leader {
		t.Fatalf("第一个查询应该是 leader: cached=%v wait=%v leader=%v", cached, wait, leader)
	}
	cached2, wait2, leader2 := c.begin(key)
	if leader2 || cached2 != nil || wait2 != wait {
		t.Fatalf("第二个查询应该等 leader 的 chan: leader=%v cached=%v same=%v",
			leader2, cached2, wait2 == wait)
	}

	resp := []byte{0x12, 0x34, 0x81, 0x80}
	c.finish(key, resp)

	select {
	case got := <-wait2:
		if string(got) != string(resp) {
			t.Fatalf("等待者拿到的应答不对: %x", got)
		}
	case <-time.After(time.Second):
		t.Fatal("等待者没被唤醒")
	}

	cached3, _, leader3 := c.begin(key)
	if leader3 || string(cached3) != string(resp) {
		t.Fatalf("finish 之后应该命中缓存: leader=%v cached=%x", leader3, cached3)
	}
}

// finish 失败（resp=nil）时：等待者被唤醒拿到 nil，inflight 必须摘掉，
// 否则这个 key 永远卡在"有人在做"上，后续查询全部拿不到结果。
func TestDNSCacheFinishNil(t *testing.T) {
	c := newDNSCache()
	key := "bad.example|1|1"

	_, wait, leader := c.begin(key)
	if !leader {
		t.Fatal("应该是 leader")
	}
	c.finish(key, nil)

	select {
	case got := <-wait:
		if got != nil {
			t.Fatalf("应该拿到 nil: %x", got)
		}
	case <-time.After(time.Second):
		t.Fatal("等待者没被唤醒")
	}

	if _, _, l := c.begin(key); !l {
		t.Fatal("nil 应答之后必须能重新当 leader")
	}
}

// 同一个 key 连着 finish 两次不能 panic（send on closed channel）。
func TestDNSCacheDoubleFinish(t *testing.T) {
	c := newDNSCache()
	key := "twice.example|1|1"

	_, _, leader := c.begin(key)
	if !leader {
		t.Fatal("应该是 leader")
	}
	c.finish(key, []byte{0x00, 0x01, 0x81, 0x80})
	c.finish(key, nil) // 第二个 leader 的迟到 finish
}

// fake-ip 的准入判断：普通域名可以合成假 IP；本地域名、连通性检查域名、
// 以及**内核自己要解析的域名**（节点服务端等）必须绕开 —— 否则出站拨号拿到假 IP 必然超时。
func TestFakeIPAllowed(t *testing.T) {
	if !fakeIPAllowed("www.gstatic.com") {
		t.Fatal("普通域名应该允许 fake-ip")
	}
	if fakeIPAllowed("localhost") {
		t.Fatal("本地域名不该 fake-ip")
	}
	if fakeIPAllowed("www.msftconnecttest.com") {
		t.Fatal("连通性检查域名不该 fake-ip")
	}

	netx.NoteSelfHost("node.example.com")
	if fakeIPAllowed("node.example.com") {
		t.Fatal("内核自己的节点域名不该 fake-ip（会自环）")
	}
	if fakeIPAllowed("NODE.EXAMPLE.COM.") {
		t.Fatal("大小写/尾点归一化后同样不该 fake-ip")
	}
}

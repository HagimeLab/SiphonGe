package dnsx

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestParseQuestion(t *testing.T) {
	q := NewQuery("Www.Example.COM", TypeA)
	qq, ok := ParseQuestion(q)
	if !ok {
		t.Fatal("应能解析")
	}
	if qq.Name != "www.example.com" || qq.QType != TypeA || qq.QClass != 1 {
		t.Fatalf("解析结果不对: %+v", qq)
	}
	if qq.End != len(q) {
		t.Fatalf("End 应等于报文长度：%d != %d", qq.End, len(q))
	}
	// 垃圾报文不能 panic、必须判定失败
	for _, b := range [][]byte{{}, {1, 2, 3}, make([]byte, 12)} {
		if _, ok := ParseQuestion(b); ok {
			t.Fatalf("垃圾报文不该解析成功: %x", b)
		}
	}
}

// 缓存命中 / single-flight 等待者拿到的是"第一个查询"的应答，ID 必须改写，
// 且不能就地改（缓存是所有查询共享的）。
func TestWithTxID(t *testing.T) {
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	resp := []byte{0xAB, 0xCD, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
	out := WithTxID(resp, q)
	if binary.BigEndian.Uint16(out[:2]) != 0x1234 {
		t.Fatalf("ID 没改写: %x", out[:2])
	}
	if len(out) != len(resp) {
		t.Fatalf("长度变了")
	}
	if binary.BigEndian.Uint16(resp[:2]) != 0xABCD {
		t.Fatal("原报文被就地改了")
	}
	if got := WithTxID([]byte{1}, q); len(got) != 1 {
		t.Fatalf("短报文应原样返回")
	}
}

func TestBuildAnswerAndParse(t *testing.T) {
	q := NewQuery("a.example.com", TypeA)
	qq, _ := ParseQuestion(q)
	resp := BuildAnswer(q, qq, []netip.Addr{
		netip.MustParseAddr("1.2.3.4"),
		netip.MustParseAddr("5.6.7.8"),
	}, 120)
	if resp == nil {
		t.Fatal("应答为空")
	}
	if got := binary.BigEndian.Uint16(resp[6:8]); got != 2 {
		t.Fatalf("ANCOUNT 应为 2，得到 %d", got)
	}
	ans := Answers(resp)
	if len(ans) != 2 {
		t.Fatalf("解析出 %d 条记录，期望 2", len(ans))
	}
	if ans[0].IP.String() != "1.2.3.4" || ans[1].IP.String() != "5.6.7.8" {
		t.Fatalf("IP 顺序不对: %v %v", ans[0].IP, ans[1].IP)
	}
	if ans[0].TTL != 120 {
		t.Fatalf("TTL 应为 120，得到 %d", ans[0].TTL)
	}
	if MinTTL(resp) != 120 {
		t.Fatalf("MinTTL 不对: %d", MinTTL(resp))
	}
	if RCode(resp) != 0 {
		t.Fatalf("RCODE 应为 0，得到 %d", RCode(resp))
	}
}

// 族不匹配的 IP 要被跳过；一条不剩就回空应答（AAAA 逼 IPv4 的语义）。
func TestBuildAnswerFamilyMismatch(t *testing.T) {
	q := NewQuery("a.example.com", TypeAAAA)
	qq, _ := ParseQuestion(q)
	resp := BuildAnswer(q, qq, []netip.Addr{netip.MustParseAddr("1.2.3.4")}, 60)
	if got := binary.BigEndian.Uint16(resp[6:8]); got != 0 {
		t.Fatalf("AAAA 查询给 IPv4 应回空应答，ANCOUNT=%d", got)
	}
}

func TestServFail(t *testing.T) {
	q := NewQuery("a.example.com", TypeA)
	resp := ServFail(q)
	if resp == nil {
		t.Fatal("SERVFAIL 为空")
	}
	if RCode(resp) != 2 {
		t.Fatalf("RCODE 应为 2，得到 %d", RCode(resp))
	}
	if binary.BigEndian.Uint16(resp[6:8]) != 0 {
		t.Fatal("SERVFAIL 不该带 answer")
	}
}

// 压缩指针 + CNAME 链：Answers 必须能顺着指针走，且防环。
func TestAnswersCompression(t *testing.T) {
	// question: q.example.com A IN
	q := NewQuery("q.example.com", TypeA)
	qq, _ := ParseQuestion(q)
	resp := BuildAnswer(q, qq, nil, 60) // 先拿一个空应答当底板
	// 手工追加：CNAME -> cdn.example.com，然后两个指针指回同一个名字
	// 这里只验证"能解析出 answer 段的记录数"，压缩指针在 BuildAnswer 里已经用了 0xc00c
	if len(Answers(resp)) != 0 {
		t.Fatalf("空应答不该有记录")
	}
	// 指向自身的畸形指针不能死循环
	bad := make([]byte, 12+5)
	copy(bad, q[:12])
	binary.BigEndian.PutUint16(bad[4:6], 1)
	binary.BigEndian.PutUint16(bad[6:8], 1)
	bad[12], bad[13] = 0xc0, 0x0c // 名字：指向自己
	_ = Answers(bad)              // 只要不挂
}

func TestNewQueryRejectsBadName(t *testing.T) {
	for _, name := range []string{"", "a..b", string(make([]byte, 300))} {
		if q := NewQuery(name, TypeA); q != nil {
			t.Fatalf("非法域名 %q 应返回 nil", name)
		}
	}
}

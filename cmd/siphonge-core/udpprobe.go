package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/outbound"
	"github.com/HagimeLab/SiphonGe/internal/router"
)

// runUDPProbe 直接对某个节点的 UDP 通道做一次 DNS 查询，用来验证出站 UDP 是否真的通。
// 不经过入站，隔离变量。
func runUDPProbe(r *router.Router, name, dst string, timeout time.Duration) {
	ls := r.ResolveLease(name)
	defer ls.Release()
	ob := ls.OB
	if ob == nil {
		log.Fatalf("找不到节点 %s", name)
	}
	uo, ok := ob.(outbound.UDPOutbound)
	if !ok {
		log.Fatalf("节点 %s（%s）没有实现 UDP", name, ob.Kind())
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	sess, err := uo.OpenUDP(ctx)
	if err != nil {
		log.Fatalf("打开 UDP 会话失败: %v", err)
	}
	defer sess.Close()

	_ = sess.SetReadDeadline(time.Now().Add(timeout))
	query := buildDNSQuery("example.com")
	start := time.Now()
	if err := sess.WriteTo(query, dst); err != nil {
		log.Fatalf("发送失败: %v", err)
	}
	buf := make([]byte, 1500)
	n, from, err := sess.ReadFrom(buf)
	if err != nil {
		log.Fatalf("接收失败（%s）: %v", dst, err)
	}
	rtt := time.Since(start)
	if n < 12 {
		log.Fatalf("应答过短：%d 字节", n)
	}
	idMatch := binary.BigEndian.Uint16(buf[:2]) == binary.BigEndian.Uint16(query[:2])
	answers := binary.BigEndian.Uint16(buf[6:8])
	rcode := buf[3] & 0x0f
	fmt.Printf("UDP 探测 %s → %s\n  RTT %s，%d 字节，来源 %s\n  ID 匹配=%v，答案数=%d，rcode=%d\n",
		name, dst, rtt.Round(time.Millisecond), n, from, idMatch, answers, rcode)
	if !idMatch || rcode != 0 {
		log.Fatalf("应答不合法")
	}
}

// buildDNSQuery 造一个最小的 A 记录查询包。
func buildDNSQuery(host string) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, 0x1234) // ID
	b = binary.BigEndian.AppendUint16(b, 0x0100) // 标准查询，递归期望
	b = binary.BigEndian.AppendUint16(b, 1)      // QDCOUNT
	b = binary.BigEndian.AppendUint16(b, 0)      // ANCOUNT
	b = binary.BigEndian.AppendUint16(b, 0)      // NSCOUNT
	b = binary.BigEndian.AppendUint16(b, 0)      // ARCOUNT
	for _, part := range splitDot(host) {
		b = append(b, byte(len(part)))
		b = append(b, part...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, 1) // A
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	return b
}

func splitDot(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == '.' {
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

package outbound

import (
	"net"
	"testing"
)

// mux 帧里的地址是"端口在前、类型在后"，与 VMess 请求头同一套编码。
func TestMuxAddrRoundTrip(t *testing.T) {
	cases := []string{
		"1.2.3.4:53",
		"example.com:443",
		"[2001:db8::1]:8080",
	}
	for _, want := range cases {
		b := append([]byte{muxNetUDP}, appendAddrPortVMess(nil, want)...)
		got, ok := parseMuxAddr(b)
		if !ok {
			t.Fatalf("%s 解析失败", want)
		}
		// IPv6 会规范化成压缩写法，比较 host:port 的等价性
		h1, p1, _ := net.SplitHostPort(want)
		h2, p2, _ := net.SplitHostPort(got)
		if p1 != p2 || net.ParseIP(h1) != nil && net.ParseIP(h1).String() != net.ParseIP(h2).String() {
			if h1 != h2 {
				t.Fatalf("want %s got %s", want, got)
			}
		}
	}
}

func TestMuxAddrRejectsGarbage(t *testing.T) {
	if _, ok := parseMuxAddr([]byte{muxNetTCP}); ok {
		t.Fatal("过短应解析失败")
	}
	if _, ok := parseMuxAddr([]byte{muxNetTCP, 0, 53, 0x09, 1, 2, 3}); ok {
		t.Fatal("未知地址类型应解析失败")
	}
	if _, ok := parseMuxAddr([]byte{muxNetTCP, 0, 53, 0x02, 9, 'a'}); ok {
		t.Fatal("域名长度越界应解析失败")
	}
}

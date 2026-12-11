package netx

import "testing"

// 内核自己的域名必须能被 TUN 的 fake-ip 识别出来并绕开，
// 否则 TUN 模式下解析节点域名会拿到假 IP，拨号必然 i/o timeout（自环）。
func TestSelfHost(t *testing.T) {
	NoteSelfHost("NODE-A.EXAMPLE.NET.")
	if !IsSelfHost("node-a.example.net") {
		t.Fatal("登记过的域名应该被识别（含大小写/尾点归一化）")
	}
	if !IsSelfHost("NODE-A.EXAMPLE.NET") {
		t.Fatal("大写查询也应命中")
	}
	if IsSelfHost("www.gstatic.com") {
		t.Fatal("没登记的普通域名不该被当成 self host")
	}

	// 带端口的形式也要归一化
	NoteSelfHost("node.example.com:443")
	if !IsSelfHost("node.example.com") {
		t.Fatal("带端口登记后，裸域名应命中")
	}

	// 重复登记无副作用
	NoteSelfHost("node.example.com")
	if got := len(SelfHosts()); got < 2 {
		t.Fatalf("SelfHosts 数量不对: %d", got)
	}

	// IP 字面量不登记（不会有 DNS 查询，登记了也没用）
	NoteSelfHost("1.2.3.4")
	NoteSelfHost("[2001:db8::1]:443")
	if IsSelfHost("1.2.3.4") || IsSelfHost("2001:db8::1") {
		t.Fatal("IP 字面量不该被当成 self host")
	}

	// 空串与纯端口不该 panic / 不该登记
	NoteSelfHost("")
	NoteSelfHost("   ")
	if IsSelfHost("") {
		t.Fatal("空串不该命中")
	}
}

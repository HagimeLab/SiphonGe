package tun

import (
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// fake-ip 的准入判断：普通域名可以合成假 IP；本地域名、连通性检查域名、
// 用户 fake-ip-filter 命中的域名、以及**内核自己要解析的域名**（节点服务端等）必须绕开——
// 否则出站拨号拿到假 IP 必然超时。
func TestFakeIPAllowed(t *testing.T) {
	tt := &Tun{}
	if !tt.fakeIPAllowed("www.gstatic.com") {
		t.Fatal("普通域名应该允许 fake-ip")
	}
	if tt.fakeIPAllowed("localhost") {
		t.Fatal("本地域名不该 fake-ip")
	}
	if tt.fakeIPAllowed("www.msftconnecttest.com") {
		t.Fatal("连通性检查域名不该 fake-ip")
	}

	netx.NoteSelfHost("node.example.com")
	if tt.fakeIPAllowed("node.example.com") {
		t.Fatal("内核自己的节点域名不该 fake-ip（会自环）")
	}
	if tt.fakeIPAllowed("NODE.EXAMPLE.COM.") {
		t.Fatal("大小写/尾点归一化后同样不该 fake-ip")
	}
}

// 用户 fake-ip-filter：+ 前缀=后缀匹配，* 通配，纯域名=精确匹配。
func TestFakeIPFilterFromConfig(t *testing.T) {
	tt := &Tun{cfg: Config{FakeIPFilter: []string{
		"+.corp.example",
		"*.wild.example",
		"exact.example",
	}}}
	cases := map[string]bool{
		"corp.example":        false, // +. 覆盖根域本身
		"a.b.corp.example":    false,
		"any.wild.example":    false,
		"exact.example":       false,
		"other.example":       true,
		"notcorp.example.com": true, // 不能被 +.corp.example 误匹配
	}
	for domain, allowed := range cases {
		if got := tt.fakeIPAllowed(domain); got != allowed {
			t.Fatalf("%s：fakeIPAllowed=%v，期望 %v", domain, got, allowed)
		}
	}
}

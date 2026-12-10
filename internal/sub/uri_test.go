package sub

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"reflect"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

const testUUID = "3adfe03d-ad2e-4da8-9323-1224f80b3a63"

func vlessLink(q url.Values) string {
	return "vless://" + testUUID + "@1.2.3.4:443?" + q.Encode() + "#n"
}

func mustParse(t *testing.T, link string) (config.Proxy, []string) {
	t.Helper()
	proxies, warns, err := ParseURIList(link)
	if err != nil {
		t.Fatalf("解析失败: %v（warns=%v）", err, warns)
	}
	if len(proxies) != 1 {
		t.Fatalf("应解析出 1 个节点，实际 %d", len(proxies))
	}
	return proxies[0], warns
}

// 回归：grpc 的 serviceName 以前整条丢失，出站会落到默认 GunService，
// 服务端认不出这条流，表现是"Clash 能连、SiphonGe 连不上"。
func TestURIGrpcServiceName(t *testing.T) {
	cases := []struct {
		q    url.Values
		want string
	}{
		{url.Values{"type": {"grpc"}, "serviceName": {"pvgrpc"}}, "pvgrpc"},
		{url.Values{"type": {"gun"}, "service-name": {"pvgrpc"}}, "pvgrpc"},
		// 老链接把 serviceName 写在 path 里
		{url.Values{"type": {"grpc"}, "path": {"/pvgrpc/Tun"}}, "/pvgrpc/Tun"},
	}
	for _, c := range cases {
		p, _ := mustParse(t, vlessLink(c.q))
		if p.Network != "grpc" {
			t.Errorf("network 应为 grpc，实际 %q", p.Network)
		}
		if p.Grpc == nil {
			t.Fatalf("%v 应带 grpc-opts", c.q)
		}
		if p.Grpc.ServiceName != c.want {
			t.Errorf("serviceName 应为 %q，实际 %q", c.want, p.Grpc.ServiceName)
		}
	}
}

// 回归：xhttp 的 mode / path / host / extra 以前整条丢失，XHTTP 会退回默认 packet-up，
// 服务端按 stream-one 配的话直接 400。
func TestURIXHTTPParams(t *testing.T) {
	extra := `{"scMaxEachPostBytes":500000,"xPaddingBytes":"100-1000","noGRPCHeader":true,` +
		`"xmux":{"maxConcurrency":"4-8","hKeepAlivePeriod":30},"headers":{"X-Foo":"bar"}}`
	p, _ := mustParse(t, vlessLink(url.Values{
		"type": {"xhttp"}, "security": {"tls"},
		"mode": {"stream-one"}, "path": {"/xhttp"}, "host": {"example.com"},
		"alpn":  {"h2"},
		"extra": {extra},
	}))
	if p.Network != "xhttp" || p.XHTTP == nil {
		t.Fatalf("应解析成 xhttp，实际 network=%q xhttp=%v", p.Network, p.XHTTP)
	}
	o := p.XHTTP
	if o.Mode != "stream-one" || o.Path != "/xhttp" || o.Host != "example.com" {
		t.Errorf("mode/path/host 不对: %+v", o)
	}
	if !reflect.DeepEqual(o.ALPN, []string{"h2"}) {
		t.Errorf("alpn 应进 XHTTP.ALPN，实际 %v（节点级 ALPN=%v）", o.ALPN, p.ALPN)
	}
	if o.ScMaxEachPostBytes != "500000" {
		t.Errorf("extra 里的数字应转成字符串: %q", o.ScMaxEachPostBytes)
	}
	if o.XPaddingBytes != "100-1000" || !o.NoGRPCHeader {
		t.Errorf("extra 的 kebab/camel 字段没映射上: %+v", o)
	}
	if o.Headers["X-Foo"] != "bar" {
		t.Errorf("extra headers 没映射上: %v", o.Headers)
	}
	if o.XMux == nil || o.XMux.MaxConcurrency != "4-8" || o.XMux.HKeepAlivePeriod != 30 {
		t.Errorf("extra xmux 没映射上: %+v", o.XMux)
	}
	// 节点级 ALPN 留给 tls / ws / grpc / h2，xhttp 不重复填
	if p.ALPN != nil {
		t.Errorf("xhttp 不该再填节点级 ALPN: %v", p.ALPN)
	}
}

// extra 不是合法 JSON 时必须报错：静默忽略等于带着默认填充参数去连，服务端直接拒绝。
func TestURIXHTTPExtraInvalid(t *testing.T) {
	link := vlessLink(url.Values{"type": {"xhttp"}, "extra": {"{not-json"}})
	if _, _, err := ParseURIList(link); err == nil {
		t.Fatal("extra 非法时应解析失败（节点被丢弃并告警），而不是静默用默认值")
	}
}

// 回归：alpn 以前整条丢失，握手只按传输层默认值发；服务端只认 h2 的场景会直接握手后无数据。
func TestURIAlpn(t *testing.T) {
	p, _ := mustParse(t, vlessLink(url.Values{
		"type": {"ws"}, "security": {"tls"}, "alpn": {"h2,http/1.1"},
	}))
	if !reflect.DeepEqual(p.ALPN, []string{"h2", "http/1.1"}) {
		t.Errorf("节点级 alpn 应拆成两项，实际 %v", p.ALPN)
	}

	// h2 的 host / path 以前也没解析
	p, _ = mustParse(t, vlessLink(url.Values{
		"type": {"h2"}, "security": {"tls"}, "host": {"a.com,b.com"}, "path": {"/h2path"},
	}))
	if p.Network != "h2" || p.H2 == nil {
		t.Fatalf("应解析成 h2，实际 network=%q h2=%v", p.Network, p.H2)
	}
	if !reflect.DeepEqual(p.H2.Host, []string{"a.com", "b.com"}) || p.H2.Path != "/h2path" {
		t.Errorf("h2 host/path 不对: %+v", p.H2)
	}
	if p.WS != nil {
		t.Errorf("h2 节点不该生成 ws-opts: %+v", p.WS)
	}
}

// 回归：parseSS 以前在 "?" 处直接截断，SIP003 的 plugin 参数整条丢失，
// 节点会当成裸 ss 去连 obfs 服务端，必然失败。
func TestURISSPlugin(t *testing.T) {
	userinfo := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw"))
	plugin := "obfs-local;obfs=http;obfs-host=www.bing.com"

	for _, link := range []string{
		// 裸分号（url.ParseQuery 会整对丢掉，必须先转义）
		"ss://" + userinfo + "@1.2.3.4:8388?plugin=" + plugin + "#n",
		// 规范写法：分号被转义
		"ss://" + userinfo + "@1.2.3.4:8388?plugin=" + url.QueryEscape(plugin) + "#n",
	} {
		p, _ := mustParse(t, link)
		if p.Plugin != "obfs" {
			t.Errorf("obfs-local 应归一成 obfs，实际 %q", p.Plugin)
		}
		want := map[string]string{"obfs": "http", "obfs-host": "www.bing.com"}
		if !reflect.DeepEqual(p.PluginOpts, want) {
			t.Errorf("plugin-opts 应为 %v，实际 %v", want, p.PluginOpts)
		}
		if p.Cipher != "aes-256-gcm" || p.Password != "pw" || p.Server != "1.2.3.4" || p.Port != 8388 {
			t.Errorf("带 plugin 时基础字段不能丢: %+v", p)
		}
	}

	// 裸开关（v2ray-plugin 的 tls）记成 "true"
	p, _ := mustParse(t, "ss://"+userinfo+"@1.2.3.4:8388?plugin=v2ray-plugin;mode=websocket;path=/ws;tls#n")
	if p.Plugin != "v2ray-plugin" || p.PluginOpts["mode"] != "websocket" || p.PluginOpts["tls"] != "true" {
		t.Errorf("v2ray-plugin 解析不对: %q %v", p.Plugin, p.PluginOpts)
	}

	// 没有 plugin 的普通 ss 链接不能受影响
	p, _ = mustParse(t, "ss://"+userinfo+"@1.2.3.4:8388#n")
	if p.Plugin != "" || p.PluginOpts != nil {
		t.Errorf("无 plugin 的链接不该带插件字段: %q %v", p.Plugin, p.PluginOpts)
	}
}

// vmess 的 JSON 里 grpc 的 serviceName 放在 path，xhttp 的 mode/extra 也要认。
func TestURIVMessTransport(t *testing.T) {
	build := func(m map[string]any) string {
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return "vmess://" + base64.RawStdEncoding.EncodeToString(b)
	}
	base := func() map[string]any {
		return map[string]any{
			"v": "2", "ps": "n", "add": "1.2.3.4", "port": "443", "id": testUUID,
			"aid": "0", "scy": "auto", "tls": "tls", "sni": "example.com",
		}
	}

	m := base()
	m["net"] = "grpc"
	m["path"] = "pvgrpc"
	m["alpn"] = "h2,http/1.1"
	p, _ := mustParse(t, build(m))
	if p.Network != "grpc" || p.Grpc == nil || p.Grpc.ServiceName != "pvgrpc" {
		t.Errorf("vmess grpc serviceName 应取 path: %+v", p.Grpc)
	}
	if !reflect.DeepEqual(p.ALPN, []string{"h2", "http/1.1"}) {
		t.Errorf("vmess alpn 不对: %v", p.ALPN)
	}

	m = base()
	m["net"] = "xhttp"
	m["path"] = "/x"
	m["mode"] = "stream-up"
	m["extra"] = `{"sessionPlacement":"header","sessionKey":"X-Sid"}`
	p, _ = mustParse(t, build(m))
	if p.Network != "xhttp" || p.XHTTP == nil {
		t.Fatalf("应解析成 xhttp: %q", p.Network)
	}
	if p.XHTTP.Mode != "stream-up" || p.XHTTP.Path != "/x" ||
		p.XHTTP.SessionPlacement != "header" || p.XHTTP.SessionKey != "X-Sid" {
		t.Errorf("vmess xhttp 参数不对: %+v", p.XHTTP)
	}
}

// 旧行为不能回归：普通 ws 链接的 host / path 还得落在 ws-opts 上。
func TestURIWSUnchanged(t *testing.T) {
	p, _ := mustParse(t, vlessLink(url.Values{
		"type": {"ws"}, "security": {"tls"}, "host": {"example.com"}, "path": {"/ws"},
	}))
	if p.WS == nil || p.WS.Path != "/ws" || p.WS.Headers["Host"] != "example.com" {
		t.Errorf("ws 参数回归: %+v", p.WS)
	}
	if p.ALPN != nil || p.Grpc != nil || p.XHTTP != nil || p.H2 != nil {
		t.Errorf("ws 节点不该带其它传输参数: %+v", p)
	}
}

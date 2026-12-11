package config

import "testing"

const sample = `
mixed-port: 7890
mode: rule
log-level: info
external-controller: 127.0.0.1:9090
secret: "abc"
allow-lan: false

proxies:
  - {name: "ss-1", type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: "p1", udp: true}
  - name: "vless-reality"
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: www.microsoft.com
    client-fingerprint: ios
    flow: xtls-rprx-vision
    reality-opts:
      public-key: PUBKEY
      short-id: 0123abcd
  - name: "hy2-1"
    type: hysteria2
    server: hy.example.com
    port: "8443"
    password: "p2"
    sni: hy.example.com

proxy-groups:
  - name: "节点选择"
    type: select
    proxies: ["ss-1", "vless-reality", "hy2-1"]
  - name: "自动"
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies: ["ss-1", "hy2-1"]

rules:
  - DOMAIN-SUFFIX,google.com,节点选择
  - GEOSITE,cn,DIRECT
  - MATCH,自动

rule-providers:
  ads:
    type: http
    behavior: domain
    url: "https://example.com/ads.yaml"
    path: ./rules/ads.yaml
    interval: 86400
`

func TestParseSample(t *testing.T) {
	c, err := Parse([]byte(sample))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if c.MixedPort != 7890 || c.Secret != "abc" {
		t.Fatalf("顶层字段错误: %+v", c)
	}
	if c.Stats.Proxies != 3 {
		t.Fatalf("节点数应为 3，实际 %d（告警 %v）", c.Stats.Proxies, c.Stats.Warnings)
	}
	if c.Stats.Groups != 2 {
		t.Fatalf("分组数应为 2，实际 %d", c.Stats.Groups)
	}
	if c.Stats.Rules != 3 {
		t.Fatalf("规则数应为 3，实际 %d", c.Stats.Rules)
	}

	ss := c.Proxies[0]
	if ss.Type != "ss" || ss.Cipher != "aes-256-gcm" || ss.Port != 8388 {
		t.Fatalf("ss 解析错误: %+v", ss)
	}

	vl := c.Proxies[1]
	if vl.Reality == nil || vl.Reality.PublicKey != "PUBKEY" || vl.Reality.ShortID != "0123abcd" {
		t.Fatalf("reality-opts 解析错误: %+v", vl.Reality)
	}
	if vl.Fingerprint != "ios" || vl.Flow != "xtls-rprx-vision" || !vl.TLS {
		t.Fatalf("vless 字段解析错误: %+v", vl)
	}

	hy := c.Proxies[2]
	if hy.Type != "hysteria2" || hy.Port != 8443 {
		t.Fatalf("hysteria2 端口（字符串形式）解析错误: %+v", hy)
	}

	if g := c.ProxyGroups[0]; g.Type != "select" || len(g.Proxies) != 3 {
		t.Fatalf("分组解析错误: %+v", g)
	}
	if p, ok := c.RuleProviders["ads"]; !ok || p.Behavior != "domain" {
		t.Fatalf("rule-provider 解析错误: %+v", p)
	} else if p.Interval != 86400 {
		t.Fatalf("rule-provider 的 interval 必须解析（provider 刷新周期直接读它），得到 %d", p.Interval)
	}
}

func TestParseToleratesBadProxy(t *testing.T) {
	bad := `
proxies:
  - {name: "no-server", type: ss, port: 1}
  - {name: "ok", type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: x}
rules:
  - MATCH,DIRECT
`
	c, err := Parse([]byte(bad))
	if err != nil {
		t.Fatalf("不应整份失败: %v", err)
	}
	if c.Stats.Proxies != 1 || c.Stats.ProxyFailed != 1 {
		t.Fatalf("容错统计错误: %+v", c.Stats)
	}
}

func TestParseUseAndIncludeAll(t *testing.T) {
	c, err := Parse([]byte(`
proxy-providers:
  air:
    type: http
    url: "https://example.com/air.yaml"
    interval: 3600
    filter: "港"
proxy-groups:
  - name: "选择"
    type: select
    use: ["air"]
    filter: "HK|香港"
    exclude-filter: "过期"
  - name: "全部"
    type: select
    include-all: true
`))
	if err != nil {
		t.Fatal(err)
	}
	g := c.ProxyGroups[0]
	if len(g.Use) != 1 || g.Use[0] != "air" || g.Filter != "HK|香港" || g.ExcludeFilter != "过期" {
		t.Fatalf("use/filter 解析错误: %+v", g)
	}
	if !c.ProxyGroups[1].IncludeAll {
		t.Fatalf("include-all 解析错误: %+v", c.ProxyGroups[1])
	}
	if p := c.ProxyProviders["air"]; p.Filter != "港" || p.Interval != 3600 {
		t.Fatalf("proxy-provider filter/interval 解析错误: %+v", p)
	}
}

// 回归：alpn / plugin / plugin-opts / dialer-proxy 以前被静默忽略，
// 节点会按默认 ALPN、裸 ss、自己直连去拨号 —— 配置看着对，行为全错。
func TestParseAlpnPluginDialerProxy(t *testing.T) {
	c, err := Parse([]byte(`
proxies:
  - name: "ss-obfs"
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: "p1"
    plugin: obfs
    plugin-opts:
      mode: http
      host: www.bing.com
  - name: "ss-v2ray-plugin"
    type: ss
    server: 1.2.3.4
    port: 8389
    cipher: aes-256-gcm
    password: "p2"
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: true
      mux: 4
      headers:
        X-Pv-Test: pv
        Host: cdn.example.com
  - name: "vless-h2"
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: h2
    tls: true
    alpn: [h2, http/1.1]
    dialer-proxy: "前置节点"
rules:
  - MATCH,DIRECT
`))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if c.Stats.Proxies != 3 {
		t.Fatalf("节点数应为 3，实际 %d（告警 %v）", c.Stats.Proxies, c.Stats.Warnings)
	}

	ss := c.Proxies[0]
	if ss.Plugin != "obfs" || ss.PluginOpts["mode"] != "http" || ss.PluginOpts["host"] != "www.bing.com" {
		t.Fatalf("plugin/plugin-opts 解析错误: %q %v", ss.Plugin, ss.PluginOpts)
	}

	// plugin-opts 里的布尔/数字必须容忍（mihomo 允许 tls: true / mux: 4）
	vp := c.Proxies[1]
	if vp.Plugin != "v2ray-plugin" || vp.PluginOpts["tls"] != "true" || vp.PluginOpts["mux"] != "4" {
		t.Fatalf("plugin-opts 的布尔/数字没转成字符串: %v", vp.PluginOpts)
	}
	// headers 是 map，必须单独解析；拍平进 plugin-opts 会变成 "map[k:v]" 这种垃圾值
	if vp.PluginHeaders["X-Pv-Test"] != "pv" || vp.PluginHeaders["Host"] != "cdn.example.com" {
		t.Fatalf("plugin-opts.headers 解析错误: %v", vp.PluginHeaders)
	}
	if _, ok := vp.PluginOpts["headers"]; ok {
		t.Fatalf("headers 不该出现在拍平后的 plugin-opts 里: %v", vp.PluginOpts)
	}

	vl := c.Proxies[2]
	if len(vl.ALPN) != 2 || vl.ALPN[0] != "h2" || vl.ALPN[1] != "http/1.1" {
		t.Fatalf("alpn 解析错误: %v", vl.ALPN)
	}
	if vl.DialerProxy != "前置节点" {
		t.Fatalf("dialer-proxy 解析错误: %q", vl.DialerProxy)
	}
}

// 有些订阅把 plugin-opts.headers 写成 "K: V" / "K=V" 的列表，两种都要认。
func TestParsePluginHeadersListForm(t *testing.T) {
	c, err := Parse([]byte(`
proxies:
  - name: "ss-v2ray-list"
    type: ss
    server: 1.2.3.4
    port: 8390
    cipher: aes-256-gcm
    password: "p3"
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      headers:
        - "X-A: 1"
        - "X-B=2"
        - "没有分隔符的垃圾"
rules:
  - MATCH,DIRECT
`))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	h := c.Proxies[0].PluginHeaders
	if h["X-A"] != "1" || h["X-B"] != "2" {
		t.Fatalf("列表形式的 headers 解析错误: %v", h)
	}
	if len(h) != 2 {
		t.Fatalf("没有分隔符的条目应当被丢弃: %v", h)
	}
}

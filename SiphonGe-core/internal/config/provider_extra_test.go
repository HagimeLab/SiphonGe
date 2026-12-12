package config

// provider / group 新增的 mihomo 配置面：exclude-type、override、health-check。

import "testing"

func TestParseProviderExcludeTypeAndOverride(t *testing.T) {
	y := `
proxy-providers:
  air:
    type: http
    url: https://example.com/sub
    path: ./pp/air.yaml
    filter: "^(HK|JP)"
    exclude-filter: "过期|剩余"
    exclude-type: "ss|http"
    override:
      additional-prefix: "[air] "
      additional-suffix: " ★"
      dialer-proxy: relay
      skip-cert-verify: false
      udp: true
    health-check:
      url: https://cp.cloudflare.com/generate_204
      interval: 120
      timeout: 3000
      lazy: true
proxy-groups:
  - name: PROXY
    type: select
    include-all: true
    exclude-type: "DIRECT|ss"
    filter: "HK"
`
	c, err := Parse([]byte(y))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	pp := c.ProxyProviders["air"]
	if pp.ExcludeType != "ss|http" {
		t.Fatalf("exclude-type 丢失: %q", pp.ExcludeType)
	}
	if pp.Override == nil {
		t.Fatal("override 未解析")
	}
	if pp.Override.AdditionalPrefix != "[air] " || pp.Override.AdditionalSuffix != " ★" {
		t.Fatalf("前后缀错误: %+v", pp.Override)
	}
	if pp.Override.DialerProxy != "relay" {
		t.Fatalf("dialer-proxy 错误: %q", pp.Override.DialerProxy)
	}
	// 显式 false 必须与"没写"区分开：覆盖成 false 是有意义的
	if pp.Override.SkipCertVerify == nil || *pp.Override.SkipCertVerify {
		t.Fatalf("skip-cert-verify 应为显式 false: %+v", pp.Override.SkipCertVerify)
	}
	if pp.Override.UDP == nil || !*pp.Override.UDP {
		t.Fatalf("udp 应为 true: %+v", pp.Override.UDP)
	}
	if pp.HealthCheck == nil || !pp.HealthCheck.Enable {
		t.Fatalf("health-check 写了块应默认开启: %+v", pp.HealthCheck)
	}
	if pp.HealthCheck.Interval != 120 || pp.HealthCheck.Timeout != 3000 || !pp.HealthCheck.Lazy {
		t.Fatalf("health-check 参数错误: %+v", pp.HealthCheck)
	}
	if len(c.ProxyGroups) != 1 {
		t.Fatalf("组数量错误: %d", len(c.ProxyGroups))
	}
	if c.ProxyGroups[0].ExcludeType != "DIRECT|ss" {
		t.Fatalf("组 exclude-type 丢失: %q", c.ProxyGroups[0].ExcludeType)
	}
}

func TestParseProviderOverrideAbsent(t *testing.T) {
	y := `
proxy-providers:
  plain:
    type: file
    path: ./pp/a.yaml
`
	c, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	pp := c.ProxyProviders["plain"]
	if pp.Override != nil || pp.HealthCheck != nil || pp.ExcludeType != "" {
		t.Fatalf("没写就不该有默认值: %+v", pp)
	}
}

func TestParseHealthCheckEnableFalse(t *testing.T) {
	y := `
proxy-providers:
  a:
    type: http
    url: https://e.com/s
    health-check:
      enable: false
      url: https://cp.cloudflare.com/generate_204
`
	c, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	if hc := c.ProxyProviders["a"].HealthCheck; hc == nil || hc.Enable {
		t.Fatalf("显式 enable:false 应生效: %+v", hc)
	}
}

func TestParseProviderOverrideDialerProxyUnderscore(t *testing.T) {
	// 有的订阅把 dialer-proxy 写成 dialer_proxy
	y := `
proxy-providers:
  a:
    type: http
    url: https://e.com/s
    override:
      dialer_proxy: front
`
	c, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	o := c.ProxyProviders["a"].Override
	if o == nil || o.DialerProxy != "front" {
		t.Fatalf("下划线写法未兼容: %+v", o)
	}
}

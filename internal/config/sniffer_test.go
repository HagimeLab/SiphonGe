package config

import (
	"reflect"
	"testing"
)

func TestParseSnifferDefaults(t *testing.T) {
	st := ParseStats{}
	s := parseSniffer(map[string]any{}, &st)
	if !s.Enable || !s.OverrideDestination {
		t.Fatalf("写了 sniffer: 段就应默认 enable/override 为 true: %+v", s)
	}
	if !reflect.DeepEqual(s.TLSPorts, []int{443, 8443}) || !reflect.DeepEqual(s.HTTPPorts, []int{80, 8080}) {
		t.Fatalf("默认端口不对: TLS %v HTTP %v", s.TLSPorts, s.HTTPPorts)
	}
	if len(st.Warnings) != 0 {
		t.Fatalf("不该有告警: %v", st.Warnings)
	}
}

func TestParseSnifferPortsAndLists(t *testing.T) {
	st := ParseStats{}
	s := parseSniffer(map[string]any{
		"override-destination": false,
		"skip-domain":          []any{"+.apple.com", "time.*"},
		"force-domain":         "force.example",
		"sniff": map[string]any{
			"TLS":  map[string]any{"ports": []any{443, "8443-8445"}},
			"HTTP": map[string]any{"ports": 80},
		},
	}, &st)

	if s.OverrideDestination {
		t.Fatal("override-destination: false 应被收下")
	}
	if !reflect.DeepEqual(s.TLSPorts, []int{443, 8443, 8444, 8445}) {
		t.Fatalf("TLS 端口展开不对: %v", s.TLSPorts)
	}
	if !reflect.DeepEqual(s.HTTPPorts, []int{80}) {
		t.Fatalf("HTTP 端口单值不对: %v", s.HTTPPorts)
	}
	if len(s.SkipDomain) != 2 || s.SkipDomain[0] != "+.apple.com" {
		t.Fatalf("skip-domain 不对: %v", s.SkipDomain)
	}
	if len(s.ForceDomain) != 1 || s.ForceDomain[0] != "force.example" {
		t.Fatalf("force-domain 单值不对: %v", s.ForceDomain)
	}
}

func TestParseSnifferDisableAndBadPorts(t *testing.T) {
	st := ParseStats{}
	s := parseSniffer(map[string]any{
		"enable": false,
		"sniff": map[string]any{
			"TLS": map[string]any{"ports": []any{"abc", "9000-"}},
		},
	}, &st)
	if s.Enable {
		t.Fatal("enable: false 应生效")
	}
	if len(s.TLSPorts) != 2 { // 保留默认值，坏值不覆盖
		t.Fatalf("坏端口不该覆盖默认: %v", s.TLSPorts)
	}
	if len(st.Warnings) != 2 {
		t.Fatalf("两个坏端口应各给一条告警: %v", st.Warnings)
	}
}

// 完整链路：从 YAML 到 Config.Sniffer。
func TestParseSnifferFromYAML(t *testing.T) {
	c, err := Parse([]byte(`
mixed-port: 7890
proxies:
  - {name: a, type: socks5, server: 1.2.3.4, port: 1}
sniffer:
  enable: true
  override-destination: false
  sniff:
    TLS:
      ports: [443]
rules:
  - MATCH,DIRECT
`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.HasSniffer {
		t.Fatal("HasSniffer 应为 true")
	}
	if c.Sniffer.OverrideDestination {
		t.Fatal("override-destination 应为 false")
	}
	if !reflect.DeepEqual(c.Sniffer.TLSPorts, []int{443}) {
		t.Fatalf("TLS 端口不对: %v", c.Sniffer.TLSPorts)
	}
}

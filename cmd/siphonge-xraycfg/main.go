package main

// siphonge-xraycfg 把 Clash 配置转换成"一个节点一个 socks 入口"的 Xray 配置，
// 用于做对等性验收：官方客户端能连的节点，我们的内核也必须能连。
//
// 用法：
//
//	siphonge-xraycfg -f profile.yaml -out xray.json -base-port 20000 > map.tsv
//
// map.tsv 每行：端口<TAB>节点名<TAB>协议

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

func main() {
	cfgPath := flag.String("f", "", "Clash 配置路径")
	out := flag.String("out", "xray.json", "输出 Xray 配置")
	basePort := flag.Int("base-port", 20000, "起始 socks 端口")
	skipUnsupported := flag.Bool("skip-unsupported", true, "跳过当前无法直译的协议")
	fmtMode := flag.String("fmt", "xray", "输出格式：xray | listeners（mihomo）")
	flag.Parse()
	if *cfgPath == "" {
		log.Fatal("-f 必填")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	if *fmtMode == "listeners" {
		emitListeners(cfg, *basePort, *out)
		return
	}

	var inbounds []map[string]any
	var outbounds []map[string]any
	var rules []map[string]any

	port := *basePort
	wrote := 0
	for _, p := range cfg.Proxies {
		ob, ok := buildOutbound(p)
		if !ok {
			if *skipUnsupported {
				continue
			}
			continue
		}
		tag := "n" + strconv.Itoa(wrote)
		mport := port + wrote
		inbounds = append(inbounds, map[string]any{
			"tag": tag, "listen": "127.0.0.1", "port": mport, "protocol": "socks",
			"settings": map[string]any{"udp": true},
		})
		ob["tag"] = tag
		outbounds = append(outbounds, ob)
		rules = append(rules, map[string]any{
			"type": "field", "inboundTag": []string{tag}, "outboundTag": tag,
		})
		fmt.Printf("%d\t%s\t%s\n", mport, p.Name, p.Type)
		wrote++
	}
	outbounds = append(outbounds, map[string]any{"tag": "direct", "protocol": "freedom"})

	doc := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   map[string]any{"domainStrategy": "AsIs", "rules": rules},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "已生成 %s：%d 个节点，端口 %d-%d\n", *out, wrote, port, port+wrote-1)
}

func yamlQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// emitListeners 生成 mihomo 的 listeners 段：一个节点一个 socks 入口。
// 覆盖 Hysteria2 这类 xray 不支持、mihomo 支持的协议，用于全协议对等性基线。
func emitListeners(cfg *config.Config, basePort int, out string) {
	var b strings.Builder
	b.WriteString("listeners:\n")
	for i, p := range cfg.Proxies {
		port := basePort + i
		fmt.Fprintf(&b, "  - name: l%d\n    type: socks\n    port: %d\n    listen: 127.0.0.1\n    udp: true\n    proxy: %s\n",
			i, port, yamlQuote(p.Name))
		fmt.Printf("%d\t%s\t%s\n", port, p.Name, p.Type)
	}
	if err := os.WriteFile(out, []byte(b.String()), 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "已生成 %s：%d 个入口，端口 %d-%d\n", out, len(cfg.Proxies), basePort, basePort+len(cfg.Proxies)-1)
}

func buildOutbound(p config.Proxy) (map[string]any, bool) {
	addr := p.Server
	switch p.Type {
	case "vless":
		user := map[string]any{"id": p.UUID, "encryption": "none"}
		if p.Flow != "" {
			user["flow"] = normFlow(p.Flow)
		}
		stream := map[string]any{"network": "tcp"}
		if p.Network != "" {
			stream["network"] = p.Network
		}
		switch {
		case p.Reality != nil:
			stream["security"] = "reality"
			stream["realitySettings"] = map[string]any{
				"serverName":  p.SNI,
				"fingerprint": p.Fingerprint,
				"publicKey":   p.Reality.PublicKey,
				"shortId":     p.Reality.ShortID,
				"spiderX":     "/",
			}
		case p.TLS:
			stream["security"] = "tls"
			stream["tlsSettings"] = map[string]any{
				"serverName":    p.SNI,
				"fingerprint":   p.Fingerprint,
				"allowInsecure": p.SkipCertVerify,
			}
		default:
			stream["security"] = "none"
		}
		if p.Network == "ws" {
			ws := map[string]any{"path": "/"}
			if p.WS != nil {
				if p.WS.Path != "" {
					ws["path"] = p.WS.Path
				}
				if h, ok := p.WS.Headers["Host"]; ok {
					ws["headers"] = map[string]any{"Host": h}
				}
			}
			stream["wsSettings"] = ws
		}
		return map[string]any{
			"protocol": "vless",
			"settings": map[string]any{"vnext": []any{map[string]any{
				"address": addr, "port": p.Port, "users": []any{user},
			}}},
			"streamSettings": stream,
		}, true

	case "ss":
		if p.Cipher == "" {
			return nil, false
		}
		return map[string]any{
			"protocol": "shadowsocks",
			"settings": map[string]any{"servers": []any{map[string]any{
				"address": addr, "port": p.Port, "method": p.Cipher, "password": p.Password,
			}}},
		}, true
	}
	return nil, false
}

func normFlow(f string) string {
	if len(f) >= 16 && f[:16] == "xtls-rprx-vision" {
		return "xtls-rprx-vision"
	}
	return f
}

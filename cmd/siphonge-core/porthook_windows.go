//go:build windows

package main

import (
	"log"
	"strings"

	"github.com/HagimeLab/SiphonGe/internal/sysproxy"
)

// fixSystemProxy 在入站端口变化后，把"指向本机旧端口"的系统代理改到新端口。
//
// 为什么必须做：siphonge-svc 启动时把系统代理设成 127.0.0.1:<旧端口>，面板热改端口后
// 系统代理仍指着已经没人监听的端口——表现是"浏览器上不了网，但 SiphonGe 一切正常"。
//
// 只改"正好等于旧地址"的条目：用户在别处配了 PAC 或别的代理，一律不碰。
func fixSystemProxy(oldAddr, newAddr string) {
	cur, err := sysproxy.Snapshot()
	if err != nil || cur.ProxyEnable != 1 || cur.ProxyServer == "" {
		return
	}
	_, oldPort := splitHostPort(oldAddr)
	_, newPort := splitHostPort(newAddr)
	if oldPort == "" || newPort == "" || oldPort == newPort {
		return
	}

	fields := strings.Split(cur.ProxyServer, ";")
	changed := false
	for i, f := range fields {
		f = strings.TrimSpace(f)
		scheme := ""
		if j := strings.IndexByte(f, '='); j > 0 && j < 8 {
			scheme, f = f[:j+1], f[j+1:]
		}
		if f != oldAddr {
			continue
		}
		host, _ := splitHostPort(f)
		fields[i] = scheme + host + ":" + newPort
		changed = true
	}
	if !changed {
		return
	}

	st := cur // 保留原本的 ProxyEnable/Override 语义，只换服务器串
	st.ProxyEnable = 1
	st.ProxyServer = strings.Join(fields, ";")
	st.HadServer = true
	if err := sysproxy.Restore(st); err != nil {
		log.Printf("[入站] 系统代理端口同步失败（请手动改成 %s）: %v", st.ProxyServer, err)
		return
	}
	log.Printf("[入站] 系统代理已跟随改为 %s", st.ProxyServer)
}

func splitHostPort(addr string) (host, port string) {
	if i := strings.LastIndexByte(addr, ':'); i >= 0 {
		return addr[:i], addr[i+1:]
	}
	return addr, ""
}

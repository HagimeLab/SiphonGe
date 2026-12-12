package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/outbound"
	"github.com/HagimeLab/SiphonGe/internal/router"
)

// probeTSV 非空时把结果写成 TSV，供对等性对比脚本使用。
var probeTSV string

// normTarget 允许 -probe-target 直接写 URL（http://host/path），
// 返回 host:port 与路径，默认端口按 scheme 取 80/443。
func normTarget(raw, path string) (string, string) {
	if i := strings.Index(raw, "://"); i >= 0 {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			p := u.Port()
			if p == "" {
				if u.Scheme == "https" {
					p = "443"
				} else {
					p = "80"
				}
			}
			if u.Path != "" && u.Path != "/" {
				path = u.Path
			}
			return net.JoinHostPort(u.Hostname(), p), path
		}
	}
	return raw, path
}

type probeResult struct {
	Name  string
	OK    bool
	TTFB  time.Duration
	Total time.Duration
	Bytes int
	Err   string
}

func hostOnly(hp string) string {
	if h, _, err := net.SplitHostPort(hp); err == nil {
		return h
	}
	return hp
}

// probeOne 通过指定出站发一个 HTTP/1.1 请求，返回首字节时延与总时延。
// 目标用明文 80 端口，避免把目标端的 TLS 握手算进代理内核的账上。
func probeOne(ob outbound.Outbound, target, path string, timeout time.Duration) probeResult {
	res := probeResult{Name: ob.Tag()}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	start := time.Now()
	conn, err := ob.Dial(ctx, "tcp", target)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\nAccept: */*\r\nConnection: close\r\n\r\n",
		path, hostOnly(target))
	if _, err := conn.Write([]byte(req)); err != nil {
		res.Err = "写请求失败: " + err.Error()
		return res
	}

	br := bufio.NewReaderSize(conn, 8<<10)
	line, err := br.ReadString('\n')
	if err != nil {
		res.Err = "读响应失败: " + err.Error()
		return res
	}
	res.TTFB = time.Since(start)
	if !strings.Contains(line, "200") && !strings.Contains(line, "204") {
		res.Err = "非 2xx: " + strings.TrimSpace(line)
		return res
	}
	// 再读一点正文，确认数据面真的通（不是只有响应头）
	buf := make([]byte, 256)
	n, _ := br.Read(buf)
	res.Bytes = n
	res.Total = time.Since(start)
	res.OK = true
	return res
}

func runProbe(r *router.Router, name, target, path string, timeout time.Duration) {
	ls := r.ResolveLease(name)
	defer ls.Release()
	if ls.OB == nil {
		log.Printf("找不到节点 %q", name)
		return
	}
	res := probeOne(ls.OB, target, path, timeout)
	printProbe([]probeResult{res})
}

func runProbeAll(r *router.Router, cfg *config.Config, target, path string, timeout time.Duration, conc int) {
	var names []string
	for _, p := range cfg.Proxies {
		switch p.Type {
		case "vless", "ss", "hysteria2", "hy2", "vmess", "trojan", "tuic":
			names = append(names, p.Name)
		}
	}
	if len(names) == 0 {
		log.Print("没有可探测的节点")
		return
	}
	log.Printf("开始探测 %d 个节点 → %s，并发 %d，超时 %s", len(names), target, conc, timeout)

	results := make([]probeResult, len(names))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	start := time.Now()
	for i, n := range names {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ls := r.ResolveLease(name)
			if ls.OB == nil {
				ls.Release()
				results[i] = probeResult{Name: name, Err: "解析失败"}
				return
			}
			results[i] = probeOne(ls.OB, target, path, timeout)
			ls.Release()
		}(i, n)
	}
	wg.Wait()
	log.Printf("探测完成，耗时 %s", time.Since(start).Round(time.Millisecond))
	printProbe(results)
}

func printProbe(rs []probeResult) {
	var ok, bad []probeResult
	for _, r := range rs {
		if r.OK {
			ok = append(ok, r)
		} else {
			bad = append(bad, r)
		}
	}
	sort.Slice(ok, func(i, j int) bool { return ok[i].TTFB < ok[j].TTFB })

	fmt.Printf("\n成功 %d / 失败 %d\n", len(ok), len(bad))
	fmt.Printf("%-4s %-34s %10s %10s %7s\n", "#", "节点", "TTFB", "总耗时", "正文")
	for i, r := range ok {
		fmt.Printf("%-4d %-34s %10s %10s %6dB\n", i+1, trimName(r.Name, 34), r.TTFB.Round(time.Millisecond), r.Total.Round(time.Millisecond), r.Bytes)
	}
	if len(bad) > 0 {
		fmt.Printf("\n失败明细：\n")
		seen := map[string]int{}
		for _, r := range bad {
			// 错误归并，避免 64 行刷屏
			k := trimErr(r.Err)
			seen[k]++
		}
		type kv struct {
			k string
			n int
		}
		var list []kv
		for k, n := range seen {
			list = append(list, kv{k, n})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].n > list[j].n })
		for _, e := range list {
			fmt.Printf("  ×%-3d %s\n", e.n, e.k)
		}
		for _, r := range bad {
			fmt.Printf("  - %-30s %s\n", trimName(r.Name, 30), trimErr(r.Err))
		}
	}
	fmt.Println()

	if probeTSV != "" {
		var b strings.Builder
		for _, r := range rs {
			ok := 0
			if r.OK {
				ok = 1
			}
			fmt.Fprintf(&b, "%s\t%d\t%d\t%s\n", r.Name, ok, r.TTFB.Milliseconds(), strings.ReplaceAll(trimErr(r.Err), "\t", " "))
		}
		if err := os.WriteFile(probeTSV, []byte(b.String()), 0o644); err != nil {
			log.Printf("写 TSV 失败: %v", err)
		}
	}
}

func trimName(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func trimErr(s string) string {
	if s == "" {
		return "(无错误信息)"
	}
	// 只保留最有信息量的尾部：Go 的 net 错误链前面是冗余包装
	if i := strings.LastIndex(s, ": "); i > 0 && len(s) > 90 {
		return s[i+2:]
	}
	if len(s) > 90 {
		return s[:90] + "…"
	}
	return s
}

var _ = net.JoinHostPort

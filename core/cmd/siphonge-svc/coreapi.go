//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// coreAPI 是 siphonge-svc 访问内核控制面的小客户端。
//
// 存在的意义：服务不再"假设"内核监听在 -mixed 上，而是**问内核要真实值**。
// 面板热改端口之后，内核自己会把系统代理跟着改；服务重启时如果还按 -mixed 写，
// 就会把用户在面板里改过的端口又怼回去（README 15.5 的那条遗留）。
type coreAPI struct {
	base   string // 形如 127.0.0.1:9090
	secret string
	cli    *http.Client
	long   *http.Client // 给慢操作留时间：开 TUN 要建 wintun 适配器 + 改路由，实机 7s+
}

func newCoreAPI(addr, secret string) *coreAPI {
	return &coreAPI{
		base:   addr,
		secret: secret,
		cli:    &http.Client{Timeout: 5 * time.Second},
		long:   &http.Client{Timeout: 90 * time.Second},
	}
}

type coreConfigs struct {
	MixedPort int `json:"mixed-port"`
	Port      int `json:"port"`
	Tun       struct {
		Enable bool   `json:"enable"`
		Device string `json:"device"`
	} `json:"tun"`
	AllowLan bool `json:"allow-lan"`
}

func (c *coreAPI) do(method, path string, body any) (int, []byte, error) {
	return c.doT(c.cli, method, path, body)
}

func (c *coreAPI) doT(cli *http.Client, method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://"+c.base+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, data, nil
}

func (c *coreAPI) configs() (coreConfigs, error) {
	var out coreConfigs
	code, data, err := c.do(http.MethodGet, "/configs", nil)
	if err != nil {
		return out, err
	}
	if code != http.StatusOK {
		return out, fmt.Errorf("内核 /configs 返回 %d", code)
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, fmt.Errorf("解析内核 /configs 失败: %w", err)
	}
	if out.MixedPort == 0 {
		out.MixedPort = out.Port
	}
	return out, nil
}

func (c *coreAPI) version() (string, error) {
	code, data, err := c.do(http.MethodGet, "/version", nil)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("/version 返回 %d", code)
	}
	var v struct {
		Version string `json:"version"`
	}
	_ = json.Unmarshal(data, &v)
	return v.Version, nil
}

func (c *coreAPI) setTUN(on bool) error {
	// 走 long 客户端：开 TUN 实测 7.2s，5s 超时会让 GUI 看到"失败但其实成功了"。
	code, data, err := c.doT(c.long, http.MethodPatch, "/configs", map[string]any{
		"tun": map[string]any{"enable": on},
	})
	if err != nil {
		return err
	}
	if code != http.StatusNoContent {
		return fmt.Errorf("内核拒绝切换 TUN（%d）: %s", code, bytes.TrimSpace(data))
	}
	return nil
}

// reloadConfig 让内核按指定文件热重载配置。
//
// 走 long 客户端：重载要重新建出站、拉订阅、起 provider，几秒到几十秒都可能。
// 内核侧 reload 失败会保留原配置（PUT /configs 的实现保证），所以调用方
// 只需要按"新配置没生效"处理，不必担心内核已半途切换。
func (c *coreAPI) reloadConfig(path string) error {
	code, data, err := c.doT(c.long, http.MethodPut, "/configs", map[string]string{"path": path})
	if err != nil {
		return err
	}
	if code != http.StatusNoContent {
		return fmt.Errorf("内核拒绝重载（%d）: %s", code, bytes.TrimSpace(data))
	}
	return nil
}

// proxySelections 取各策略组当前选中的节点名。
//
// 热重载会把 URLTest/Selector 的选择重置回默认成员；如果只是把配置文件换回去
// 而不恢复选择，用户会遇到"配置回滚了，但代理指向一个挂掉的节点"。
// 因此事务在动手前记录这份选择，回滚后按名字放回去。
func (c *coreAPI) proxySelections() (map[string]string, error) {
	code, data, err := c.do(http.MethodGet, "/proxies", nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("/proxies 返回 %d", code)
	}
	var body struct {
		Proxies map[string]struct {
			Type string   `json:"type"`
			Now  string   `json:"now"`
			All  []string `json:"all"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal(data, &body); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for name, p := range body.Proxies {
		if p.Now != "" && len(p.All) > 0 {
			out[name] = p.Now
		}
	}
	return out, nil
}

func (c *coreAPI) selectProxy(group, name string) error {
	code, data, err := c.do(http.MethodPut, "/proxies/"+url.PathEscape(group), map[string]string{"name": name})
	if err != nil {
		return err
	}
	if code != http.StatusNoContent && code != http.StatusOK {
		return fmt.Errorf("切换 %s -> %s 失败（%d）: %s", group, name, code, bytes.TrimSpace(data))
	}
	return nil
}

func (c *coreAPI) raw(path string) (int, []byte, error) {
	return c.do(http.MethodGet, path, nil)
}

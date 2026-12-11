//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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

func (c *coreAPI) raw(path string) (int, []byte, error) {
	return c.do(http.MethodGet, path, nil)
}

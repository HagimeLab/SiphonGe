//go:build !windows && !android

// 非 Windows 平台没有 WinTun，也没有 TUN 数据面：这里只保证代码可编译、
// 错误信息明确。Handler / Config / Tun 结构在 tun.go（平台无关）。
package tun

import "errors"

func Check(Config) []string { return []string{"TUN 目前只实现了 Windows"} }

func Start(Config, Handler) (*Tun, error) {
	return nil, errors.New("TUN 目前只实现了 Windows")
}

func (t *Tun) Close() error { return nil }

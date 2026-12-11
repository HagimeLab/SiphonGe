//go:build windows

// Package sysproxy 负责 Windows 系统代理的设置与还原。
//
// 两个坑：
//  1. 服务以 SYSTEM 运行时，HKCU 是 SYSTEM 的配置单元，不是登录用户的。
//     必须 impersonate 登录用户的令牌，注册表才会写到那个用户的 Internet Settings。
//  2. 只改注册表不生效，Windows 需要 InternetSetOption 广播设置变更；
//     只调 API 不写注册表，重启后又会回到旧值。两边都要做。
package sysproxy

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const regPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

const (
	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39
)

var (
	modWininet            = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOption = modWininet.NewProc("InternetSetOptionW")

	modAdvapi32               = windows.NewLazySystemDLL("advapi32.dll")
	procImpersonateLoggedOnUsr = modAdvapi32.NewProc("ImpersonateLoggedOnUser")
)

// State 是一个时间点上系统代理的快照，用于原样还原。
type State struct {
	ProxyEnable  uint32 `json:"proxy_enable"`
	ProxyServer  string `json:"proxy_server"`
	ProxyOverride string `json:"proxy_override"`
	HadServer    bool   `json:"had_server"`
	HadOverride  bool   `json:"had_override"`
}

var mu sync.Mutex

// Snapshot 读取当前（登录用户视角的）系统代理状态。
func Snapshot() (State, error) {
	restore, err := impersonateActiveUser()
	if err == nil {
		defer restore()
	}
	var st State
	k, err := registry.OpenKey(registry.CURRENT_USER, regPath, registry.QUERY_VALUE)
	if err != nil {
		return st, fmt.Errorf("打开 Internet Settings 失败: %w", err)
	}
	defer k.Close()

	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		st.ProxyEnable = uint32(v)
	}
	if v, _, err := k.GetStringValue("ProxyServer"); err == nil {
		st.ProxyServer = v
		st.HadServer = true
	}
	if v, _, err := k.GetStringValue("ProxyOverride"); err == nil {
		st.ProxyOverride = v
		st.HadOverride = true
	}
	return st, nil
}

// Apply 把系统代理指向 addr（形如 127.0.0.1:7890），并跳过内网与本机地址。
func Apply(addr string) error {
	mu.Lock()
	defer mu.Unlock()

	restore, err := impersonateActiveUser()
	if err == nil {
		defer restore()
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, regPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("打开 Internet Settings 失败（权限不足？）: %w", err)
	}
	defer k.Close()

	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyServer", addr); err != nil {
		return err
	}
	// 本机与内网直连，避免把本地回环也送进代理形成环
	if err := k.SetStringValue("ProxyOverride", "<local>;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;192.168.*"); err != nil {
		return err
	}
	notify()
	return nil
}

// Restore 把系统代理还原成给定快照。
func Restore(st State) error {
	mu.Lock()
	defer mu.Unlock()

	restore, err := impersonateActiveUser()
	if err == nil {
		defer restore()
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, regPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("打开 Internet Settings 失败: %w", err)
	}
	defer k.Close()

	if err := k.SetDWordValue("ProxyEnable", st.ProxyEnable); err != nil {
		return err
	}
	if st.HadServer {
		if err := k.SetStringValue("ProxyServer", st.ProxyServer); err != nil {
			return err
		}
	} else {
		_ = k.DeleteValue("ProxyServer")
	}
	if st.HadOverride {
		if err := k.SetStringValue("ProxyOverride", st.ProxyOverride); err != nil {
			return err
		}
	} else {
		_ = k.DeleteValue("ProxyOverride")
	}
	notify()
	return nil
}

// 保存/读取快照文件，保证"进程被强杀"之后还能还原到接管前的状态。
func SaveState(path string, st State) error {
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(path, b, 0o644)
}

func LoadState(path string) (State, error) {
	var st State
	b, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	err = json.Unmarshal(b, &st)
	return st, err
}

// IsOurs 判断当前代理是否指向我们自己（用于启动时清理上次残留、避免误改别人的配置）。
func IsOurs(st State, addr string) bool {
	return st.ProxyEnable == 1 && st.ProxyServer == addr
}

func notify() {
	_, _, _ = procInternetSetOption.Call(0, uintptr(internetOptionSettingsChanged), 0, 0)
	_, _, _ = procInternetSetOption.Call(0, uintptr(internetOptionRefresh), 0, 0)
}

// impersonateActiveUser 让后续注册表与 wininet 操作作用到当前登录用户身上。
// 非 SYSTEM 身份（普通用户前台运行）时直接失败返回，调用方忽略即可 —— 此时 HKCU 本来就是对的。
func impersonateActiveUser() (func(), error) {
	sess := windows.WTSGetActiveConsoleSessionId()
	if sess == 0xFFFFFFFF {
		return nil, fmt.Errorf("没有活动的控制台会话")
	}
	var token windows.Token
	if err := windows.WTSQueryUserToken(sess, &token); err != nil {
		return nil, err
	}
	ok, _, e := procImpersonateLoggedOnUsr.Call(uintptr(token))
	if ok == 0 {
		token.Close()
		return nil, fmt.Errorf("ImpersonateLoggedOnUser 失败: %v", e)
	}
	return func() {
		_ = windows.RevertToSelf()
		token.Close()
	}, nil
}

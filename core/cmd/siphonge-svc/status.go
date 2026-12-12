//go:build windows

package main

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/sysproxy"
)

// ipcStatus 是 GET /status 的返回结构。GUI 只靠它就够画出主界面：
// 服务在不在、内核在不在、端口多少、TUN 开没开、系统代理指着谁。
type ipcStatus struct {
	Service struct {
		Running bool   `json:"running"`
		PID     int    `json:"pid"`
		Mode    string `json:"mode,omitempty"`
		Since   string `json:"since,omitempty"`
		IPC     string `json:"ipc,omitempty"`
	} `json:"service"`
	Core struct {
		Running   bool   `json:"running"`
		Reachable bool   `json:"reachable"`
		PID       int    `json:"pid"`
		Version   string `json:"version,omitempty"`
		MixedPort int    `json:"mixed_port"`
		TUN       bool   `json:"tun"`
		TUNDevice string `json:"tun_device,omitempty"`
		AllowLan  bool   `json:"allow_lan"`
	} `json:"core"`
	SysProxy struct {
		Enable uint32 `json:"enable"`
		Server string `json:"server"`
		Ours   bool   `json:"ours"`
	} `json:"sysproxy"`
	// State 暴露运行期状态目录与还原点的可信度，GUI 可据此提示"上次未正常退出"之类的问题。
	State struct {
		Dir      string               `json:"dir"`
		SysProxy sysproxySnapshotInfo `json:"sysproxy_snapshot"`
	} `json:"state"`
	// Recovery 说明本次启动是否处于"配置恢复受阻"状态。
	// blocked=true 时本服务不会设置系统代理，GUI 必须明确提示而不是显示"运行中"。
	Recovery struct {
		Blocked bool   `json:"blocked"`
		Reason  string `json:"reason,omitempty"`
	} `json:"recovery"`
}

func (h *handler) status() ipcStatus {
	var st ipcStatus

	h.mu.Lock()
	cmd, stopped, since, mode := h.cmd, h.stopped, h.startedAt, h.mode
	blocked, reason := h.recoverBlocked, h.recoverReason
	h.mu.Unlock()
	st.Recovery.Blocked, st.Recovery.Reason = blocked, reason

	st.Service.Running = !stopped
	st.Service.PID = os.Getpid()
	st.Service.IPC = opt.ipcPath
	st.Service.Mode = mode
	if !since.IsZero() {
		st.Service.Since = since.Format(time.RFC3339)
	}

	if cmd != nil && cmd.Process != nil && !stopped {
		st.Core.Running = true
		st.Core.PID = cmd.Process.Pid
	}
	api := h.core()
	if v, err := api.version(); err == nil {
		st.Core.Reachable = true
		st.Core.Version = v
		if cfg, err := api.configs(); err == nil {
			st.Core.MixedPort = cfg.MixedPort
			st.Core.TUN = cfg.Tun.Enable
			st.Core.TUNDevice = cfg.Tun.Device
			st.Core.AllowLan = cfg.AllowLan
		}
	}

	if cur, err := sysproxy.Snapshot(); err == nil {
		st.SysProxy.Enable = cur.ProxyEnable
		st.SysProxy.Server = cur.ProxyServer
		if st.Core.MixedPort > 0 {
			st.SysProxy.Ours = sysproxy.IsOurs(cur, proxyAddrOf(st.Core.MixedPort))
		}
	}

	if store != nil {
		st.State.Dir = store.dir
		st.State.SysProxy = store.sysproxySnapshotInfo()
	}
	return st
}

func proxyAddrOf(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }

// applyProxy 把系统代理指向内核**当前**端口（不是 -mixed 里的旧值）。
func (h *handler) applyProxy() error {
	port := opt.mixed
	if cfg, err := h.core().configs(); err == nil && cfg.MixedPort > 0 {
		port = cfg.MixedPort
	}
	if err := sysproxy.Apply(proxyAddrOf(port)); err != nil {
		return err
	}
	h.mu.Lock()
	h.appliedProxy = proxyAddrOf(port)
	h.mu.Unlock()
	log.Printf("系统代理已指向 %s（IPC 请求）", proxyAddrOf(port))
	return nil
}

// restoreProxyErr 是 restoreProxyGuarded 的带错版本，供 IPC 返回失败原因。
func (h *handler) restoreProxyErr() error { return h.restoreProxyGuarded() }

// restartCore 手动重启内核子进程（崩溃自愈之外的手工干预）。
// 老的 watch 协程会因为"cmd 已经被换掉"而安静退出，不会诱发双重启动。
func (h *handler) restartCore() error {
	h.mu.Lock()
	if h.stopped {
		h.mu.Unlock()
		return fmt.Errorf("服务正在停止")
	}
	old := h.cmd
	h.cmd = nil
	h.mu.Unlock()

	if old != nil && old.Process != nil {
		_ = old.Process.Kill()
		_, _ = old.Process.Wait()
	}
	time.Sleep(300 * time.Millisecond)

	h.mu.Lock()
	err := h.startCoreLocked()
	port := 0
	if err == nil {
		port = h.waitCorePortLocked(10 * time.Second)
	}
	h.mu.Unlock()
	if err != nil {
		return err
	}
	log.Printf("内核已重启（IPC 请求），真实端口=%d", port)
	return nil
}

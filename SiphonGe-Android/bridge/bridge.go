//go:build android

// Package bridge 是 gomobile bind 的入口，只暴露 Kotlin 需要的最小面。
//
// 现状（雏形）：
//   - Init / AttachFD 已接到内核真实接入点（netx.SetProtect、netx.SetDNSServer、tun.AttachFD）；
//   - Start 还缺一段"装配"，因为 cmd/siphonge-core/main.go 至今是一个 600 行的 main()，
//     没有可复用的 Run 入口。这一步没做之前 Start 必须显式失败，不能假装成功。
package bridge

import (
	"errors"
	"sync"

	"github.com/HagimeLab/SiphonGe/internal/netx"
	"github.com/HagimeLab/SiphonGe/internal/tun"
)

// Protector 由 Kotlin 侧实现，内部转 VpnService.protect(fd)。
type Protector interface {
	Protect(fd int) bool
}

var (
	mu       sync.Mutex
	protect  Protector
	dnsAddr  string
	lastErr  string
	attached bool
)

// ErrEntryMissing 表示内核还没有可复用的 Run 入口。
var ErrEntryMissing = errors.New(
	"内核尚未抽出 Run 入口：需要把 cmd/siphonge-core/main.go 的装配逻辑搬到 internal/core.Run",
)

// Version 供 UI 显示桥接层版本。
func Version() string { return "0.1.0-bridge" }

// Init 注册 fd 保护回调与上游 DNS。可重复调用（换网后 DNS 会变）。
func Init(p Protector, dnsUpstream string) {
	mu.Lock()
	defer mu.Unlock()
	protect = p
	dnsAddr = dnsUpstream
	if p != nil {
		netx.SetProtect(func(fd int) bool { return p.Protect(fd) })
	}
	if dnsUpstream != "" {
		netx.SetDNSServer(dnsUpstream)
	}
	lastErr = ""
}

// AttachFD 把一个已经 detach 的 TUN fd 交给内核。
// 内核已经在跑时用它做热替换；内核没跑时返回错误。
func AttachFD(fd int) error {
	mu.Lock()
	defer mu.Unlock()
	if err := tun.AttachFD(fd); err != nil {
		lastErr = err.Error()
		return err
	}
	attached = true
	lastErr = ""
	return nil
}

// Start 启动内核。cfgPath 指向应用私有目录里的 config.yaml。
func Start(cfgPath string, fd int) error {
	mu.Lock()
	defer mu.Unlock()
	lastErr = ErrEntryMissing.Error()
	return ErrEntryMissing
}

// ReplaceFD 换网后替换数据面 fd（不清连接）。
// 真正的方法是 (*tun.Tun).ReplaceFD，需要一个活的 Tun 实例；
// 该实例只有 Run 入口持有，所以这里同样要等装配层落地。
func ReplaceFD(fd int) error {
	mu.Lock()
	defer mu.Unlock()
	lastErr = ErrEntryMissing.Error()
	return ErrEntryMissing
}

// ResetNetwork 清连接并重绑数据面（网络类型切换时用）。
func ResetNetwork() error {
	mu.Lock()
	defer mu.Unlock()
	lastErr = ErrEntryMissing.Error()
	return ErrEntryMissing
}

// Stop 关闭内核。
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	attached = false
}

// LastError 最近一次失败原因，UI 轮询显示。
func LastError() string {
	mu.Lock()
	defer mu.Unlock()
	return lastErr
}

// UpstreamDNS 回显当前上游 DNS，便于排查。
func UpstreamDNS() string {
	mu.Lock()
	defer mu.Unlock()
	return dnsAddr
}

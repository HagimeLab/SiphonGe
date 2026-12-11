//go:build android

// Android 的 TUN 落地层：fd 由 VpnService.establish() 拿到，Go 侧不做任何
// 建网卡/配路由/设 DNS —— 那些都由 Kotlin 的 VpnService.Builder 完成。
//
// 这一层只做三件事：
//  1. 接收 VpnService 注入的 fd（AttachFD）
//  2. 把它包成 device（tun_fd.go）
//  3. 起 gVisor netstack（tun_stack.go，与 Windows 共用）
package tun

import (
	"errors"
	"sync"
)

var (
	fdMu    sync.Mutex
	tunFD   = -1
	fdOwner bool // 是否已把 fd 交给 Start（交给后就归 Tun 关）
)

// AttachFD 由移动端桥接层在 VpnService.establish() 之后调用。
// fd 的所有权在 Start 成功后转移给 Tun（Close 会关掉它）。
func AttachFD(fd int) error {
	if fd < 0 {
		return errors.New("TUN fd 非法")
	}
	fdMu.Lock()
	defer fdMu.Unlock()
	tunFD = fd
	fdOwner = false
	return nil
}

func takeFD() int {
	fdMu.Lock()
	defer fdMu.Unlock()
	fd := tunFD
	if fd >= 0 {
		fdOwner = true
	}
	return fd
}

// Check 做启动前自检。Android 上唯一的前提是"已经有 VpnService 给的 fd"。
func Check(Config) []string {
	fdMu.Lock()
	ok := tunFD >= 0
	fdMu.Unlock()
	if !ok {
		return []string{"Android 上 TUN 需要先由 VpnService.establish() 取得 fd，并调用 tun.AttachFD(fd)"}
	}
	return nil
}

// Start 用已注入的 fd 起 TUN。没有 fd 就明确报错，不静默退化成"假分流"。
func Start(cfg Config, h Handler) (*Tun, error) {
	fd := takeFD()
	if fd < 0 {
		return nil, errors.New("TUN 需要 VpnService 注入 fd（tun.AttachFD）")
	}
	dev, err := newFDDevice(fd)
	if err != nil {
		return nil, err
	}
	t := newTun(cfg, h, dev)
	if err := t.startNetstack(); err != nil {
		t.Close()
		return nil, err
	}
	cfg.Logf("[TUN] 已接管（android fd=%d addr=%s/%d mtu=%d）", fd, cfg.Addr, cfg.PrefixLen, cfg.MTU)
	return t, nil
}

// Close 拆除：关栈 → 关 fd。Android 侧没有路由要删，VpnService 断开会由系统回收。
func (t *Tun) Close() error {
	var err error
	t.once.Do(func() {
		t.closing.Store(true)
		close(t.done)
		// NAT 会话先关：读循环还在往设备写包，fd 关掉之后再写会打一堆错误。
		if t.nat != nil {
			t.nat.close()
		}
		if t.st != nil {
			t.st.Close()
			t.st = nil
		}
		t.devMu.Lock()
		dev := t.dev
		t.dev = nil
		t.devMu.Unlock()
		if dev != nil {
			err = dev.Close()
		}
	})
	return err
}

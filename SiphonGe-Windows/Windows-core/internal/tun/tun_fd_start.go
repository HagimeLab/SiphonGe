//go:build !windows

package tun

// TUN 的唯一入口：外部交进来一条 fd。
//
// 平台中立的分界就画在这里——建网卡、配地址、写路由、设 DNS、监听网络切换、
// 换网时重新 establish，全部是平台层（Windows 壳 / VpnService / systemd-networkd）
// 的事；内核只做一件事：把这条 fd 上的裸 IP 包灌进 netstack，再把回包写回去。
//
// 这条约定同时解决了两件事：
//  1. 内核里不再有任何操作系统 API，三平台共用同一份数据面代码；
//  2. 换网热替换（ReplaceFD）对所有平台语义一致——换 fd 不拆栈。

import (
	"errors"
	"sync"
)

// ExternalFD 恒为 true：任何平台都只能通过外部 fd 接入 TUN，
// 因此 PUT /tun/fd 在所有平台都可用（不是 Android 专属能力）。
const ExternalFD = true

var (
	fdMu  sync.Mutex
	tunFD = -1
)

// AttachFD 由平台层在拿到 TUN fd 之后调用。
// fd 的所有权在 Start 成功后转移给 Tun（Close 会关掉它）。
func AttachFD(fd int) error {
	if fd < 0 {
		return errors.New("TUN fd 非法")
	}
	fdMu.Lock()
	defer fdMu.Unlock()
	tunFD = fd
	return nil
}

// takeFD 取走已注入的 fd（取走后由 Tun 负责关闭）。
func takeFD() int {
	fdMu.Lock()
	defer fdMu.Unlock()
	fd := tunFD
	tunFD = -1
	return fd
}

// Check 做启动前自检：唯一的前提是"已经有人把 fd 交进来了"。
func Check(Config) []string {
	fdMu.Lock()
	ok := tunFD >= 0
	fdMu.Unlock()
	if !ok {
		return []string{"TUN 需要平台层先创建虚拟网卡并把 fd 交进来（tun.AttachFD 或 PUT /tun/fd）"}
	}
	return nil
}

// Start 用已注入的 fd 起 TUN。没有 fd 就明确报错，不静默退化成"假分流"。
func Start(cfg Config, h Handler) (*Tun, error) {
	fd := takeFD()
	if fd < 0 {
		return nil, errors.New("TUN 需要平台层注入 fd（tun.AttachFD）")
	}
	dev, err := newFDDevice(fd)
	if err != nil {
		return nil, err
	}
	t := newTun(cfg, h, dev)
	if err := t.startNetstack(); err != nil {
		_ = t.Close()
		return nil, err
	}
	cfg.Logf("[TUN] 已接管（fd=%d addr=%s/%d mtu=%d）", fd, cfg.Addr, cfg.PrefixLen, cfg.MTU)
	return t, nil
}

// Close 拆除：关 NAT 表 → 关栈 → 关 fd → 等所有循环退出。
// 没有路由要删：路由归平台层，内核从来不碰系统路由表。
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
		t.wg.Wait()
	})
	return err
}

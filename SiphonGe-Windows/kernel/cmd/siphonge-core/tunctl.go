package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"

	"github.com/HagimeLab/SiphonGe/internal/router"
	"github.com/HagimeLab/SiphonGe/internal/track"
	"github.com/HagimeLab/SiphonGe/internal/tun"
)

// dnsFlusher 是换网清理所需的 DNS 能力（dnsx.Engine 满足）。
type dnsFlusher interface {
	FlushCache() int
}

// tunCtl 是 TUN 的运行期开关。
// 之前 TUN 只能在进程启动时由 -tun 决定，切换意味着重启内核：连接全断、系统代理闪一下。
// 现在 PATCH /configs {"tun":{"enable":true|false}} 就能起停，状态集中在这一个 mutex 里，
// 保证两件必须成立的事：
//  1. 同一时刻最多一个 TUN 实例（两个 TUN 抢路由 = 整机断网）；
//  2. 停的时候路由一定删干净（tun.Close 里是"先立 closing 再删路由"的顺序）。
type tunCtl struct {
	mu  sync.Mutex
	cfg tun.Config
	r   *router.Router
	tm  *trafficSrc
	cur *tun.Tun

	// dns 非空时换网后顺手清一次本地解析缓存（换网后 CDN 就近结果会变）。
	dns dnsFlusher

	// statePath 非空时把开关状态落盘：内核崩溃由守护进程重建后还能回到用户想要的状态。
	// 只有显式传了 -tun-state 才启用，手工跑 siphonge-core 不会因为历史状态突然接管全网。
	statePath string
}

// SetTUNEnable 起或停 TUN。幂等：重复开/重复关都返回 nil。
func (c *tunCtl) SetTUNEnable(on bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if on == (c.cur != nil) {
		return nil
	}
	if !on {
		err := c.cur.Close() // 可以重复调用；返回的是设备关闭错误，路由已经删干净
		c.cur = nil
		c.tm.tun.Store(nil)
		c.save(false)
		if err != nil {
			return fmt.Errorf("TUN 已停止，但设备关闭报错: %w", err)
		}
		return nil
	}

	tu, err := tun.Start(c.cfg, &router.TUNBridge{R: c.r})
	if err != nil {
		return err
	}
	c.cur = tu
	c.tm.tun.Store(tu) // /traffic 与 /connections 从这里取 TUN 侧的计数
	c.save(true)
	return nil
}

func (c *tunCtl) TUNEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur != nil
}

func (c *tunCtl) TUNDevice() string { return c.cfg.Name }

// ReplaceTunFD 把 TUN 设备换成新 fd（Android VpnService 换网后重新 establish）。
//
// 只换"包进出的口子"，栈、规则、fake-ip 表、并发计数全部保留，所以在跑的长连接
// 不会因为换网被拆掉；但出站 socket（QUIC/H2 连接池、WireGuard bind）绑的是旧网络
// 路径，换网后它们已经死了，留着只会让应用傻等超时，所以这里主动断一遍让上层重拨。
// ReplaceTunFD 把 TUN 设备换成新 fd（Android VpnService 换网后重新 establish）。
//
// 只换"包进出的口子"，栈、规则、fake-ip 表、并发计数全部保留，所以在跑的长连接
// 不会因为换网被拆掉。reset 为真时额外断开在途连接：出站 socket（QUIC/H2 连接池、
// WireGuard bind）绑的是旧网络路径，换网后它们已经死了，留着只会让应用傻等超时。
// 同网重建 fd（改 MTU / per-app 名单）传 false，连接可以无缝活过这次替换。
func (c *tunCtl) ReplaceTunFD(fd int, reset bool) error {
	if !tun.ExternalFD {
		return errors.New("当前平台的 TUN 不是外部注入的 fd，无法热替换")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur == nil {
		return errors.New("TUN 未运行")
	}
	if err := c.cur.ReplaceFD(fd); err != nil {
		return err
	}
	if reset {
		c.resetNetworkLocked()
	}
	return nil
}

// resetNetworkLocked 是换网处置的公共实现（调用方已持锁）：
// 断开在途连接 → 清出站持久连接 → 清 DNS 缓存。返回断开条数与重置出站数。
func (c *tunCtl) resetNetworkLocked() (closed, reset int) {
	if n := track.Default().CloseAll(); n > 0 {
		log.Printf("[TUN] 换网：已断开 %d 条挂在旧网络上的连接，等待应用重拨", n)
		closed = n
	}
	// 出站持有的持久连接不看 tracker：hy2/tuic 的 QUIC 会话、VMess 的 MUX 流池、
	// WireGuard 的隧道与 bind 都得各自清掉，否则换网后仍在旧路径上僵着。
	if n := c.r.ResetNetwork(); n > 0 {
		log.Printf("[TUN] 换网：已重置 %d 个带持久连接的出站", n)
		reset = n
	}
	// 本地 DNS 缓存里还留着上一张网的运营商 CDN 解析结果，一并清掉。
	if c.dns != nil {
		c.dns.FlushCache()
	}
	return closed, reset
}

// ResetNetwork 供控制面 POST /network/reset：不换 fd（非 TUN 模式、或同 fd 换网）
// 也想让出站回到新网络时用。
func (c *tunCtl) ResetNetwork() (closed, reset int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.resetNetworkLocked()
}

// TunFDGen 返回当前设备代；TUN 未运行时为 0。
func (c *tunCtl) TunFDGen() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur == nil {
		return 0
	}
	return c.cur.DeviceGen()
}

// FlushFakeIP 清空当前 TUN 的 fake-ip 映射。
// TUN 没跑 / 没开 fake-ip 都返回错误：池跟 Tun 实例同生共死，重开就是新表，
// 这两种情况返回"清成功 0 条"会让面板显示假成功。
func (c *tunCtl) FlushFakeIP() (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur == nil {
		return 0, errors.New("TUN 未运行")
	}
	if !c.cur.FakeIPEnabled() {
		return 0, errors.New("fake-ip 未启用")
	}
	return c.cur.FlushFakeIP(), nil
}

// Close 供进程退出时兜底：把还在跑的 TUN 拆掉，别留指向死网卡的 /1 路由。
func (c *tunCtl) Close() {
	_ = c.SetTUNEnable(false)
}

// restore 在启动时按落盘状态恢复。只有 statePath 有值时才生效。
func (c *tunCtl) restore() (bool, error) {
	if c.statePath == "" {
		return false, nil
	}
	b, err := os.ReadFile(c.statePath)
	if err != nil {
		return false, nil // 没有状态文件属正常（首次运行）
	}
	var st struct {
		Enable bool `json:"enable"`
	}
	if err := json.Unmarshal(b, &st); err != nil || !st.Enable {
		return false, nil
	}
	if err := c.SetTUNEnable(true); err != nil {
		return true, fmt.Errorf("按上次状态恢复 TUN 失败: %w", err)
	}
	return true, nil
}

func (c *tunCtl) save(on bool) {
	if c.statePath == "" {
		return
	}
	b, _ := json.Marshal(map[string]bool{"enable": on})
	if err := os.MkdirAll(filepath.Dir(c.statePath), 0o755); err != nil {
		return
	}
	// 先写临时文件再改名：服务被强杀时不会留下半截 JSON 导致下次解析失败。
	tmp := c.statePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, c.statePath)
}

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/HagimeLab/SiphonGe/internal/router"
	"github.com/HagimeLab/SiphonGe/internal/tun"
)

// tunCtl 是 TUN 的运行期开关。
//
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

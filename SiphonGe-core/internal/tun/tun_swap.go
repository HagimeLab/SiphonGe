// 设备热替换：Android 换网（Wi-Fi ↔ 蜂窝）时 VpnService 会重新 establish()，
// 我们拿到一条新 fd，但 netstack 里在跑的长连接、规则、fake-ip 表都不该跟着重建。
//
// 语义约定：
//   - 换的只是"包进出的口子"，栈（t.st/t.ep）、Handler、并发名额、fake-ip 全部保留；
//   - 新设备构造失败时旧设备继续跑，返回错误让上层决定（壳可以重试 establish）；
//   - 换成功后先关旧设备、等它的读循环真正退出，再起新循环：新旧两代不会同时
//     往同一个 channel.Endpoint 注入（否则旧 fd 缓冲里的残余包会混进新连接）。
//
// 不会死锁的依据：readLoop 只读它自己的局部 dev 和原子 devGen，从不碰 devMu，
// 所以持 devMu 等 <-exited 是安全的；tun_fd 的 fd 已设非阻塞，dev.Close() 能立刻
// 唤醒阻塞中的 Read（netpoller）。
package tun

import (
	"errors"
)

// DeviceGen 返回当前设备代。壳层做幂等判断（同一个 fd 被重复上报）时可以用。
func (t *Tun) DeviceGen() uint64 { return t.devGen.Load() }

// swapDevice 用 d 替换当前设备。d 的所有权转移给 Tun（Close 会关它）。
func (t *Tun) swapDevice(d device) error {
	if d == nil {
		return errors.New("TUN 设备为空")
	}
	t.devMu.Lock()
	defer t.devMu.Unlock()
	select {
	case <-t.done:
		_ = d.Close()
		return errors.New("TUN 已关闭")
	default:
	}

	old := t.dev
	oldDone := t.readDone
	// 先换指针：换的瞬间写循环已经写新设备，旧设备上的在途写最多报一次错。
	t.dev, t.readDone = d, nil
	gen := t.devGen.Add(1)

	if old != nil {
		_ = old.Close()
	}
	// 等上一代读循环真的退出再起新的：旧 fd 里可能还有包，不能和新循环交错注入。
	if oldDone != nil {
		<-oldDone
	}
	t.readDone = t.startReadLoop(d, gen)
	t.cfg.Logf("[TUN] 设备已热替换（gen=%d）", gen)
	return nil
}

// ReplaceFD 用新的 TUN fd 替换当前设备（Android VpnService 重新 establish 后用）。
// 构造失败时旧设备保持工作。
func (t *Tun) ReplaceFD(fd int) error {
	d, err := newFDDevice(fd)
	if err != nil {
		return err
	}
	return t.swapDevice(d)
}

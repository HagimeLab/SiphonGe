// fd 型 TUN 设备：把"一个已经打开的字符/套接字 fd"包成 device 接口。
//
// 这是 Android(VpnService)、以及任何"系统把裸 IP 包 fd 交给你"的平台共用的适配器。
// 语义与 WinTun 的批量 API 不同，关键两条：
//   - 读：一次 read() 只返回一个 IP 包（fd 的 datagram 语义），所以 buf 切片只填第 1 个，
//     回归 n=1；缓冲区必须 >= MTU，否则超长包被内核截断（表现为"大包必丢"）。
//   - 写：一次 write() 必须正好一个包，系统不接受粘包。上层的回包循环本来就是
//     一包一次 Write，所以这里逐个写、返回成功包数。
//
// 不使用 build tag：Windows 上也能用（单测里用 os.Pipe 造一个假 fd 跑通语义）。
package tun

import (
	"errors"
	"os"
)

type fdDevice struct {
	f *os.File
}

func newFDDevice(fd int) (*fdDevice, error) {
	if fd < 0 {
		return nil, errors.New("TUN fd 非法")
	}
	// 关键：先把 fd 设成非阻塞，再包成 os.File。
	//
	// Go 的 os.NewFile 只对"已经非阻塞"的 fd 接入 runtime netpoller；阻塞 fd 会退化成
	// "占一个 OS 线程死等"，而 Close() 也打不断正在阻塞的 Read（VpnService 停掉 VPN
	// 后这个读协程会永远卡住，退出时泄漏）。Android 文档对默认模式的说法前后不一致
	// （.NET 封装文档写的是"默认非阻塞"），所以这里无条件设一次：已经是非阻塞就无副作用。
	_ = setNonblock(fd)
	f := os.NewFile(uintptr(fd), "tun-fd")
	if f == nil {
		return nil, errors.New("TUN fd 包装失败")
	}
	return &fdDevice{f: f}, nil
}

// Read 读一个包。返回 n=1 表示 bufs[0] 里有 sizes[0] 字节。
func (d *fdDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 {
		return 0, errors.New("TUN 读缓冲为空")
	}
	buf := bufs[0]
	if offset > 0 {
		if offset > len(buf) {
			return 0, errors.New("TUN 读偏移越界")
		}
		buf = buf[offset:]
	}
	n, err := d.f.Read(buf)
	if n > 0 {
		sizes[0] = n
		return 1, nil
	}
	if err == nil {
		return 0, nil
	}
	return 0, err
}

// Write 逐包写入；任何一包失败就返回错误（上层据此退出回包循环）。
func (d *fdDevice) Write(bufs [][]byte, offset int) (int, error) {
	cnt := 0
	for _, b := range bufs {
		if offset > 0 {
			if offset > len(b) {
				break
			}
			b = b[offset:]
		}
		if len(b) == 0 {
			continue
		}
		if _, err := d.f.Write(b); err != nil {
			return cnt, err
		}
		cnt++
	}
	return cnt, nil
}

func (d *fdDevice) Close() error { return d.f.Close() }

// Package netx 提供转发热路径所需的缓冲区池与双向拷贝。
package netx

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	Size4K  = 4 << 10
	Size16K = 16 << 10
	Size64K = 64 << 10
)

var (
	pool4k  = sync.Pool{New: func() any { b := make([]byte, Size4K); return &b }}
	pool16k = sync.Pool{New: func() any { b := make([]byte, Size16K); return &b }}
	pool64k = sync.Pool{New: func() any { b := make([]byte, Size64K); return &b }}

	bufsInUse atomic.Int64
)

// Get 从池中取一块不小于 n 的缓冲区。
func Get(n int) *[]byte {
	bufsInUse.Add(1)
	switch {
	case n <= Size4K:
		return pool4k.Get().(*[]byte)
	case n <= Size16K:
		return pool16k.Get().(*[]byte)
	default:
		return pool64k.Get().(*[]byte)
	}
}

// Put 归还缓冲区。
func Put(b *[]byte) {
	if b == nil {
		return
	}
	bufsInUse.Add(-1)
	switch cap(*b) {
	case Size4K:
		pool4k.Put(b)
	case Size16K:
		pool16k.Put(b)
	default:
		pool64k.Put(b)
	}
}

// BuffersInUse 返回当前被借出的缓冲区数量，用于内存诊断。
func BuffersInUse() int64 { return bufsInUse.Load() }

type closeWriter interface{ CloseWrite() error }

// Copy 单向拷贝并返回字节数。使用池化缓冲区，避免每次连接分配。
func Copy(dst io.Writer, src io.Reader) (int64, error) {
	bp := Get(Size16K)
	defer Put(bp)
	buf := *bp
	var written int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return written, werr
			}
			written += int64(n)
		}
		if rerr != nil {
			if rerr == io.EOF {
				return written, nil
			}
			return written, rerr
		}
	}
}

// 半关闭后的收尾宽限期。
//
// 一个方向结束后我们只 ClosWrite 对端，等对端把尾巴吐完再退出；但代理里
// 大量对端是 keep-alive 的 HTTP 服务，收到 FIN 也不会马上关，结果是客户端
// 早走了、服务端这两个 goroutine 还挂着（Windows 上表现为 CloseWait 不消失，
// 连接计数和出站引用一起泄漏）。所以宽限期一到就强制拆掉整条隧道。
var Grace = 15 * time.Second

// Bidirectional 双向转发，任一方向结束后半关闭对端；两个方向都结束，
// 或宽限期到，才返回。
//
// 约定：a 是客户端侧（入站连接 / TUN 端点），b 是远端侧（出站连接）。
// up = a → b（客户端发出去的字节），down = b → a（客户端收到的字节）。
//
// 注意 Copy 的签名是 (dst, src)：Copy(a, b) 是 b → a，也就是**下行**。
// 早先把 Copy(a, b) 标成上行，两个返回值整体反了 —— 面板上"上行"其实是下载量。
func Bidirectional(a, b net.Conn) (up, down int64) {
	type res struct {
		n   int64
		err error
		dir int
	}
	ch := make(chan res, 2)
	go func() {
		n, err := Copy(a, b) // b → a：下行
		if cw, ok := a.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		ch <- res{n, err, 1}
	}()
	go func() {
		n, err := Copy(b, a) // a → b：上行
		if cw, ok := b.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		ch <- res{n, err, 0}
	}()

	var watchdog *time.Timer
	for i := 0; i < 2; i++ {
		r := <-ch
		if r.dir == 0 {
			up = r.n
		} else {
			down = r.n
		}
		if i == 0 && Grace > 0 {
			watchdog = time.AfterFunc(Grace, func() {
				_ = a.Close()
				_ = b.Close()
			})
		}
	}
	if watchdog != nil {
		watchdog.Stop()
	}
	return
}

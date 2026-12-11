package main

import (
	"fmt"
	"hash/crc32"
	"log"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/router"
)

// watcher 盯着配置文件，内容变了就热重载。
//
// 为什么不是"只看 mtime + size"：
//   - 用 Copy-Item / robocopy 覆盖时时间戳会被一起复制，mtime 完全不变；
//     订阅工具也可能把 mtime 写回旧值。
//   - 所以这里读内容算 CRC32 比对。500KB 的订阅 PageCache 命中时一次约 0.1ms，
//     两秒一次可以忽略，换来的是"改了必定重载"。
//
// 为什么不是 ReadDirectoryChangesW / fsnotify：订阅更新普遍是"写临时文件再
// 改名覆盖"，改名会让被监听的句柄失效，还得自己 re-arm；轮询没这问题，也不用
// 为 Windows 引一个带 CGO 的依赖。
//
// 监听目标固定为 -f 指定的文件：API 用 path 参数重载别的文件属于一次性操作，
// 不改变监听对象，否则一次试验就会让后续订阅更新全部失联。
type watcher struct {
	path     string
	r        *router.Router
	interval time.Duration

	// onReload 在每次成功重载后回调（用于重建 dns: 引擎——它不在路由快照里）。
	onReload func(*config.Config)

	mu     sync.Mutex
	sum    uint32
	size   int64
	inited bool

	failStreak int
}

func newWatcher(path string, r *router.Router) *watcher {
	return &watcher{path: path, r: r, interval: 2 * time.Second}
}

type fingerprint struct {
	size int64
	sum  uint32
}

func finger(path string) (fingerprint, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return fingerprint{}, err
	}
	return fingerprint{size: int64(len(b)), sum: crc32.ChecksumIEEE(b)}, nil
}

func (w *watcher) current() string { return w.path }

// run 阻塞运行直到进程退出。
func (w *watcher) run() {
	fp, err := finger(w.path)
	if err != nil {
		log.Printf("[热重载] 首次读取 %s 失败: %v（仍会继续尝试）", w.path, err)
	}
	w.remember(fp)

	t := time.NewTicker(w.interval)
	defer t.Stop()
	for range t.C {
		cur, err := finger(w.path)
		if err != nil {
			continue // 文件正被替换/删除，下一拍再看
		}
		if w.same(cur) {
			continue
		}
		// 内容在变，等半拍确认写完，避免解析到半截内容。
		time.Sleep(w.interval / 2)
		again, err := finger(w.path)
		if err != nil || again != cur {
			if err == nil {
				w.remember(again)
			}
			continue
		}
		w.remember(again)
		if err := w.reload(w.path, false); err != nil {
			log.Printf("[热重载] 失败，继续使用旧配置: %v", err)
		}
	}
}

func (w *watcher) same(f fingerprint) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.inited && w.sum == f.sum && w.size == f.size
}

func (w *watcher) remember(f fingerprint) {
	w.mu.Lock()
	w.sum, w.size, w.inited = f.sum, f.size, true
	w.mu.Unlock()
}

// reload 读盘 → 编译 → 原子切换。任何一步失败都不影响正在跑的配置。
func (w *watcher) reload(path string, force bool) error {
	t0 := time.Now()
	cfg, err := w.r.ReloadFromFile(path, force)
	if err != nil {
		w.failStreak++
		if w.failStreak <= 3 || w.failStreak%10 == 0 {
			return err
		}
		return fmt.Errorf("%v（连续第 %d 次）", err, w.failStreak)
	}
	if w.failStreak > 0 {
		log.Printf("[热重载] 已从连续 %d 次失败中恢复", w.failStreak)
		w.failStreak = 0
	}
	log.Printf("[热重载] 完成：%d ms，节点 %d，规则 %d，在途旧快照 %d",
		time.Since(t0).Milliseconds(), len(cfg.Proxies), len(cfg.Rules), w.r.Retained())
	for _, warn := range cfg.Stats.Warnings {
		log.Printf("  [告警] %s", warn)
	}

	// DNS 引擎不在路由快照里，必须显式通知重建（dns: 段改了要立刻生效）。
	if w.onReload != nil {
		w.onReload(cfg)
	}

	// 重载刚结束时旧快照可能还被在途连接占着，此时回收不到；等几秒让它们收尾，
	// 再主动还一次内存给系统。否则每次换配置堆水位都会踩着上一次的峰值往上爬
	// （22MB → 36MB → …），而 Go 的归还是异步的，用户看到的就是"越用越占"。
	go func() {
		time.Sleep(3 * time.Second)
		if w.r.Retained() == 0 {
			debug.FreeOSMemory()
		}
	}()
	return nil
}

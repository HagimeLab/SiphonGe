// Package logbuf 把内核的日志接成"可回看 + 可订阅"的环形缓冲，供 /logs 接口使用。
//
// SiphonGe 现在全部用标准库 log 打印，没有级别，所以这里按关键字做保守分级：
// 命中"失败/错误/error/fatal/panic"算 error，命中"警告/warn"算 warning，其余算 info。
// 这是为了让面板能过滤，不是语义保证 —— 真要精确分级得改所有调用点。
package logbuf

import (
	"strings"
	"sync"
	"time"
)

// 级别从低到高；levelRank 用于"至少这个级别"的过滤。
const (
	LevelDebug   = "debug"
	LevelInfo    = "info"
	LevelWarning = "warning"
	LevelError   = "error"
)

var levelRank = map[string]int{
	LevelDebug:   0,
	LevelInfo:    1,
	LevelWarning: 2,
	LevelError:   3,
}

// Entry 是一条日志。
type Entry struct {
	Level   string    `json:"type"`
	Payload string    `json:"payload"`
	Time    time.Time `json:"time"`
}

// Buffer 是环形缓冲 + 订阅者列表。
type Buffer struct {
	mu   sync.Mutex
	ring []Entry
	size int
	next int // 下一个写入位置
	full bool

	subs   map[int]chan Entry
	nextID int
}

func New(size int) *Buffer {
	if size <= 0 {
		size = 2000
	}
	return &Buffer{ring: make([]Entry, size), size: size, subs: make(map[int]chan Entry)}
}

var def = New(2000)

// Default 返回进程级缓冲：main 里把 log 输出接到它上面。
func Default() *Buffer { return def }

// Write 实现 io.Writer：按行切分（log 包每次 Write 一条完整行）。
func (b *Buffer) Write(p []byte) (int, error) {
	line := strings.TrimRight(string(p), "\r\n")
	if line != "" {
		b.push(Entry{Level: Classify(line), Payload: line, Time: time.Now()})
	}
	return len(p), nil
}

func (b *Buffer) push(e Entry) {
	b.mu.Lock()
	b.ring[b.next] = e
	b.next = (b.next + 1) % b.size
	if b.next == 0 {
		b.full = true
	}
	subs := make([]chan Entry, 0, len(b.subs))
	for _, ch := range b.subs {
		subs = append(subs, ch)
	}
	b.mu.Unlock()

	for _, ch := range subs {
		// 订阅者跟不上就丢这一条：日志不能反压到转发热路径。
		select {
		case ch <- e:
		default:
		}
	}
}

// Snapshot 返回缓冲里的日志（时间升序）。
func (b *Buffer) Snapshot() []Entry {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.full && b.next == 0 {
		return nil
	}
	out := make([]Entry, 0, b.size)
	if b.full {
		out = append(out, b.ring[b.next:]...)
		out = append(out, b.ring[:b.next]...)
	} else {
		out = append(out, b.ring[:b.next]...)
	}
	return out
}

// Subscribe 订阅后续日志。缓冲 256 条，跟不上就丢（见 push）。
func (b *Buffer) Subscribe() (int, <-chan Entry) {
	b.mu.Lock()
	b.nextID++
	id := b.nextID
	ch := make(chan Entry, 256)
	b.subs[id] = ch
	b.mu.Unlock()
	return id, ch
}

func (b *Buffer) Unsubscribe(id int) {
	b.mu.Lock()
	if ch, ok := b.subs[id]; ok {
		delete(b.subs, id)
		close(ch)
	}
	b.mu.Unlock()
}

// Classify 按关键字给一行日志定级。
func Classify(line string) string {
	l := strings.ToLower(line)
	switch {
	case strings.Contains(l, "fatal"), strings.Contains(l, "panic"),
		strings.Contains(l, "失败"), strings.Contains(l, "错误"),
		strings.Contains(l, "error"):
		return LevelError
	case strings.Contains(l, "warn"), strings.Contains(l, "警告"):
		return LevelWarning
	default:
		return LevelInfo
	}
}

// AtLeast 判断一条日志的级别是否不低于 want（未知 want 一律按 info 处理）。
func AtLeast(level, want string) bool {
	r, ok := levelRank[level]
	if !ok {
		r = levelRank[LevelInfo]
	}
	w, ok := levelRank[strings.ToLower(want)]
	if !ok {
		w = levelRank[LevelInfo]
	}
	return r >= w
}

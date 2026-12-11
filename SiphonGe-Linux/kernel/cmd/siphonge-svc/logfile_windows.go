//go:build windows

package main

import (
	"io"
	"log"
	"os"
	"path/filepath"
)

// setupLogging 让日志同时进控制台（有的话）和文件。
//
// 为什么需要：装成 SCM 服务跑的时候进程没有控制台，log.Printf 的输出直接丢掉，
// 服务起不来/内核反复崩这种问题就只能靠猜。日志固定写
// %ProgramData%\SiphonGe\siphonge-svc.log，超过 4 MB 就地截断重开（不滚动保留历史，够定位就行）。
func setupLogging(path string) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return
	}
	const maxSize = 4 << 20
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxSize {
		_ = os.Remove(path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	// 不能直接用 io.MultiWriter：SCM 模式下的 os.Stderr 是无效句柄，
	// 写它报错会让 MultiWriter 直接返回，文件那份**一条都写不进去**（踩过，日志 0 字节）。
	log.SetOutput(teeWriter{os.Stderr, f})
	log.SetFlags(log.LstdFlags)
}

// teeWriter 逐个写，谁也不许让谁短路。
type teeWriter []io.Writer

func (t teeWriter) Write(p []byte) (int, error) {
	for _, w := range t {
		_, _ = w.Write(p)
	}
	return len(p), nil
}

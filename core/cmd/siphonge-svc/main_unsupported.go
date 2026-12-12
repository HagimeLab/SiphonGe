//go:build !windows

// 这个包是 Windows 专用服务：SCM 生命周期、AF_UNIX IPC + NTFS DACL、
// HKCU 系统代理、Wintun 事务、Job Object 进程树，没有一样能在别的平台复用。
//
// 保留一个可编译的占位入口，是为了让 `go build ./...` / `go vet ./...` 在
// Linux、Darwin 上仍然能通过 —— 平台专用包不应该让整仓的跨平台编译失败，
// 但也不应该假装自己在别的平台上有功能。
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "siphonge-svc 是 Windows 专用服务，当前平台不支持")
	os.Exit(1)
}

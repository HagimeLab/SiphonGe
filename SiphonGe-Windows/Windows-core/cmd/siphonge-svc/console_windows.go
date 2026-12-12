//go:build windows

package main

import "syscall"

var (
	modkernel32            = syscall.NewLazyDLL("kernel32.dll")
	procSetConsoleOutputCP = modkernel32.NewProc("SetConsoleOutputCP")
	procSetConsoleCP       = modkernel32.NewProc("SetConsoleCP")
)

// utf8Console 把控制台输入/输出代码页切到 UTF-8。
//
// 只影响 -ctl 这类"人直接看"的输出：conhost 默认 936(GBK)，
// Go 写出去的是 UTF-8，不切代码页中文就是乱码。
func utf8Console() {
	_, _, _ = procSetConsoleOutputCP.Call(65001)
	_, _, _ = procSetConsoleCP.Call(65001)
}

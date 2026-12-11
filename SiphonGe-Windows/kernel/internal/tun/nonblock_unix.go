// 非阻塞 fd 的平台实现：Unix/Android 上真设，Windows 上 no-op。
//
// 为什么要设：Go 的 os.NewFile 只有在 fd 已是非阻塞时才会把它接入 runtime netpoller，
// 否则 Read/Write 会占住一个 OS 线程，且阻塞中的 Read 不会被 Close 打断。
// Android 的 VpnService 给的是 tun fd，真实行为不能靠文档假设，直接设一次最稳。

//go:build !windows

package tun

import "syscall"

// setNonblock 把 fd 设成非阻塞；失败（比如 fd 是普通字符设备但不支持）时返回错误，
// 调用方可以忽略——最差也就是退回阻塞模式。
func setNonblock(fd int) error {
	return syscall.SetNonblock(fd, true)
}

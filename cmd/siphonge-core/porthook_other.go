//go:build !windows

package main

// fixSystemProxy 在非 Windows 平台是空实现：系统代理不在这套机制里管。
func fixSystemProxy(oldAddr, newAddr string) {}

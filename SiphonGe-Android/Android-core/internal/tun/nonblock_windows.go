// Windows 侧没有"给任意 fd 设非阻塞"的概念（句柄语义不同），这里保持 no-op。

//go:build windows

package tun

func setNonblock(int) error { return nil }

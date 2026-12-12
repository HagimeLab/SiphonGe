//go:build windows

package main

import (
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
)

func writeFileForTest(path string) error {
	return os.WriteFile(path, []byte("placeholder"), 0o600)
}

// aclRecorder 是 hardenIPCFn 的测试替身：按顺序记录每次写入的 SID，
// 可让某个 SID 的写入必然失败（模拟 DACL 设置/回读失败）。
type aclRecorder struct {
	mu      sync.Mutex
	writes  []string
	failSID map[string]bool
	calls   int
}

func (r *aclRecorder) harden(dir, sock, sid string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if r.failSID[sid] {
		return errors.New("injected dacl failure")
	}
	r.writes = append(r.writes, sid)
	return nil
}

func (r *aclRecorder) last() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.writes) == 0 {
		return "<none>"
	}
	return r.writes[len(r.writes)-1]
}

func (r *aclRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.writes)
}

// withACLFake 把全局状态换成可观测替身，测试结束恢复。
func withACLFake(t *testing.T) *aclRecorder {
	t.Helper()
	oldDir, oldSock, oldFn := ipcDirPath, ipcSockPath, hardenIPCFn
	oldGen := atomic.LoadUint64(&sessionGen)
	oldSrv, oldHandler := ipcSrvRef, ipcHandler
	rec := &aclRecorder{failSID: map[string]bool{}}
	ipcDirPath = `C:\fake\ipc`
	ipcSockPath = `C:\fake\ipc\control.sock`
	hardenIPCFn = rec.harden
	ipcSrvRef, ipcHandler = nil, nil
	t.Cleanup(func() {
		ipcDirPath, ipcSockPath, hardenIPCFn = oldDir, oldSock, oldFn
		atomic.StoreUint64(&sessionGen, oldGen)
		ipcSrvRef, ipcHandler = oldSrv, oldHandler
	})
	return rec
}

// TestCommitSessionACLGeneration 覆盖 GPT 要求的确定性时序：
//  1. 正常写入；
//  2. 旧代次（A→B 之后 A 才写完）必须被丢弃；
//  3. A→B→C 中 A 最后返回，最终只能是 C；
//  4. 撤销授权写空 SID；
//  5. 写入失败返回错误，且不产生任何写入。
func TestCommitSessionACLGeneration(t *testing.T) {
	rec := withACLFake(t)

	const (
		sidA = "S-1-5-21-1-1-1-1001"
		sidB = "S-1-5-21-1-1-1-1002"
		sidC = "S-1-5-21-1-1-1-1003"
	)

	// 1) A 授权
	gA := bumpSessionGen()
	if err := commitSessionACL(gA, sidA); err != nil {
		t.Fatalf("A 授权失败: %v", err)
	}
	if rec.last() != sidA {
		t.Fatalf("期望最后写入 A，实际 %s", rec.last())
	}

	// 2) B 登录后，A 的旧任务才完成 → 必须被代次校验丢弃
	gB := bumpSessionGen()
	if err := commitSessionACL(gB, sidB); err != nil {
		t.Fatalf("B 授权失败: %v", err)
	}
	if err := commitSessionACL(gA, sidA); !errors.Is(err, errStaleSessionGen) {
		t.Fatalf("旧代次写入必须被拒绝，实际 err=%v", err)
	}
	if rec.last() != sidB {
		t.Fatalf("旧任务不得把 A 写回，最后应为 B，实际 %s", rec.last())
	}

	// 3) A→B→C，A 最后返回 → 仍只能是 C
	gC := bumpSessionGen()
	if err := commitSessionACL(gC, sidC); err != nil {
		t.Fatalf("C 授权失败: %v", err)
	}
	_ = commitSessionACL(gA, sidA)
	_ = commitSessionACL(gB, sidB)
	if rec.last() != sidC {
		t.Fatalf("最终必须只授权 C，实际 %s", rec.last())
	}

	// 4) 注销（无控制台用户）→ 收紧为 SYSTEM/Admins
	gEmpty := bumpSessionGen()
	if err := commitSessionACL(gEmpty, ""); err != nil {
		t.Fatalf("收紧写入失败: %v", err)
	}
	if rec.last() != "" {
		t.Fatalf("注销后必须写空 SID，实际 %q", rec.last())
	}

	// 5) DACL 写入失败：返回错误，且不记录为成功写入
	after := rec.count()
	rec.failSID[sidA] = true
	gFail := bumpSessionGen()
	if err := commitSessionACL(gFail, sidA); err == nil {
		t.Fatal("DACL 写入失败必须返回错误")
	}
	if rec.count() != after {
		t.Fatal("失败的写入不得计入成功写入")
	}
	if rec.last() != "" {
		t.Fatalf("失败后最后成功状态仍应是收紧态，实际 %q", rec.last())
	}
}

// TestACLGenerationMonotonic 确认每个 SESSIONCHANGE 都递增且单调。
func TestACLGenerationMonotonic(t *testing.T) {
	_ = withACLFake(t)
	prev := bumpSessionGen()
	for i := 0; i < 5; i++ {
		cur := bumpSessionGen()
		if cur != prev+1 {
			t.Fatalf("代次必须单调 +1：prev=%d cur=%d", prev, cur)
		}
		prev = cur
	}
}

// TestCloseIPCForUsersRemovesSocketPath 验证"收紧失败 → 关闭 IPC"确实删掉了
// 套接字路径，并且 ipcListenerAlive 立刻变成 false（不再对外服务）。
// 用真实临时目录 + 普通文件代替 unix socket（Windows 上没有 AF_UNIX 的 python，
// 但 Go 可以 listen；这里只验证删除与状态位，不建立真实监听）。
func TestCloseIPCForUsersState(t *testing.T) {
	_ = withACLFake(t)
	dir := t.TempDir()
	sock := dir + `\control.sock`
	if err := writeFileForTest(sock); err != nil {
		t.Fatalf("准备套接字占位文件失败: %v", err)
	}
	ipcSockPath = sock
	if ipcListenerAlive() {
		t.Fatal("测试前置：ipcSrvRef 必须为 nil")
	}
	closeIPCForUsers("单测注入")
	if fileExists(sock) {
		t.Fatal("关闭后套接字文件必须被删除")
	}
	if ipcListenerAlive() {
		t.Fatal("关闭后不得报告监听存活")
	}
}

//go:build windows

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// sidForSessionTest 优先用活动控制台用户（真实会话切换对象）；提权进程
// 里 WTS 可能取不到控制台会话，就退回当前进程令牌的 SID（同一账户）。
func sidForSessionTest() string {
	if s := activeConsoleUserSID(); s != "" {
		return s
	}
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return ""
	}
	defer tok.Close()
	return tokenUserSID(tok)
}

func writeFileForTest(path string) error {
	return os.WriteFile(path, []byte("placeholder"), 0o600)
}

// aclRecorder 是 hardenIPCFn 的测试替身：按顺序记录每次写入的 SID，
// 可让某个 SID 的写入必然失败（模拟 DACL 设置/回读失败）。
type aclRecorder struct {
	mu       sync.Mutex
	writes   []string
	attempts []string
	failSID  map[string]bool
	failAny  bool
	calls    int
}

func (r *aclRecorder) harden(dir, sock, sid string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.attempts = append(r.attempts, sid)
	if r.failAny || r.failSID[sid] {
		return errors.New("injected dacl failure")
	}
	r.writes = append(r.writes, sid)
	return nil
}

func (r *aclRecorder) attempted(sid string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.attempts {
		if s == sid {
			return true
		}
	}
	return false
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

// withRecheckFake 把后台调度的等待/探测换成可控桩，测试结束恢复。
func withRecheckFake(t *testing.T, probeSID string) {
	t.Helper()
	oldPause, oldProbe, oldAttempts := recheckPause, recheckProbe, recheckAttempts
	recheckPause = func() {}
	recheckProbe = func() (string, bool) { return probeSID, true }
	recheckAttempts = 1
	t.Cleanup(func() {
		recheckPause, recheckProbe, recheckAttempts = oldPause, oldProbe, oldAttempts
		recheckMu.Lock()
		recheckGen, recheckRun = 0, false
		recheckMu.Unlock()
	})
}

// TestRecheckOnceRespectsGeneration：A→B→C 之后，只有最新 C 允许写入；
// 旧代次的 recheckOnce 必须立即放弃，不能把 A/B 写回 DACL。
func TestRecheckOnceRespectsGeneration(t *testing.T) {
	rec := withACLFake(t)
	withRecheckFake(t, "S-1-5-21-9-9-9-1003")
	// 监听"已在运行"：走只写 ACL 的分支（真实恢复里没有监听时会先重建再授权）
	ipcSrvRef = &ipcServer{}
	_ = rec

	const (
		sidA = "S-1-5-21-9-9-9-1001"
		sidB = "S-1-5-21-9-9-9-1002"
		sidC = "S-1-5-21-9-9-9-1003"
	)
	gA := bumpSessionGen()
	gB := bumpSessionGen()
	gC := bumpSessionGen()

	if !recheckOnce(gA) || !recheckOnce(gB) {
		t.Fatal("过期代次必须立即处理完并退出")
	}
	if rec.attempted(sidA) || rec.attempted(sidB) {
		t.Fatal("过期代次不得写入/尝试写入 DACL")
	}
	if !recheckOnce(gC) {
		t.Fatal("最新代次应当处理完")
	}
	if rec.last() != sidC {
		t.Fatalf("最终只能授权 C，实际 %q", rec.last())
	}
}

// TestRecheckSchedulerKeepsNewestRequest：用同步屏障严格证明时序——
// A 已进入重试并阻塞时 B 才到达；A 退出后 B 的请求必须被执行（不能被 running 标记吞掉）。
func TestRecheckSchedulerKeepsNewestRequest(t *testing.T) {
	_ = withACLFake(t)
	withRecheckFake(t, "S-1-5-21-9-9-9-2002")

	sidB := "S-1-5-21-9-9-9-2002"
	entered := make(chan struct{})
	release := make(chan struct{})
	probes := make(chan struct{}, 4)
	var once sync.Once
	recheckPause = func() {
		once.Do(func() { close(entered) })
		<-release
	}
	recheckProbe = func() (string, bool) {
		probes <- struct{}{}
		return sidB, true
	}

	gA := bumpSessionGen()
	scheduleSessionRecheck(gA)
	<-entered // A 确实已经进入重试（此时 A 阻塞在 pause）
	gB := bumpSessionGen()
	scheduleSessionRecheck(gB) // B 到达时 A 仍在跑
	close(release)             // 放行 A

	select {
	case <-probes:
		// B 的探测被执行：说明 B 的请求没有被丢弃
	case <-time.After(3 * time.Second):
		t.Fatal("B 代次的重试请求被丢弃了")
	}
}

// TestSessionSwitchFaultRealIPC 用真实 DACL + 真实监听验证 P1-C/P1-E 联合行为：
// 会话切换时套接字 DACL 回读失败 → 收紧也失败 → 关闭 IPC（不可连接、文件被删、
// 目录只剩 SYSTEM/Admins）；解除注入后只恢复"本轮确认的 SID"，不残留任何旧用户。
func TestSessionSwitchFaultRealIPC(t *testing.T) {
	if !runningElevated() {
		t.Skip("需要提权才能写入 DACL")
	}
	me := sidForSessionTest()
	if me == "" {
		t.Skip("取不到会话 SID，无法验证会话切换")
	}

	oldSrv, oldHandler, oldSock, oldDir := ipcSrvRef, ipcHandler, ipcSockPath, ipcDirPath
	oldReader, oldAttempts, oldPause := ipcSIDReader, recheckAttempts, recheckPause
	oldGen := atomic.LoadUint64(&sessionGen)
	t.Cleanup(func() {
		ipcSrvRef, ipcHandler, ipcSockPath, ipcDirPath = oldSrv, oldHandler, oldSock, oldDir
		ipcSIDReader, recheckAttempts, recheckPause = oldReader, oldAttempts, oldPause
		atomic.StoreUint64(&sessionGen, oldGen)
		setFaultOverride("ipc-acl-sock-read", false)
		if ipcSrvRef != nil {
			_ = ipcSrvRef.ln.Close()
			ipcSrvRef = nil
		}
	})

	p := shortSock(t, "sw")
	h := &handler{}
	// 以"只有 SYSTEM/Admins"的状态启动，模拟"服务先起来、控制台用户随后才需要授权"
	// 这一与会话切换等价的时序（lastIPCSID 为空，refresh 必然走提交路径）。
	s, err := newIPCServer(h, p, "")
	if err != nil {
		t.Fatalf("首次启动 IPC 失败: %v", err)
	}
	ipcHandler, ipcSrvRef = h, s
	go s.Run()

	// 会话切换期间：套接字 DACL 回读失败
	setFaultOverride("ipc-acl-sock-read", true)
	ipcSIDReader = func() string { return me }
	recheckAttempts, recheckPause = 1, func() {}
	refreshIPCAcl()

	if ipcSrvRef != nil {
		t.Fatal("收紧失败后必须关闭监听")
	}
	if fileExists(p) {
		t.Fatal("关闭后必须删除套接字文件")
	}
	if c, err := net.Dial("unix", p); err == nil {
		_ = c.Close()
		t.Fatal("关闭后不得再接受连接")
	}
	dirACL, err := readDACL(filepath.Dir(p))
	if err != nil {
		t.Fatalf("读取目录 DACL 失败: %v", err)
	}
	if len(dirACL) != 2 {
		t.Fatalf("目录必须只剩 SYSTEM/Admins，实际 %+v", dirACL)
	}

	// 解除注入 → 只恢复已确认的 SID
	setFaultOverride("ipc-acl-sock-read", false)
	if err := reopenIPCIfClosedLocked(me); err != nil {
		t.Fatalf("恢复重建失败: %v", err)
	}
	c2, err := net.Dial("unix", p)
	if err != nil {
		t.Fatalf("恢复后应可连接: %v", err)
	}
	_ = c2.Close()
	sockACL, err := readDACL(p)
	if err != nil {
		t.Fatalf("读取套接字 DACL 失败: %v", err)
	}
	hasMe := false
	for _, e := range sockACL {
		if e.sid == me {
			hasMe = true
		}
		if e.sid != sidSystem && e.sid != sidAdmins && e.sid != me {
			t.Fatalf("恢复后不得残留其它 SID: %+v", sockACL)
		}
	}
	if !hasMe {
		t.Fatalf("恢复后套接字必须授权当前确认的 SID，实际 %+v", sockACL)
	}
}

// 关闭后端口不可连接、套接字文件已删；重新开放时"先授权后监听"，开放后立刻可连。
func TestIPCCloseAndReopenRealListener(t *testing.T) {
	if !runningElevated() {
		t.Skip("需要提权才能写入 DACL")
	}
	oldSrv, oldHandler, oldSock, oldDir := ipcSrvRef, ipcHandler, ipcSockPath, ipcDirPath
	t.Cleanup(func() {
		ipcSrvRef, ipcHandler, ipcSockPath, ipcDirPath = oldSrv, oldHandler, oldSock, oldDir
	})

	p := shortSock(t, "rc")
	h := &handler{}
	s, err := newIPCServer(h, p, "")
	if err != nil {
		t.Fatalf("首次启动 IPC 失败: %v", err)
	}
	ipcHandler, ipcSrvRef = h, s
	h.setIPCServer(s) // 与 startIPCLocked 一致
	go s.Run()
	t.Cleanup(func() {
		if ipcSrvRef != nil {
			if ipcSrvRef.srv != nil {
				_ = ipcSrvRef.srv.Close()
			} else if ipcSrvRef.ln != nil {
				_ = ipcSrvRef.ln.Close()
			}
		}
	})

	// 1) 正常状态可连接；h.ipc 必须指向同一实例（P1-H）
	c, err := net.Dial("unix", p)
	if err != nil {
		t.Fatalf("启动后应可连接: %v", err)
	}
	if h.ipc != s {
		t.Fatal("启动后 h.ipc 必须指向当前实例")
	}

	// 2) 关闭：文件删除 + 不可连接 + 已建立的连接被终止（P1-G）+ h.ipc 清空（P1-H）
	closeIPCForUsers("单测关闭")
	if fileExists(p) {
		t.Fatal("关闭后必须删除套接字文件")
	}
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err == nil {
		buf := make([]byte, 16)
		if _, rerr := c.Read(buf); rerr == nil {
			t.Fatal("关闭后已有连接必须被终止")
		} else if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			t.Fatal("连接仍然存活（读超时），说明 srv.Close 没有生效")
		}
	}
	_ = c.Close()
	if c, err := net.Dial("unix", p); err == nil {
		_ = c.Close()
		t.Fatal("关闭后不得再接受连接")
	}
	if h.ipc != nil {
		t.Fatal("关闭后 h.ipc 必须为 nil")
	}

	// 3) 重新开放（先授权后监听）：可连接 + h.ipc 指向新实例
	if err := reopenIPCIfClosedLocked(""); err != nil {
		t.Fatalf("重新开放失败: %v", err)
	}
	c2, err := net.Dial("unix", p)
	if err != nil {
		t.Fatalf("重新开放后应可连接: %v", err)
	}
	_ = c2.Close()
	if h.ipc == nil || h.ipc != ipcSrvRef {
		t.Fatal("重新开放后 h.ipc 必须指向新实例")
	}
}

// TestCommitAuthorizationClosesListenerOnACLFault（P1-I）：监听已经在跑时
// ACL 写入/回读失败，必须关闭这个监听（而不是写完就返回错误继续服务）。
func TestCommitAuthorizationClosesListenerOnACLFault(t *testing.T) {
	if !runningElevated() {
		t.Skip("需要提权才能写入 DACL")
	}
	me := sidForSessionTest()
	if me == "" {
		t.Skip("取不到会话 SID")
	}
	oldSrv, oldHandler, oldSock, oldDir := ipcSrvRef, ipcHandler, ipcSockPath, ipcDirPath
	oldGen := atomic.LoadUint64(&sessionGen)
	oldFn := hardenIPCFn
	t.Cleanup(func() {
		ipcSrvRef, ipcHandler, ipcSockPath, ipcDirPath = oldSrv, oldHandler, oldSock, oldDir
		atomic.StoreUint64(&sessionGen, oldGen)
		hardenIPCFn = oldFn
		setFaultOverride("ipc-acl-sock-read", false)
		if ipcSrvRef != nil {
			_ = ipcSrvRef.ln.Close()
			ipcSrvRef = nil
		}
	})

	p := shortSock(t, "ie")
	h := &handler{}
	s, err := newIPCServer(h, p, "")
	if err != nil {
		t.Fatalf("启动 IPC 失败: %v", err)
	}
	ipcHandler, ipcSrvRef = h, s
	go s.Run()

	setFaultOverride("ipc-acl-sock-read", true)
	gen := bumpSessionGen()
	if err := commitSessionAuthorization(gen, me); err == nil {
		t.Fatal("注入 DACL 回读失败时必须返回错误")
	}
	if ipcSrvRef != nil {
		t.Fatal("已运行监听在 ACL 更新失败后必须被关闭")
	}
	if fileExists(p) {
		t.Fatal("关闭后套接字文件必须删除")
	}
	if c, derr := net.Dial("unix", p); derr == nil {
		_ = c.Close()
		t.Fatal("关闭后不得再接受连接")
	}
}



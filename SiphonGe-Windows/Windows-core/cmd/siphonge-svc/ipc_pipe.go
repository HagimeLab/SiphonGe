//go:build windows

package main

// 命名管道传输层：服务端用 \\.\pipe\SiphonGe\Control 暴露 IPC，取代原来的 AF_UNIX 套接字文件。
//
// 为什么换：AF_UNIX 在 Windows 上要么依赖 Win10 1803+ 的支持、要么被安全软件拦，
// 实测在非管理员/受限会话里 bind 会直接返回 "access permissions" 错误；命名管道是
// Windows 原生 IPC，权限靠 SDDL 表达，还能直接拿到对端 PID 做二次校验。
//
// 安全模型（对齐 P1-C 的"先授权、后开放"）：
//  1. 每条实例先 CreateNamedPipe（此时还不可连接），
//  2. 立刻给句柄写精确 DACL（SYSTEM/Administrators 全权 + 交互用户读写），并回读校验，
//  3. 通过后才 ConnectNamedPipe 等客户端，
//  4. 连上后用 GetNamedPipeClientProcessId 拿 PID，解析对端 token 的 SID，
//     只放行"当前授权 SID / 本进程自己 / Administrators 成员"，否则立刻断开。

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const pipePrefix = `\\.\pipe\`

// ipcPipeDefault 是服务的默认 IPC 管道名。
const ipcPipeDefault = `\\.\pipe\SiphonGe\Control`

var (
	modKernel32Pipe              = windows.NewLazySystemDLL("kernel32.dll")
	procCreateNamedPipeW         = modKernel32Pipe.NewProc("CreateNamedPipeW")
	procConnectNamedPipe         = modKernel32Pipe.NewProc("ConnectNamedPipe")
	procGetNamedPipeClientProcID = modKernel32Pipe.NewProc("GetNamedPipeClientProcessId")
	procCancelIoEx               = modKernel32Pipe.NewProc("CancelIoEx")
)

const (
	pipeAccessDuplex     = 0x00000003
	pipeTypeByte         = 0x00000000
	pipeReadmodeByte     = 0x00000000
	pipeWait             = 0x00000000
	pipeRejectRemote     = 0x00000008
	pipeUnlimitedInst    = 255
	fileFlagOverlappedIO = 0x40000000
	errorPipeConnected   = 535 // ERROR_PIPE_CONNECTED
	// FILE_FLAG_FIRST_PIPE_INSTANCE：只允许创建同名管道的"第一条"实例。
	// 首实例带上它，才能把"低权限进程提前抢占同名管道"挡在启动阶段。
	fileFlagFirstPipeInstance = 0x00080000
)

// pipeNameFor 把 -ipc 的取值规整成管道名：
//   - 已经是 \\.\pipe\... 就原样用；
//   - 传的是文件路径（老配置/单测里的临时路径）→ 映射成 \\.\pipe\SiphonGe\<8 字节路径哈希>，
//     保证不同测试目录互不串管道。
func pipeNameFor(v string) string {
	if strings.HasPrefix(strings.ToLower(v), pipePrefix) {
		return v
	}
	var h uint64 = 1469598103934665603
	for i := 0; i < len(v); i++ {
		h ^= uint64(v[i])
		h *= 1099511628211
	}
	return fmt.Sprintf(`%sSiphonGe\%016x`, pipePrefix, h)
}

// pipeAddr 实现 net.Addr。
type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

// pipeListener 是命名管道的 net.Listener。
type pipeListener struct {
	name    string
	userSID string // 创建时授权的交互用户 SID（"" = 只授 SYSTEM/Administrators）
	selfSID string // 本进程 SID：非提权调试/单测时允许自己连自己
	addr    pipeAddr

	ch   chan net.Conn
	done chan struct{}
	once sync.Once

	mu      sync.Mutex
	seed    windows.Handle              // 首实例（FIRST_PIPE_INSTANCE），交给第一个 acceptLoop
	pending map[windows.Handle]struct{} // 正在 ConnectNamedPipe 的实例，Close 时取消
	conns   map[windows.Handle]*pipeConn // 已接上、尚未关闭的连接：Close 时一并收掉
	wg      sync.WaitGroup              // acceptLoop 的退出等待：Close 必须等实例全收干净
	closed  bool
}

func listenPipe(name, userSID string) (*pipeListener, error) {
	if !strings.HasPrefix(strings.ToLower(name), pipePrefix) {
		return nil, fmt.Errorf("IPC 管道名必须以 %s 开头: %s", pipePrefix, name)
	}
	l := &pipeListener{
		name:    name,
		userSID: userSID,
		selfSID: currentProcessSID(),
		addr:    pipeAddr(name),
		ch:      make(chan net.Conn, 8),
		done:    make(chan struct{}),
		pending: map[windows.Handle]struct{}{},
		conns:   map[windows.Handle]*pipeConn{},
	}
	// 首实例用 FILE_FLAG_FIRST_PIPE_INSTANCE 抢注：名字一旦已被别的进程占住，
	// Windows 直接拒绝创建，而不是让我们接到别人的管道后面。
	seed, err := createPipeInstanceEx(name, pipeSDDL(), fileFlagFirstPipeInstance)
	if err != nil {
		return nil, fmt.Errorf("创建 IPC 管道首实例失败（同名管道可能已被占用）: %w", err)
	}
	// 授权失败要在"对外可连"之前暴露：DACL 回读不过就整条管道不对外。
	if err := verifyPipeInstance(seed); err != nil {
		_ = windows.CloseHandle(seed)
		return nil, err
	}
	l.mu.Lock()
	l.pending[seed] = struct{}{}
	l.mu.Unlock()
	l.seed = seed

	// 4 个并发实例：GUI 的长连接 + -ctl 的一次性命令 + 面板轮询不会互相排队。
	for i := 0; i < 4; i++ {
		l.wg.Add(1)
		go l.acceptLoop()
	}
	return l, nil
}

// probePipeSecurity 用 FILE_FLAG_FIRST_PIPE_INSTANCE 试建一条实例并回读 DACL，
// 验证"这个管道名当前能否被本进程独占"，失败即拒绝对外监听。
func probePipeSecurity(name string) error {
	h, err := createPipeInstanceEx(name, pipeSDDL(), fileFlagFirstPipeInstance)
	if err != nil {
		return fmt.Errorf("IPC 管道首实例创建失败: %w", err)
	}
	defer windows.CloseHandle(h)
	return verifyPipeInstance(h)
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() {
		l.mu.Lock()
		l.closed = true
		close(l.done)
		// 首实例如果还没被任何 acceptLoop 取走，属主就是这里的 Close（取走后 seed 归零，
		// 由那条 acceptLoop 自己关）。
		if l.seed != 0 {
			_ = windows.CloseHandle(l.seed)
			l.seed = 0
		}
		// 只取消 IO，不在这里关句柄：句柄的唯一属主是创建它的 acceptLoop
		// （见 acceptLoop 的退出路径）。两边都关同一个句柄值 = 双 CloseHandle，
		// 句柄值一旦被系统回收给 Go runtime，就会炸在 runtime.semasleep 里。
		for h := range l.pending {
			_, _, _ = procCancelIoEx.Call(uintptr(h), 0)
		}
		live := make([]*pipeConn, 0, len(l.conns))
		for _, c := range l.conns {
			live = append(live, c)
		}
		l.mu.Unlock()
		// 连接走自己的 Close（once 保护）：这里直接 CloseHandle 会和 http.Server
		// 的关闭重复作用到同一个句柄值上。
		for _, c := range live {
			_ = c.Close()
		}
		// 已连接但还没被 http.Server 取走的连接也必须关掉：
		// 只关 Listener 挡不住它们，读会被挂在这里（P1-G 的管道版）。
		for {
			select {
			case c := <-l.ch:
				_ = c.Close()
			default:
				// 实例句柄由各自的 acceptLoop 关闭；等它们全部退出，Close 返回时
				// 这个名字下就真的没有任何实例了（测试与 -ctl 都依赖这个语义）。
				l.wg.Wait()
				return
			}
		}
	})
	return nil
}

func (l *pipeListener) Addr() net.Addr { return l.addr }

// attachConn 把刚连上的实例登记为"活连接"；返回 false 表示已关闭，调用方需自己收尾。
func (l *pipeListener) attachConn(c *pipeConn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.pending, c.h)
	if l.closed {
		return false
	}
	l.conns[c.h] = c
	return true
}

func (l *pipeListener) detachConn(h windows.Handle) {
	l.mu.Lock()
	delete(l.conns, h)
	l.mu.Unlock()
}

func (l *pipeListener) trackPending(h windows.Handle, add bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	if add {
		l.pending[h] = struct{}{}
	} else {
		delete(l.pending, h)
	}
	return true
}

// createTracked 在锁内"检查未关闭 + 建实例 + 登记"：Close 之后绝不会再冒出
// 一条可被连上的管道实例（否则关闭瞬间客户端还能 connect 成功）。
func (l *pipeListener) createTracked() (windows.Handle, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return 0, net.ErrClosed
	}
	h, err := createPipeInstance(l.name, pipeSDDL())
	if err != nil {
		return 0, err
	}
	l.pending[h] = struct{}{}
	return h, nil
}

// acceptLoop 是单实例的生命周期：建实例 → 回读 DACL → 等连接 → 校验对端 → 交付。
func (l *pipeListener) acceptLoop() {
	defer l.wg.Done()
	for {
		select {
		case <-l.done:
			return
		default:
		}

		h, seeded := l.takeSeed()
		var err error
		if !seeded {
			h, err = l.createTracked()
		}
		if err != nil {
			if l.isClosed() {
				return
			}
			log.Printf("IPC 管道实例创建失败: %v", err)
			time.Sleep(200 * time.Millisecond)
			continue
		}
		if err := verifyPipeInstance(h); err != nil {
			l.trackPending(h, false)
			_ = windows.CloseHandle(h)
			log.Printf("IPC 管道 DACL 校验失败，实例作废: %v", err)
			// 授权失败时不要空转：歇一下再试，避免刷日志
			time.Sleep(500 * time.Millisecond)
			continue
		}
		if err := connectPipe(h, l.done); err != nil {
			l.trackPending(h, false)
			_ = windows.CloseHandle(h)
			if l.isClosed() {
				return
			}
			continue
		}
		// 句柄继续留在 pending 里，直到连接自己被关闭：这样 Close 一定能
		// 覆盖"刚连上、还没来得及交给 http.Server"的实例，不存在关不掉的口子。
		if l.isClosed() {
			l.trackPending(h, false)
			_ = windows.CloseHandle(h)
			return
		}
		if !l.peerAllowed(h) {
			l.trackPending(h, false)
			_ = windows.CloseHandle(h)
			continue
		}
		c := &pipeConn{h: h, l: l, addr: l.addr}
		if !l.attachConn(c) {
			_ = c.Close()
			return
		}
		select {
		case l.ch <- c:
		case <-l.done:
			_ = c.Close()
			return
		}
	}
}

func (l *pipeListener) isClosed() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}

// peerAllowed：对端 SID 必须是"当前授权用户 / 本进程自己 / Administrators 成员"之一。
func (l *pipeListener) peerAllowed(h windows.Handle) bool {
	pid, err := pipeClientPID(h)
	if err != nil {
		log.Printf("IPC 取对端 PID 失败，断开: %v", err)
		return false
	}
	sid, groups, err := processIdentity(pid)
	if err != nil {
		log.Printf("IPC 取对端身份失败（pid=%d），断开: %v", pid, err)
		return false
	}
	allow := sid == l.selfSID || (l.userSID != "" && sid == l.userSID) || groups[sidAdmins]
	if !allow {
		log.Printf("IPC 拒绝未授权对端：pid=%d sid=%s（允许 self=%s session=%s）", pid, sid, l.selfSID, l.userSID)
		if atomic.AddInt64(&ipcDeniedPeers, 1) == 1 {
			log.Printf("IPC 拒绝计数开始累计（后续同类事件不再逐条刷日志）")
		}
	}
	return allow
}

var ipcDeniedPeers int64

// takeSeed 把首实例交给第一个 acceptLoop（只交付一次）。
func (l *pipeListener) takeSeed() (windows.Handle, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seed == 0 || l.closed {
		return 0, false
	}
	h := l.seed
	l.seed = 0
	return h, true
}

func createPipeInstance(name, sddl string) (windows.Handle, error) {
	return createPipeInstanceEx(name, sddl, 0)
}

func createPipeInstanceEx(name, sddl string, extraOpenMode uintptr) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	// 安全描述符在"创建"这一步就绑定：非提权进程也能给自己的管道指定 DACL，
	// 而 SetSecurityInfo 需要句柄带 WRITE_DAC（CreateNamedPipe 给的句柄不保证有）。
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return 0, fmt.Errorf("解析管道 SDDL 失败: %w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	r, _, e := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(pipeAccessDuplex|fileFlagOverlappedIO)|extraOpenMode,
		uintptr(pipeTypeByte|pipeReadmodeByte|pipeWait|pipeRejectRemote),
		uintptr(pipeUnlimitedInst),
		64*1024, 64*1024, 0, uintptr(unsafe.Pointer(sa)))
	if r == 0 || r == uintptr(windows.InvalidHandle) {
		// 有些失败路径返回 0 而不是 INVALID_HANDLE_VALUE，且 LastError 可能是 0：
		// 统一折算成明确错误，绝不把"无效句柄"当成连接成功。
		if e == nil || e == windows.Errno(0) {
			return 0, windows.ERROR_FILE_NOT_FOUND
		}
		return 0, e
	}
	return windows.Handle(r), nil
}

// connectPipe 等一个客户端连上来（阻塞，Close 时由 CancelIoEx 打断）。
func connectPipe(h windows.Handle, done <-chan struct{}) error {
	ov := &windows.Overlapped{}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)
	ov.HEvent = ev

	r, _, e := procConnectNamedPipe.Call(uintptr(h), uintptr(unsafe.Pointer(ov)))
	if r != 0 {
		return nil
	}
	switch e {
	case windows.ERROR_PIPE_CONNECTED:
		return nil
	case windows.ERROR_IO_PENDING:
		// 分片等待而不是 INFINITE：Close 里的 CancelIoEx 与"刚发起 ConnectNamedPipe"
		// 之间有窗口期（取消发给一个还没有 pending IO 的句柄），用 INFINITE 会永久挂住，
		// Close 等 acceptLoop 退出就变成死等。这里每 200ms 检查一次关闭信号。
		for {
			select {
			case <-done:
				_, _, _ = procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(ov)))
				var n uint32
				_ = windows.GetOverlappedResult(h, ov, &n, true)
				return net.ErrClosed
			default:
			}
			if s, _ := windows.WaitForSingleObject(ev, 200); s == windows.WAIT_OBJECT_0 {
				break
			}
		}
		var n uint32
		return windows.GetOverlappedResult(h, ov, &n, false)
	case windows.ERROR_OPERATION_ABORTED:
		return net.ErrClosed
	default:
		return e
	}
}

func pipeClientPID(h windows.Handle) (uint32, error) {
	var pid uint32
	r, _, e := procGetNamedPipeClientProcID.Call(uintptr(h), uintptr(unsafe.Pointer(&pid)))
	if r == 0 {
		return 0, e
	}
	return pid, nil
}

// processIdentity 返回进程 token 的用户 SID 与"是否在 Administrators 组"。
func processIdentity(pid uint32) (string, map[string]bool, error) {
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", nil, err
	}
	defer windows.CloseHandle(p)
	var tok windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &tok); err != nil {
		return "", nil, err
	}
	defer tok.Close()

	sid := tokenUserSID(tok)
	groups := map[string]bool{}
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenGroups, nil, 0, &n)
	if n > 0 {
		buf := make([]byte, n)
		if err := windows.GetTokenInformation(tok, windows.TokenGroups, &buf[0], n, &n); err == nil {
			tg := (*windows.Tokengroups)(unsafe.Pointer(&buf[0]))
			gs := unsafe.Slice(&tg.Groups[0], int(tg.GroupCount))
			for i := range gs {
				if gs[i].Sid != nil {
					groups[gs[i].Sid.String()] = true
				}
			}
		}
	}
	return sid, groups, nil
}

// currentProcessSID 是本进程 token 的用户 SID（非提权调试时用它放行"自己连自己"）。
func currentProcessSID() string {
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return ""
	}
	defer tok.Close()
	return tokenUserSID(tok)
}

// ---- 连接 ----

type pipeConn struct {
	h    windows.Handle
	l    *pipeListener
	addr pipeAddr
	once sync.Once

	mu        sync.Mutex
	readDL    time.Time
	writeDL   time.Time
}

// pipeTimeout 让 net.Error 的 Timeout() 为真：http.Server 与测试都靠它区分
// "对端关了"和"读超时"。
type pipeTimeout struct{}

func (pipeTimeout) Error() string   { return "i/o timeout" }
func (pipeTimeout) Timeout() bool   { return true }
func (pipeTimeout) Temporary() bool { return true }

// waitMs 把绝对期限换算成 WaitForSingleObject 的毫秒数（无期限 = INFINITE）。
func waitMs(dl time.Time) uint32 {
	if dl.IsZero() {
		return windows.INFINITE
	}
	d := time.Until(dl)
	if d <= 0 {
		return 0
	}
	ms := uint32(d / time.Millisecond)
	if ms == 0 {
		ms = 1
	}
	return ms
}

func (c *pipeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	ov, ev, err := newOverlappedEvent()
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)
	c.mu.Lock()
	dl := c.readDL
	c.mu.Unlock()

	var n uint32
	err = windows.ReadFile(c.h, p, &n, ov)
	if err != nil && err != windows.ERROR_IO_PENDING {
		return int(n), err
	}
	if err == windows.ERROR_IO_PENDING {
		s, _ := windows.WaitForSingleObject(ev, waitMs(dl))
		if s == uint32(windows.WAIT_TIMEOUT) {
			drainCanceledIO(c.h, ov)
			return 0, pipeTimeout{}
		}
		if s != windows.WAIT_OBJECT_0 {
			return 0, errors.New("等待管道读完成失败")
		}
		if err := windows.GetOverlappedResult(c.h, ov, &n, false); err != nil {
			return int(n), err
		}
	}
	return int(n), nil
}

func (c *pipeConn) Write(p []byte) (int, error) {
	ov, ev, err := newOverlappedEvent()
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)
	c.mu.Lock()
	dl := c.writeDL
	c.mu.Unlock()

	var n uint32
	err = windows.WriteFile(c.h, p, &n, ov)
	if err != nil && err != windows.ERROR_IO_PENDING {
		return int(n), err
	}
	if err == windows.ERROR_IO_PENDING {
		s, _ := windows.WaitForSingleObject(ev, waitMs(dl))
		if s == uint32(windows.WAIT_TIMEOUT) {
			drainCanceledIO(c.h, ov)
			return 0, pipeTimeout{}
		}
		if s != windows.WAIT_OBJECT_0 {
			return 0, errors.New("等待管道写完成失败")
		}
		if err := windows.GetOverlappedResult(c.h, ov, &n, false); err != nil {
			return int(n), err
		}
	}
	return int(n), nil
}

func (c *pipeConn) Close() error {
	c.once.Do(func() {
		_, _, _ = procCancelIoEx.Call(uintptr(c.h), 0)
		_ = windows.CloseHandle(c.h)
		if c.l != nil {
			c.l.detachConn(c.h)
		}
	})
	return nil
}

func (c *pipeConn) LocalAddr() net.Addr  { return c.addr }
func (c *pipeConn) RemoteAddr() net.Addr { return c.addr }

func (c *pipeConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDL, c.writeDL = t, t
	c.mu.Unlock()
	return nil
}

func (c *pipeConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDL = t
	c.mu.Unlock()
	return nil
}

func (c *pipeConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDL = t
	c.mu.Unlock()
	return nil
}

// drainCanceledIO 取消未完成的 IO 并等它真正收尾。
// Read/Write 的 defer 立刻关掉事件句柄与 Overlapped；若内核仍在往那块内存写，
// 就是 use-after-free（panic 位置随机，-race 也未必抓得到）。GetOverlappedResult
// 传 bWait=true 返回时这次 IO 已终结，之后释放才安全。
func drainCanceledIO(h windows.Handle, ov *windows.Overlapped) {
	_, _, _ = procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(ov)))
	var n uint32
	_ = windows.GetOverlappedResult(h, ov, &n, true)
}

func newOverlappedEvent() (*windows.Overlapped, windows.Handle, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, 0, err
	}
	return &windows.Overlapped{HEvent: ev}, ev, nil
}

// ---- 客户端 ----

var procCreateFileW = modKernel32Pipe.NewProc("CreateFileW")

// dialPipe 连到服务端管道。ERROR_PIPE_BUSY（服务端实例都用满）时按 ctx 的期限退避重试，
// 这样 -ctl 在服务刚启动、4 个实例都被占住时不会立刻报"连不上"。
func dialPipe(ctx context.Context, name string) (net.Conn, error) {
	for {
		h, err := openPipe(name)
		if err == nil {
			return &pipeConn{h: h, addr: pipeAddr(name)}, nil
		}
		if err != windows.ERROR_PIPE_BUSY && err != windows.ERROR_FILE_NOT_FOUND {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("连接 IPC 管道超时: %w", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func openPipe(name string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	r, _, e := procCreateFileW.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(windows.GENERIC_READ|windows.GENERIC_WRITE),
		0, 0,
		uintptr(windows.OPEN_EXISTING),
		uintptr(fileFlagOverlappedIO),
		0)
	if r == 0 || r == uintptr(windows.InvalidHandle) {
		// 有些失败路径返回 0 而不是 INVALID_HANDLE_VALUE，且 LastError 可能是 0：
		// 统一折算成明确错误，绝不把"无效句柄"当成连接成功。
		if e == nil || e == windows.Errno(0) {
			return 0, windows.ERROR_FILE_NOT_FOUND
		}
		return 0, e
	}
	return windows.Handle(r), nil
}

// ---- 管道 DACL ----

// setExactDACLHandle 给内核对象句柄整份重建 DACL（PROTECTED：丢弃一切继承/旧 ACE）。
func setExactDACLHandle(h windows.Handle, entries []aclEntry) error {
	ea := make([]windows.EXPLICIT_ACCESS, 0, len(entries))
	for _, e := range entries {
		sid, err := windows.StringToSid(e.sid)
		if err != nil {
			return fmt.Errorf("解析 SID %s 失败: %w", e.sid, err)
		}
		ea = append(ea, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.ACCESS_MASK(e.mask),
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		})
	}
	acl, err := windows.ACLFromEntries(ea, nil)
	if err != nil {
		return fmt.Errorf("构造管道 DACL 失败: %w", err)
	}
	return windows.SetSecurityInfo(h, windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil)
}

func readDACLHandle(h windows.Handle) ([]aclEntry, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, err
	}
	if dacl == nil {
		return nil, errors.New("DACL 为空（NULL DACL = 所有人可访问）")
	}
	out := make([]aclEntry, 0, int(dacl.AceCount))
	for i := 0; i < int(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return nil, err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return nil, fmt.Errorf("DACL 含非允许类型 ACE（AceType=%d），拒绝", ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		out = append(out, aclEntry{sid: sid.String(), mask: uint32(ace.Mask)})
	}
	return out, nil
}

func verifyExactDACLHandle(h windows.Handle, want []aclEntry) error {
	got, err := readDACLHandle(h)
	if err != nil {
		return fmt.Errorf("回读管道 DACL 失败: %w", err)
	}
	allowed := map[string]uint32{}
	for _, w := range want {
		allowed[w.sid] = w.mask
	}
	for _, g := range got {
		mask, ok := allowed[g.sid]
		if !ok {
			return fmt.Errorf("管道 DACL 含未授权主体 %s", g.sid)
		}
		if extra := g.mask &^ mask; extra != 0 {
			return fmt.Errorf("管道 DACL 主体 %s 权限超出预期（多出 0x%x）", g.sid, extra)
		}
	}
	seen := map[string]bool{}
	for _, g := range got {
		seen[g.sid] = true
	}
	for _, w := range want {
		if !seen[w.sid] {
			return fmt.Errorf("管道 DACL 缺少期望主体 %s", w.sid)
		}
	}
	return nil
}

// pipeSIDMask 是给交互用户的管道权限：收发 + 读属性（FILE_GENERIC_READ|WRITE）。
// 不给 FILE_ALL_ACCESS：客户端不需要改管道安全描述符。
var pipeSIDMask = uint32(windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE)

// pipeWantACL 是期望的精确 DACL：SYSTEM/Administrators 全权，其余已认证用户只给读写。
//
// 为什么不把"当前会话用户"写进 DACL：命名管道的安全描述符只在**第一条实例**创建时生效，
// 同名后续实例一律忽略 lpSecurityAttributes。会话切换若想换 DACL，就得先保证旧实例
// 全部关闭——连接还在时做不到，于是新 DACL 会被静默忽略。所以 DACL 固定为
// "SYSTEM/Admins 全权 + Authenticated Users 读写"，真正的身份授权放在连接建立后的
// 对端 SID 校验里（peerAllowed），那里可以随会话切换即时生效。
func pipeWantACL() []aclEntry {
	full := fileAllAccess
	return []aclEntry{{sidSystem, full}, {sidAdmins, full}, {sidAuthenticatedUsers, pipeSIDMask}}
}

// pipeSDDL 把同一份白名单表达成 SDDL，供 CreateNamedPipe 在创建时绑定。
// 用显式权限位（0x1f01ff / 0x12019f）而不是 GA/GRGW：回读时按位比对，
// 泛化权限位（GENERIC_*）会被系统保留原样，和期望掩码对不上。
func pipeSDDL() string {
	return fmt.Sprintf("D:P(A;;0x%x;;;SY)(A;;0x%x;;;BA)(A;;0x%x;;;AU)",
		fileAllAccess, fileAllAccess, pipeSIDMask)
}

// verifyPipeInstance 回读实例的 DACL，逐条比对主体与权限；任何失败都作废该实例。
// 故障注入点沿用 P1-C 的四个名字，便于复用既有测试。
func verifyPipeInstance(h windows.Handle) error {
	if faultActive("ipc-acl-dir-fail") {
		return errors.New("故障注入 ipc-acl-dir-fail：设置 IPC DACL 失败")
	}
	if faultActive("ipc-acl-dir-read") {
		return errors.New("故障注入 ipc-acl-dir-read：IPC DACL 回读失败")
	}
	if faultActive("ipc-acl-sock-fail") {
		return errors.New("故障注入 ipc-acl-sock-fail：设置 IPC 套接字 DACL 失败")
	}
	if err := verifyExactDACLHandle(h, pipeWantACL()); err != nil {
		return err
	}
	if faultActive("ipc-acl-sock-read") {
		return errors.New("故障注入 ipc-acl-sock-read：IPC 套接字 DACL 回读失败")
	}
	return nil
}

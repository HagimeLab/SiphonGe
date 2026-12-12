//go:build windows

package main

// IPC 访问控制（A 方案的第一层）：套接字文件 + 目录的精确 DACL 白名单。
//
// 为什么不用 icacls：icacls 只能"摘继承 + 删掉指定主体"，删不掉别人历史上
// 显式授予过的其它 SID（例如某个本地用户被单独加过 ACE）。要满足"精确白名单"，
// 必须整份重建 DACL：SetNamedSecurityInfo 写入受保护（PROTECTED_DACL）的新 DACL，
// 再用 GetNamedSecurityInfo 枚举每一条 ACE 校验主体与权限。
//
// 目标权限：
//   目录：SYSTEM 全权、Administrators 全权、交互用户 只给"穿越/读属性"（不能删套接字）
//   套接字：SYSTEM 全权、Administrators 全权、交互用户 读写（连接所需）
//   快照目录/文件：只有 SYSTEM、Administrators（快照是候选原文，含订阅凭证）
//
// 会话生命周期：启动时解析控制台会话用户；SCM 的 SESSIONCHANGE 到来时有界重试
// 重新解析（事件到达时会话状态可能还没稳定），SID 变化就整份重建 DACL，
// 旧用户的 ACE 不会保留。

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modWtsapi32                     = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQueryUserToken           = modWtsapi32.NewProc("WTSQueryUserToken")
	procWTSGetActiveConsoleSessionI = windows.NewLazySystemDLL("kernel32.dll").NewProc("WTSGetActiveConsoleSessionId")
)

const noActiveSession = 0xFFFFFFFF

// activeConsoleUserSID 返回当前控制台会话（物理登录）用户的 SID 字符串。
// 无交互会话（开机未登录、全部注销）时返回空串——此时只给 SYSTEM/Admins。
func activeConsoleUserSID() string {
	r, _, _ := procWTSGetActiveConsoleSessionI.Call()
	session := uint32(r)
	if session == noActiveSession {
		return ""
	}
	var tok windows.Token
	ok, _, _ := procWTSQueryUserToken.Call(uintptr(session), uintptr(unsafe.Pointer(&tok)))
	if ok == 0 || tok == 0 {
		return ""
	}
	defer tok.Close()
	return tokenUserSID(tok)
}

func tokenUserSID(tok windows.Token) string {
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenUser, nil, 0, &n)
	if n == 0 {
		return ""
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenUser, &buf[0], n, &n); err != nil {
		return ""
	}
	tu := (*windows.Tokenuser)(unsafe.Pointer(&buf[0]))
	if tu.User.Sid == nil {
		return ""
	}
	return tu.User.Sid.String()
}

type aclEntry struct {
	sid  string
	mask uint32
}

const (
	sidSystem = "S-1-5-18"
	sidAdmins = "S-1-5-32-544"
	// FILE_ALL_ACCESS（x/sys/windows 没有导出这个常量）：
	// STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x1FF。
	// 不能用 GENERIC_ALL：ACLFromEntries 会把它映射成具体位，
	// 回读时再和 GENERIC_ALL 比就会误判"权限超出预期"。
	fileAllAccess = uint32(0x1F01FF)
)

// 目录给交互用户的最小权限：能穿越进去打开套接字、能读文件属性。
// 刻意不给 FILE_ADD_FILE/FILE_DELETE_CHILD：普通用户不能删/换套接字文件。
const dirUserMask = uint32(windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)

// 套接字给交互用户的权限：连接并收发（AF_UNIX 走文件对象读写）。
var sockUserMask = uint32(windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE)

func setExactDACL(path string, entries []aclEntry) error {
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
		return fmt.Errorf("构造 DACL 失败: %w", err)
	}
	// PROTECTED_DACL：整份替换且不允许继承回来——任何旧显式 ACE 都会被丢弃。
	return windows.SetNamedSecurityInfo(
		path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil)
}

func readDACL(path string) ([]aclEntry, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, err
	}
	if dacl == nil {
		return nil, fmt.Errorf("DACL 为空（NULL DACL = 所有人可访问）")
	}
	n := int(dacl.AceCount)
	out := make([]aclEntry, 0, n)
	for i := 0; i < n; i++ {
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

// verifyExactDACL 枚举全部 ACE，只允许期望主体，且权限不得超出期望值。
func verifyExactDACL(path string, want []aclEntry) error {
	got, err := readDACL(path)
	if err != nil {
		return fmt.Errorf("回读 DACL 失败(%s): %w", path, err)
	}
	allowed := map[string]uint32{}
	for _, w := range want {
		allowed[w.sid] = w.mask
	}
	for _, g := range got {
		mask, ok := allowed[g.sid]
		if !ok {
			return fmt.Errorf("DACL 含未授权主体 %s(%s)", g.sid, path)
		}
		if extra := g.mask &^ mask; extra != 0 {
			return fmt.Errorf("DACL 主体 %s 权限超出预期（多出 0x%x）(%s)", g.sid, extra, path)
		}
	}
	seen := map[string]bool{}
	for _, g := range got {
		seen[g.sid] = true
	}
	for _, w := range want {
		if !seen[w.sid] {
			return fmt.Errorf("DACL 缺少期望主体 %s(%s)", w.sid, path)
		}
	}
	return nil
}

// hardenIPC 用精确 DACL 重建 dir 与 sock 的权限；userSID 为空表示只授 SYSTEM/Admins。
func hardenIPC(dir, sock, userSID string) error {
	if !runningElevated() {
		// 前台调试（普通用户）动不了 ACL；服务模式下必然提权，走严格路径。
		return nil
	}
	full := fileAllAccess
	dirWant := []aclEntry{{sidSystem, full}, {sidAdmins, full}}
	sockWant := []aclEntry{{sidSystem, full}, {sidAdmins, full}}
	if userSID != "" {
		dirWant = append(dirWant, aclEntry{userSID, dirUserMask})
		sockWant = append(sockWant, aclEntry{userSID, sockUserMask})
	}
	// 四个故障注入点（P1-C 要求）：验证"写失败/回读失败"都不会留下旧授权。
	if faultActive("ipc-acl-dir-fail") {
		return fmt.Errorf("故障注入 ipc-acl-dir-fail：设置 IPC 目录 DACL 失败")
	}
	if err := setExactDACL(dir, dirWant); err != nil {
		return fmt.Errorf("设置 IPC 目录 DACL 失败: %w", err)
	}
	if faultActive("ipc-acl-dir-read") {
		return fmt.Errorf("故障注入 ipc-acl-dir-read：IPC 目录 DACL 回读失败")
	}
	if err := verifyExactDACL(dir, dirWant); err != nil {
		return err
	}
	if sock != "" && fileExists(sock) {
		if faultActive("ipc-acl-sock-fail") {
			return fmt.Errorf("故障注入 ipc-acl-sock-fail：设置 IPC 套接字 DACL 失败")
		}
		if err := setExactDACL(sock, sockWant); err != nil {
			return fmt.Errorf("设置 IPC 套接字 DACL 失败: %w", err)
		}
		if faultActive("ipc-acl-sock-read") {
			return fmt.Errorf("故障注入 ipc-acl-sock-read：IPC 套接字 DACL 回读失败")
		}
		if err := verifyExactDACL(sock, sockWant); err != nil {
			return err
		}
	}
	if userSID != "" {
		setLastIPCSID(userSID)
	}
	return nil
}

var (
	ipcDirPath  string
	ipcSockPath string
	// lastIPCSID 记录最近一次**成功**写入的授权 SID（空串 = 只有 SYSTEM/Administrators）。
	//
	// aclx8（P1-L）：它会被 hardenIPC（在 ipcACLMu 内、也可能在启动阶段）写，
	// 同时被事务判断读。原来的普通变量在"锁外快速判断 + 锁内写"之间存在真实竞争，
	// 改为 atomic.Value 后任意路径读写都安全；会话判断本身只在事务内（持 ipcACLMu）做。
	lastIPCSID atomic.Value // string
)

func getLastIPCSID() string {
	if v := lastIPCSID.Load(); v != nil {
		return v.(string)
	}
	return ""
}

func setLastIPCSID(sid string) { lastIPCSID.Store(sid) }

func fileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// ---- 会话 ACL 更新：唯一入口 + 串行化 + 代次校验 ----

var (
	// ipcACLMu 是唯一的 DACL 写锁：SESSIONCHANGE 主路径与后台重试都必须经过它。
	ipcACLMu sync.Mutex
	// sessionGen 是会话代次：每个新的 SESSIONCHANGE 递增，旧任务写前核对，过期即放弃。
	sessionGen uint64
	// hardenIPCFn 是 hardenIPC 的间接引用，测试可替换成"记录 + 指定失败"的桩。
	hardenIPCFn = hardenIPC
	// ipcSrvRef / ipcHandler 用于"收紧失败 → 关闭 IPC → 后台恢复"这条路径。
	ipcSrvRef  *ipcServer
	ipcHandler *handler
)

var (
	errStaleSessionGen = errors.New("会话代次已过期，放弃写入")
	errServiceStopped  = errors.New("Service 已进入停止流程，禁止恢复 IPC")
)

// ipcStopped 一旦置 1，任何路径都不允许再创建/注册 IPC 实例（P1-K）。
var ipcStopped int32

func serviceStopped() bool { return atomic.LoadInt32(&ipcStopped) == 1 }

func bumpSessionGen() uint64 { return atomic.AddUint64(&sessionGen, 1) }

// commitSessionACL 只是"写一次 DACL"的内部原语（调用方持锁或单线程）：
// 真正的会话切换必须走 commitSessionAuthorization，不允许直接用它绕过实例轮换。
func commitSessionACL(gen uint64, sid string) error {
	ipcACLMu.Lock()
	defer ipcACLMu.Unlock()
	if atomic.LoadUint64(&sessionGen) != gen {
		return errStaleSessionGen
	}
	return hardenIPCFn(ipcDirPath, ipcSockPath, sid)
}

// refreshIPCAcl 在会话变化时按新的交互用户切换 IPC 授权。
//
// SESSIONCHANGE 到达时会话状态可能还没稳定（注销过程中 WTSQueryUserToken 仍能
// 拿到旧用户），所以有界重试：最多 5 轮、每轮间隔 300ms，**连续两次读数一致**才算稳定。
// 5 轮都不稳定 → 不使用"最后一次读到的值"，直接把 DACL 收紧到 SYSTEM/Admins。
//
// 失败关闭（GPT P1-C）：
//  1. 新授权失败 → 收紧为 SYSTEM/Admins（只保留管理通道）；
//  2. 收紧也失败 → 关闭监听 + 终止连接 + 删套接字；
//  3. 恢复成功且回读通过 → session_acl_recovered。
//
// 会话 SID 变化时由事务负责"关闭旧实例（含连接）→ 按新 SID 重建"（P1-J），
// 因此成功切换后旧会话的连接立刻不可用。
func refreshIPCAcl() {
	if ipcDirPath == "" || !runningElevated() || serviceStopped() {
		return
	}
	gen := bumpSessionGen()
	sid, stable := stableSID(ipcSIDReader, 5, 300*time.Millisecond)
	if !stable {
		log.Printf("session_acl_unstable：会话 SID 连续 %d 轮读数不一致，临时只保留 SYSTEM/Administrators", 5)
		sid = ""
	}
	// aclx8（P1-L）：删除原来的"锁外快速判断"（sid == lastIPCSID && ipcListenerAlive()）。
	// 它在 ipcACLMu 之外读会话状态，与 hardenIPC 的写入构成真实数据竞争；
	// 而"同 SID 不轮换"已由 commitSessionAuthorization 在锁内依据可信实例状态完成，
	// 省这一次幂等写入没有收益。
	if err := commitSessionAuthorization(gen, sid); err == nil {
		if !stable {
			scheduleSessionRecheck(gen)
		}
		return
	} else if errors.Is(err, errStaleSessionGen) || errors.Is(err, errServiceStopped) {
		return
	} else {
		log.Printf("session_acl_update_failed：新会话授权失败: %v", err)
	}

	// 失败关闭：收紧成"只读管理通道"（事务内已把旧监听关掉）
	if err := commitSessionAuthorization(gen, ""); errors.Is(err, errStaleSessionGen) || errors.Is(err, errServiceStopped) {
		return
	} else if err != nil {
		log.Printf("session_acl_update_failed：收紧为 SYSTEM/Administrators 也失败: %v", err)
		closeIPCForUsers("DACL 收紧失败，暂停 IPC")
	} else {
		log.Printf("session_acl_closed：IPC 临时只允许 SYSTEM/Administrators")
	}
	scheduleSessionRecheck(gen)
}

func ipcListenerAlive() bool {
	ipcACLMu.Lock()
	defer ipcACLMu.Unlock()
	return ipcSrvRef != nil
}

// closeIPCForUsers 关闭监听并删除套接字文件：宁可没有 IPC，也不留可能带旧用户 ACE 的通道。
func closeIPCForUsers(reason string) {
	ipcACLMu.Lock()
	defer ipcACLMu.Unlock()
	closeIPCForUsersLocked(reason)
}

// closeIPCForUsersLocked 关闭监听 + 所有已建立的连接（P1-G：只关 listener 挡不住旧连接），
// 删除套接字文件，并同步 handler.ipc（P1-H：shutdown 读的是 h.ipc）。
func closeIPCForUsersLocked(reason string) {
	if ipcSrvRef != nil {
		if ipcSrvRef.srv != nil {
			_ = ipcSrvRef.srv.Close() // 关 listener 且立即终止活跃连接
		} else if ipcSrvRef.ln != nil {
			_ = ipcSrvRef.ln.Close()
		}
		ipcSrvRef = nil
	}
	if ipcSockPath != "" {
		_ = os.Remove(ipcSockPath)
	}
	if ipcHandler != nil {
		ipcHandler.setIPCServer(nil)
	}
	log.Printf("session_acl_closed：%s", reason)
}

// reopenIPCIfClosedLocked 在后台重试成功后重建监听（调用方必须已持有 ipcACLMu）。
//
// P1-E：一律使用本轮**已确认**的 sid；newIPCServer 先写并回读校验目录/套接字 DACL，
// 之后才 listen；任何一步失败它自己关监听、删套接字、把目录收回 SYSTEM/Admins。
// 不存在"监听已开、ACL 还没写"的窗口。
func reopenIPCIfClosedLocked(sid string) error {
	if serviceStopped() {
		return errServiceStopped // P1-K：Service 已停止，后台不得再创建监听
	}
	if ipcSrvRef != nil {
		return nil
	}
	if ipcHandler == nil || ipcSockPath == "" {
		return fmt.Errorf("IPC 句柄缺失，无法重开")
	}
	s, err := newIPCServer(ipcHandler, ipcSockPath, sid)
	if err != nil {
		return err
	}
	if !ipcHandler.setIPCServer(s) {
		// 注册被拒绝（Service 已停止）：把刚建好的实例立刻关掉，不留孤儿 Listener
		_ = s.srv.Close()
		_ = os.Remove(ipcSockPath)
		return errServiceStopped
	}
	ipcSrvRef = s
	go s.Run()
	return nil
}

// commitSessionAuthorization 是"会话授权 + 必要时轮换实例"的唯一事务入口（P1-I/P1-J）：
// 同一把锁、同一代次。监听已在跑：
//   - SID 未变 → 只写一次 ACL（幂等，不轮换连接）；
//   - SID 变化 → 先关闭旧实例（含所有活跃连接），再按新 SID 重建；
//   - ACL 写/回读失败 → 关闭监听，绝不让 ACL 状态不明的实例继续服务。
//
// 监听不在：由 newIPCServer 按已确认 SID 先授权、回读通过后才 listen。
// Service 已进入停止流程时一律拒绝（P1-K）。
func commitSessionAuthorization(gen uint64, sid string) error {
	ipcACLMu.Lock()
	defer ipcACLMu.Unlock()
	if serviceStopped() {
		return errServiceStopped
	}
	if atomic.LoadUint64(&sessionGen) != gen {
		return errStaleSessionGen
	}
	if ipcSrvRef != nil && getLastIPCSID() != sid {
		// P1-J：撤权/变更时旧连接也必须失效，不能只改 ACL
		closeIPCForUsersLocked("会话 SID 变更，轮换 IPC 实例")
	}
	if err := hardenIPCFn(ipcDirPath, ipcSockPath, sid); err != nil {
		if ipcSrvRef != nil {
			// ACL 状态无法确认：不能再让这个监听继续服务
			closeIPCForUsersLocked(fmt.Sprintf("DACL 更新失败，关闭监听: %v", err))
		}
		return err
	}
	if ipcSrvRef == nil {
		return reopenIPCIfClosedLocked(sid)
	}
	return nil
}

// ipcShutdown 在 Service 停止时作废代次并串行关闭 IPC（P1-K）：
// 先置 stopped（此后任何恢复/注册都被拒绝），再递增 generation 让在跑的旧任务失效，
// 最后在 ipcACLMu 内关闭监听与所有连接。调用方不得持有 h.mu（锁顺序见 setIPCServer）。
func ipcShutdown(reason string) {
	atomic.StoreInt32(&ipcStopped, 1)
	bumpSessionGen()
	ipcACLMu.Lock()
	defer ipcACLMu.Unlock()
	closeIPCForUsersLocked(reason)
}

// stableSID 连续两次读数一致才认为稳定；rounds 轮都不一致返回 ("", false)。
// 抽成纯函数是为了能确定性测试所有时序（A,A / A,B,B / A,B,C,D,E / A,空,空）。
func stableSID(read func() string, rounds int, gap time.Duration) (string, bool) {
	for i := 0; i < rounds; i++ {
		first := read()
		time.Sleep(gap)
		second := read()
		if first == second {
			return first, true
		}
	}
	return "", false
}

// ipcSIDReader 是 activeConsoleUserSID 的间接引用，测试里可替换成脚本化的序列。
var ipcSIDReader = activeConsoleUserSID

var (
	// recheckMu 保护调度状态；它不参与 DACL 写入，只是"任务队列"的锁。
	recheckMu  sync.Mutex
	recheckGen uint64 // 最新待处理代次；0 = 队列空
	recheckRun bool   // 是否已有调度器在跑

	// 以下三个可注入，供确定性单测替换（真实路径依次阻塞 2s、探测 300ms×3）。
	recheckPause    = func() { time.Sleep(2 * time.Second) }
	recheckProbe    = func() (string, bool) { return stableSID(ipcSIDReader, 3, 300*time.Millisecond) }
	recheckAttempts = 5
)

// scheduleSessionRecheck 是 generation-aware 的单一后台调度器（P1-F）：
// 只维护一个"最新代次"，新请求只更新它、不新起 goroutine；调度器每轮都取最新代次，
// 旧任务退出不会吞掉新代次的重试请求。
func scheduleSessionRecheck(gen uint64) {
	recheckMu.Lock()
	if gen > recheckGen {
		recheckGen = gen
	}
	if recheckRun {
		recheckMu.Unlock()
		return // 已有调度器在跑，它下一轮会读到最新代次
	}
	recheckRun = true
	recheckMu.Unlock()
	go recheckLoop()
}

func recheckLoop() {
	for {
		recheckMu.Lock()
		gen := recheckGen
		recheckMu.Unlock()
		if gen == 0 {
			recheckMu.Lock()
			if recheckGen == 0 {
				recheckRun = false
				recheckMu.Unlock()
				return
			}
			recheckMu.Unlock()
			continue
		}
		recheckOnce(gen)
		recheckMu.Lock()
		if recheckGen == gen {
			// 本轮就是最新请求：处理完就收工（含"5 次都失败"）
			recheckGen = 0
			recheckRun = false
			recheckMu.Unlock()
			return
		}
		// 期间来了更新的代次：接着处理它，旧结果不允许覆盖
		recheckMu.Unlock()
	}
}

// recheckOnce 对单个代次做最多 recheckAttempts 轮重试；返回是否已处理完该代次。
func recheckOnce(gen uint64) bool {
	for i := 0; i < recheckAttempts; i++ {
		recheckPause()
		if atomic.LoadUint64(&sessionGen) != gen {
			return true // 更新的会话事件接管，旧任务立即让位
		}
		sid, stable := recheckProbe()
		if !stable {
			continue
		}
		// 单一事务：已运行的就只写一次 ACL（失败即关监听），没运行的先授权再 listen。
		err := commitSessionAuthorization(gen, sid)
		if errors.Is(err, errStaleSessionGen) {
			return true
		}
		if err != nil {
			log.Printf("session_acl_update_failed（后台重试）: %v", err)
			continue
		}
		log.Printf("session_acl_recovered：%s", sid)
		return true
	}
	log.Printf("session_acl_unstable：后台重新核对 %d 次仍未恢复，继续保持收紧状态", recheckAttempts)
	return true
}

// hardenSnapshot 给事务快照文件本身设置精确 DACL（只有 SYSTEM/Administrators）。
// 只收紧父目录不够：文件可能带着创建时的继承 ACE 活到事务结束。
func hardenSnapshot(path string) error {
	if !runningElevated() {
		return nil
	}
	full := fileAllAccess
	want := []aclEntry{{sidSystem, full}, {sidAdmins, full}}
	if err := setExactDACL(path, want); err != nil {
		return fmt.Errorf("设置快照文件 DACL 失败: %w", err)
	}
	return verifyExactDACL(path, want)
}

// 保留 aclRejects 供旧日志/诊断引用，精确校验已改用 verifyExactDACL。
func aclRejects(acl string) string {
	for _, bad := range []string{`BUILTIN\Users`, `S-1-5-32-545`, `Everyone`, `S-1-1-0`,
		`Authenticated Users`, `S-1-5-11`, `INTERACTIVE`, `S-1-5-4`} {
		if strings.Contains(acl, bad) {
			return bad
		}
	}
	return ""
}


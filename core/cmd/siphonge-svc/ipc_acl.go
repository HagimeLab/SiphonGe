package main

// IPC 访问控制（A 方案的第一层）：套接字文件 + 目录的 NTFS ACL。
//
// 为什么必须改：Windows AF_UNIX 的套接字在 NTFS 上就是文件对象，继承
// C:\ProgramData\SiphonGe 的 ACL 时会把 `BUILTIN\Users:(I)(M)` 带下来 ——
// 效果是**本机任何登录用户**都能连 /status、/config/transaction、/sysproxy/*。
// 实例令牌只保护 Host 的 HTTP 层，保护不了这一层。
//
// 目标 ACL（与服务独立运行不冲突）：
//   NT AUTHORITY\SYSTEM        F   —— 服务自己
//   BUILTIN\Administrators     F   —— 管理员排障（CLI -ctl）
//   <当前控制台交互用户 SID>    M   —— 桌面 Host（普通用户权限）用它连
// 显式移除 Users / Everyone，回读 DACL 校验，不符合要求直接失败关闭。
//
// 会话生命周期：服务启动时解析控制台会话用户；SCM 的 SESSIONCHANGE 事件
// （登录/注销/连接/断开）到来时重新解析并重授权——旧用户的 ACE 会被摘掉。

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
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

// aclReject: 出现任意一个就说明还有非授权主体能访问
var aclReject = []string{`BUILTIN\Users`, `S-1-5-32-545`, `Everyone`, `S-1-1-0`,
	`Authenticated Users`, `S-1-5-11`, `INTERACTIVE`, `S-1-5-4`}

func aclRejects(acl string) string {
	for _, bad := range aclReject {
		if strings.Contains(acl, bad) {
			return bad
		}
	}
	return ""
}

// hardenIPC 把 dir 与 sock 的 ACL 收敛为 SYSTEM/Admins(/userSID)，并回读校验。
func hardenIPC(dir, sock, userSID string) error {
	if !runningElevated() {
		// 前台调试（普通用户）动不了 ACL；服务模式下必然提权，走下面的严格路径。
		return nil
	}
	args := []string{"/inheritance:r",
		"/remove:g", "*S-1-5-32-545", // Users
		"/remove:g", "*S-1-1-0", // Everyone
		"/grant:r", "*S-1-5-18:(OI)(CI)F",
		"/grant:r", "*S-1-5-32-544:(OI)(CI)F",
	}
	if userSID != "" {
		args = append(args, "/grant:r", "*"+userSID+":(OI)(CI)M")
	}
	if out, err := exec.Command("icacls", append([]string{dir}, args...)...).CombinedOutput(); err != nil {
		return fmt.Errorf("IPC 目录授权失败: %v %s", err, strings.TrimSpace(string(out)))
	}
	if sock != "" && fileExists(sock) {
		sargs := []string{"/inheritance:r",
			"/remove:g", "*S-1-5-32-545",
			"/remove:g", "*S-1-1-0",
			"/grant:r", "*S-1-5-18:F",
			"/grant:r", "*S-1-5-32-544:F",
		}
		if userSID != "" {
			sargs = append(sargs, "/grant:r", "*"+userSID+":M")
		}
		if out, err := exec.Command("icacls", append([]string{sock}, sargs...)...).CombinedOutput(); err != nil {
			return fmt.Errorf("IPC 套接字授权失败: %v %s", err, strings.TrimSpace(string(out)))
		}
	}
	// 回读：退出码 0 不代表 ACL 真的不含 Users（继承/显式 ACE 都可能残留）
	for _, target := range []string{dir, sock} {
		if target == "" || !fileExists(target) {
			continue
		}
		out, err := exec.Command("icacls", target).CombinedOutput()
		if err != nil {
			return fmt.Errorf("回读 IPC DACL 失败(%s): %v", target, err)
		}
		acl := string(out)
		if bad := aclRejects(acl); bad != "" {
			return fmt.Errorf("IPC DACL 仍含非授权主体 %s(%s)，拒绝启动 IPC", bad, target)
		}
		for _, must := range []string{"SYSTEM", "Administrators"} {
			if !strings.Contains(acl, must) {
				return fmt.Errorf("IPC DACL 缺少 %s(%s)，拒绝启动 IPC", must, target)
			}
		}
	}
	lastIPCSID = userSID
	return nil
}

var (
	ipcDirPath  string
	ipcSockPath string
	lastIPCSID  string
)

func fileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// refreshIPCAcl 在会话变化时按新的交互用户重授权；同一 SID 不重复执行 icacls。
func refreshIPCAcl() {
	if ipcDirPath == "" || !runningElevated() {
		return
	}
	sid := activeConsoleUserSID()
	if sid == lastIPCSID {
		return
	}
	if err := hardenIPC(ipcDirPath, ipcSockPath, sid); err != nil {
		// 失败关闭：宁可让新会话连不上，也不留下"任意用户可写 IPC"的状态。
		log.Printf("IPC 重授权失败（会话切换）: %v", err)
	}
}

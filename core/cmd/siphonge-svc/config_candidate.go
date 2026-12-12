//go:build windows

package main

// 候选配置目录与路径校验。
//
// 服务以 SYSTEM 运行，却接受"文件路径"作为配置事务的输入，这是最容易被滥用的入口：
// 只要路径可控，就等于让本机任意进程指挥 SYSTEM 去读任意文件，再把它写进系统代理配置。
// 因此候选路径必须被限制在一个明确目录内，并且拒绝目录穿越与 reparse point 绕过
// （junction / symlink 可以在"路径字符串看起来在目录内"的情况下指向别处）。
//
// 设计取舍：
//   - 只允许 .yaml/.yml、只允许普通文件、大小 1B..8MiB——配置是纯文本，超过这个量级
//     基本不是人手写的配置，而是误选了大文件。
//   - 只允许候选目录下的直接/间接子路径，不允许把候选目录本身当文件。
//   - 校验通过返回规范化绝对路径；调用方必须使用返回值，不要再用原始字符串。

import (
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const candidateMaxBytes = 8 << 20 // 8 MiB

// candidateDir 是 Host 暂存候选配置的地方：<data-dir>\candidates。
// 与 config/（last-good、backups、active.json）分开，避免候选文件混进"正式配置"目录。
func candidateDir() string {
	// store 在极少数单测里是 nil（只起 IPC 校验状态形状）；此时退回默认目录语义，
	// 不要在这里 panic——状态接口不能因为一个目录名把整个服务打成崩溃。
	if store == nil {
		return filepath.Join(os.Getenv("ProgramData"), "SiphonGe", "candidates")
	}
	return filepath.Join(store.dataDir(), "candidates")
}

// ensureCandidateDir 建目录并给 Users 写入权。
//
// 为什么需要 Users 写：GUI/桌面 Host 以普通用户运行，它负责"选文件 → 暂存候选"，
// 服务只负责消费候选。候选目录里放的是待校验的纯文本，校验与事务仍由 Service 完成；
// 目录本身不在 config/ 里，候选文件不会直接变成活动配置。
//
// 仅在提权（安装/服务启动）时收紧 ACL：普通用户前台调试时 icacls 会失败，
// 失败不应阻断启动，但必须留痕。
func ensureCandidateDir() error {
	if err := os.MkdirAll(candidateDir(), 0o755); err != nil {
		return fmt.Errorf("建候选目录失败: %w", err)
	}
	if !runningElevated() {
		return nil
	}
	if out, err := exec.Command("icacls", candidateDir(),
		"/grant", "*S-1-5-32-545:(OI)(CI)(W)", // Users：可在候选目录内建/改候选文件
		"/grant", "*S-1-5-18:(OI)(CI)F",
		"/grant", "*S-1-5-32-544:(OI)(CI)F",
	).CombinedOutput(); err != nil {
		return fmt.Errorf("候选目录授权失败: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// stageCandidateFromFile 把"候选目录之外"的文件复制成候选。
//
// 存在的理由：-apply-config 这类管理员命令行入口历史上接受任意路径。
// 与其为它开一条绕过校验的后门，不如在这里显式搬运一次——所有进事务的文件
// 都必须先成为候选，审计口径只有一条。
func stageCandidateFromFile(src string) (string, error) {
	if p, err := validateCandidatePath(src); err == nil {
		return p, nil
	}
	b, err := os.ReadFile(src)
	if err != nil {
		return "", fmt.Errorf("读不到配置文件: %w", err)
	}
	if len(b) == 0 {
		return "", fmt.Errorf("配置文件为空")
	}
	if len(b) > candidateMaxBytes {
		return "", fmt.Errorf("配置文件过大（%d 字节）", len(b))
	}
	if err := ensureCandidateDir(); err != nil {
		return "", err
	}
	name := fmt.Sprintf("cli-%s-%s", time.Now().Format("20060102-150405"), sanitizeCandidateName(filepath.Base(src)))
	dst := filepath.Join(candidateDir(), name)
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		return "", fmt.Errorf("写入候选失败（候选目录需可写）: %w", err)
	}
	log.Printf("已将 %s 复制为候选：%s", src, dst)
	return validateCandidatePath(dst)
}

// sanitizeCandidateName 只保留安全字符，避免用外部文件名做路径拼接。
func sanitizeCandidateName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == '.':
			b.WriteRune('-')
		}
	}
	out := b.String()
	if out == "" {
		out = "candidate"
	}
	if !strings.HasSuffix(strings.ToLower(out), ".yaml") && !strings.HasSuffix(strings.ToLower(out), ".yml") {
		out += ".yaml"
	}
	return out
}

// validateCandidatePath 校验"外部传入的候选配置路径"。
//
//	1) 必须是非空路径，且规范化后位于 candidateDir 之内（大小写不敏感）；
//	2) 扩展名 .yaml/.yml；
//	3) 从候选目录到目标逐级不得出现 reparse point；
//	4) 必须是普通文件，1B..8MiB，可读。
func validateCandidatePath(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", fmt.Errorf("候选配置路径为空")
	}
	if strings.ContainsRune(p, 0) {
		return "", fmt.Errorf("候选配置路径包含非法字符")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("规范化候选路径失败: %w", err)
	}
	root, err := filepath.Abs(candidateDir())
	if err != nil {
		return "", fmt.Errorf("规范化候选目录失败: %w", err)
	}
	abs, root = filepath.Clean(abs), filepath.Clean(root)

	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return "", fmt.Errorf("候选路径不在候选目录内")
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("候选路径不在候选目录内（%s）", root)
	}
	switch strings.ToLower(filepath.Ext(abs)) {
	case ".yaml", ".yml":
	default:
		return "", fmt.Errorf("候选配置必须是 .yaml/.yml 文件")
	}
	if err := rejectReparseChain(root, abs); err != nil {
		return "", err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("读不到候选配置: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("候选配置不是普通文件")
	}
	if fi.Size() <= 0 {
		return "", fmt.Errorf("候选配置是空文件")
	}
	if fi.Size() > candidateMaxBytes {
		return "", fmt.Errorf("候选配置过大（%d 字节，上限 %d）", fi.Size(), candidateMaxBytes)
	}
	return abs, nil
}

// rejectReparseChain 从 root 到 target 逐级检查 reparse point。
//
// 只检查目标文件本身不够：把 candidates\a 做成 junction 指向 C:\Windows，
// 再传 candidates\a\b.yaml，字符串校验全过，实际读的却是系统目录。
func rejectReparseChain(root, target string) error {
	chain := []string{target}
	for cur := filepath.Dir(target); ; cur = filepath.Dir(cur) {
		chain = append(chain, cur)
		if strings.EqualFold(cur, root) {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			// 走到卷根还没遇到 root：说明 root 本身都不在链上，直接拒绝。
			return fmt.Errorf("候选路径不在候选目录内")
		}
	}
	for _, p := range chain {
		fi, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("检查候选路径失败（%s）: %w", p, err)
		}
		if isReparsePoint(fi) {
			return fmt.Errorf("候选路径经过 reparse point（%s），拒绝", p)
		}
	}
	return nil
}

func isReparsePoint(fi os.FileInfo) bool {
	if fi.Mode()&os.ModeSymlink != 0 {
		return true
	}
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return d.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
	}
	return false
}

// ---- 候选快照：把"校验过的内容"和"事务真正用的内容"钉成同一份 ----
//
// 只做路径校验是不够的：validateCandidatePath 返回之后、事务读文件之前，
// 普通用户（候选目录是 Users 可写）可以把文件换掉，SYSTEM 就会执行一份没被诊断过的配置。
// 这里用三步把窗口关掉：
//   1) 以"拒绝写/删共享"的方式打开文件（别的进程改不了、删不掉），
//   2) 从同一个句柄读出全部内容并核对大小/属性/sha256，
//   3) 把内容落到 SYSTEM/Administrators 独占的快照目录，事务只认这份快照。

func txSnapshotDir() string {
	if store == nil {
		return filepath.Join(os.Getenv("ProgramData"), "SiphonGe", "state", "tx-snapshots")
	}
	return filepath.Join(store.dir, "tx-snapshots")
}

func ensureTxSnapshotDir() error {
	dir := txSnapshotDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("建事务快照目录失败: %w", err)
	}
	if !runningElevated() {
		return nil
	}
	// 先摘继承，再显式删掉 Users 上可能已存在的显式 ACE，最后只授 SYSTEM/Administrators。
	if out, err := exec.Command("icacls", dir,
		"/inheritance:r",
		"/remove:g", "*S-1-5-32-545", // 显式移除 Users（继承摘除不会清掉显式 ACE）
		"/grant:r", "*S-1-5-18:(OI)(CI)F", // SYSTEM
		"/grant:r", "*S-1-5-32-544:(OI)(CI)F", // Administrators
	).CombinedOutput(); err != nil {
		return fmt.Errorf("事务快照目录授权失败: %v %s", err, strings.TrimSpace(string(out)))
	}
	// 回读 DACL 并校验：只看命令退出码不够，ACL 可能被继承/显式 ACE 弄回 Users。
	out, err := exec.Command("icacls", dir).CombinedOutput()
	if err != nil {
		return fmt.Errorf("回读事务快照目录 DACL 失败: %v", err)
	}
	acl := string(out)
	for _, bad := range []string{`BUILTIN\Users`, `S-1-5-32-545`, `Everyone`, `S-1-1-0`, `Authenticated Users`, `S-1-5-11`} {
		if strings.Contains(acl, bad) {
			return fmt.Errorf("事务快照目录 DACL 仍包含 %s，拒绝在不可信目录里写快照", bad)
		}
	}
	for _, must := range []string{`SYSTEM`, `Administrators`} {
		if !strings.Contains(acl, must) {
			return fmt.Errorf("事务快照目录 DACL 缺少 %s，拒绝继续", must)
		}
	}
	return nil
}

// snapshotCandidate 读取候选并生成不可变快照，返回快照内容与快照路径。
//
// expectedSHA 非空时（Host 会把"诊断时那份内容"的 sha256 传进来），
// 只要实际内容与诊断内容不一致就直接拒绝——宁可让用户重新导入，也不执行没诊断过的配置。
func snapshotCandidate(p, expectedSHA string) (data []byte, snapshotPath string, err error) {
	data, err = readCandidateLocked(p)
	if err != nil {
		return nil, "", err
	}
	sum := sha256Hex(data)
	if expectedSHA != "" && !strings.EqualFold(expectedSHA, sum) {
		return nil, "", fmt.Errorf("候选内容在诊断后发生变化（诊断 sha=%s，当前 sha=%s），拒绝执行", shortSHA(expectedSHA), shortSHA(sum))
	}
	if err := ensureTxSnapshotDir(); err != nil {
		return nil, "", err
	}
	snapshotPath = filepath.Join(txSnapshotDir(), fmt.Sprintf("tx-%s-%s.yaml", shortSHA(sum), time.Now().Format("20060102-150405.000")))
	if err := os.WriteFile(snapshotPath, data, 0o600); err != nil {
		return nil, "", fmt.Errorf("写事务快照失败: %w", err)
	}
	return data, snapshotPath, nil
}

// readCandidateLocked 校验并以"拒绝写/删共享"的方式打开候选，从同一句柄读完全部内容。
func readCandidateLocked(p string) ([]byte, error) {
	abs, err := validateCandidatePath(p)
	if err != nil {
		return nil, err
	}
	ptr, err := syscall.UTF16PtrFromString(abs)
	if err != nil {
		return nil, fmt.Errorf("候选路径无法转换为 Windows 路径: %w", err)
	}
	// FILE_SHARE_READ：只允许别人读；写、删都会被共享冲突挡在门外。
	h, err := syscall.CreateFile(ptr, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil,
		syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("打开候选配置失败: %w", err)
	}
	f := os.NewFile(uintptr(h), abs)
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("读取候选属性失败: %w", err)
	}
	if isReparsePoint(fi) {
		return nil, fmt.Errorf("候选配置是 reparse point，拒绝")
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("候选配置不是普通文件")
	}
	if fi.Size() <= 0 || fi.Size() > candidateMaxBytes {
		return nil, fmt.Errorf("候选配置大小异常（%d 字节）", fi.Size())
	}
	data, err := io.ReadAll(io.LimitReader(f, candidateMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取候选配置失败: %w", err)
	}
	if len(data) == 0 || len(data) > candidateMaxBytes {
		return nil, fmt.Errorf("候选配置大小异常（%d 字节）", len(data))
	}
	return data, nil
}

func shortSHA(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}



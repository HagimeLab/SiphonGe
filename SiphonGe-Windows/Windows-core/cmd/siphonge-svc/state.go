//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/HagimeLab/SiphonGe/internal/sysproxy"

	"golang.org/x/sys/windows"
)

// stateStore 统一管理服务运行期状态目录（默认 %ProgramData%\SiphonGe\state）。
//
// 为什么不能把状态文件放在 exe 同目录：
//   - 升级/重装会覆盖或清空程序目录，尚未还原的网络快照会随之丢失；
//   - Program Files 对普通用户只读，写状态要抬权限；
//   - 服务重装、多版本回滚时同一份快照可能被不同实例读到。
//
// 目录里各个文件职责独立，不做"全局网络快照"：
//
//	sysproxy.snapshot      系统代理还原点（带版本 + 校验）
//	tun.state              内核自己维护的 TUN 开关状态
//	service.state          服务自身的运行标记（用于重启后识别上次是否在跑）
//	recovery.state         故障恢复计数与最后故障原因
//	transaction.journal    配置事务日志（阶段 3 使用）
const stateVersion = 1

// removeFile 是"删状态文件"的唯一入口，抽成变量是为了让测试能注入删除失败：
// 删除失败的处理路径（保留日志、标记陈旧）必须在真实环境之外也能被验证。
var removeFile = os.Remove

type stateStore struct {
	dir string
}

func newStateStore(dir string) *stateStore { return &stateStore{dir: dir} }

func (s *stateStore) sysproxyPath() string { return filepath.Join(s.dir, "sysproxy.snapshot") }
func (s *stateStore) tunStatePath() string { return filepath.Join(s.dir, "tun.state") }
func (s *stateStore) serviceStatePath() string {
	return filepath.Join(s.dir, "service.state")
}
func (s *stateStore) recoveryStatePath() string {
	return filepath.Join(s.dir, "recovery.state")
}
func (s *stateStore) journalPath() string { return filepath.Join(s.dir, "transaction.journal") }

// tunTxPath 是 TUN 安全事务的日志：存在即代表"上次事务没走完"，服务重启时据此回滚。
func (s *stateStore) tunTxPath() string { return filepath.Join(s.dir, "tun.transaction") }

// tunLastPath 保存最近一次 TUN 事务报告，给 GUI/诊断用（不参与恢复判断）。
func (s *stateStore) tunLastPath() string { return filepath.Join(s.dir, "tun.last.json") }

// tunFailPath 是内核自愈失败时写的记录（R3）。服务只读它，用来把 readiness
// 标成 degraded；用户重新开启 TUN 成功（事务提交）时删掉。
func (s *stateStore) tunFailPath() string { return filepath.Join(s.dir, "tun.lastfail.json") }

// ---- 配置事务相关路径 ----
//
// 配置与状态分开存放：state\ 是运行期还原点，config\ 是用户可理解的配置与备份。
func (s *stateStore) dataDir() string { return filepath.Dir(s.dir) }

func (s *stateStore) configDir() string      { return filepath.Join(s.dataDir(), "config") }
func (s *stateStore) configBackups() string  { return filepath.Join(s.configDir(), "backups") }
func (s *stateStore) configLastGood() string { return filepath.Join(s.configDir(), "last-good.yaml") }
func (s *stateStore) configMetaPath() string { return filepath.Join(s.configDir(), "active.json") }
func (s *stateStore) configTxPath() string   { return filepath.Join(s.dir, "config.transaction") }
func (s *stateStore) configLastPath() string { return filepath.Join(s.dir, "config.last.json") }

// ensure 建目录并收紧 ACL。
//
// SYSTEM 与 Administrators 全权，Users 只读：普通用户（GUI）能看状态，
// 但不能改还原点——否则一次越权写就能让服务在下次启动时"还原"到攻击者指定的代理。
func (s *stateStore) ensure() error {
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return fmt.Errorf("创建状态目录失败: %w", err)
	}
	if !runningElevated() {
		// 前台调试（普通用户）时不动 ACL：icacls 先摘继承再授权，
		// 中途失败会把自己的目录锁死，比权限不理想更麻烦。
		log.Printf("非管理员身份运行，跳过状态目录 ACL 收紧: %s", s.dir)
		return nil
	}
	if err := tightenACL(s.dir); err != nil {
		// 非管理员前台运行时收紧 ACL 会失败，状态目录仍可用，只是权限不理想。
		log.Printf("收紧状态目录权限失败（继续运行）: %v", err)
	}
	return nil
}

// tightenACL 把目录权限收敛成 SYSTEM/Administrators 全权 + Users 只读，
// 并让**已有子项重新继承**这套权限。
//
// 这里踩过一个坑，必须记住：不能对文件用 `icacls /T /grant:r "...(OI)(CI)F"`。
// (OI)(CI) 是"仅继承"标志，落到文件上会生成一条不对该文件生效的 ACE；
// 再叠加 /inheritance:r，文件就变成"空 DACL"——谁都读不了，包括 Users。
// 正确做法分两步：目录上设可继承 ACL，然后对子项 /reset 让它们继承下来。
func tightenACL(dir string) error {
	out, err := exec.Command("icacls", dir,
		"/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F", // SYSTEM
		"/grant:r", "*S-1-5-32-544:(OI)(CI)F", // Administrators
		"/grant:r", "*S-1-5-32-545:(OI)(CI)R", // Users
	).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v %s", err, strings.TrimSpace(string(out)))
	}
	// 已有子项（旧备份、last-good、active.json）统一重置为继承目录 ACL。
	// 目录为空时 `dir\*` 匹配不到东西，icacls 返回非零，忽略即可。
	out, err = exec.Command("icacls", filepath.Join(dir, "*"), "/reset", "/T", "/C").CombinedOutput()
	if err != nil && !strings.Contains(strings.ToLower(string(out)), "processed 0") {
		return fmt.Errorf("子项权限重置失败: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ensureConfigDirs 建配置目录与备份目录，并按状态目录同等标准收紧权限。
//
// 配置目录里放的是订阅配置与历史备份——它们含节点凭证、订阅地址和密钥，
// 保护级别不能低于还原快照。config 与 backups 分别收紧：父目录 ACL 正确
// 不代表子目录里的旧文件也正确。
// 失败必须向上报错：配置事务调用方会在动手改网络之前拿到错误，
// 而不是在一份"看起来初始化过了"的目录上继续。
func (s *stateStore) ensureConfigDirs() error {
	for _, d := range []string{s.configDir(), s.configBackups()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("创建配置目录失败: %w", err)
		}
	}
	if !runningElevated() {
		log.Printf("非管理员身份运行，跳过配置目录 ACL 收紧: %s", s.configDir())
		return nil
	}
	for _, d := range []string{s.configDir(), s.configBackups()} {
		if err := tightenACL(d); err != nil {
			return fmt.Errorf("收紧目录权限失败（%s）: %w", d, err)
		}
	}
	// last-good / active.json 由父目录继承即可；这里只做一次可读性自检，
	// 免得再出现"ACL 收紧成空 DACL、连读都读不了"的静默故障。
	for _, f := range []string{s.configLastGood(), s.configMetaPath()} {
		if _, err := os.Stat(f); err != nil {
			continue
		}
		if _, err := os.ReadFile(f); err != nil {
			return fmt.Errorf("配置文件 ACL 收紧后不可读（%s）: %w", f, err)
		}
	}
	return nil
}

// runningElevated 判断当前进程是否具备管理员（或 SYSTEM）权限。
//
// 注意：不能只看 TokenElevation。UAC 的"提标志"只对交互式管理员账户有意义，
// LocalSystem 的令牌常年报 TokenElevation=0，导致服务里所有"提权才收紧 ACL"的
// 逻辑被静默跳过（本机 ipcacl1 实测踩到：服务是 SYSTEM，快照目录却仍是
// BUILTIN\Users 继承权限）。这里补上"令牌用户就是 SYSTEM"的判定。
func runningElevated() bool {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return false
	}
	defer tok.Close()
	if tokenUserSID(tok) == "S-1-5-18" {
		return true
	}
	var elevated uint32
	var n uint32
	if err := windows.GetTokenInformation(tok, windows.TokenElevation,
		(*byte)(unsafe.Pointer(&elevated)), 4, &n); err != nil {
		return false
	}
	return elevated != 0
}

// snapshotEnvelope 是所有落盘状态的统一外壳：版本号 + 时间 + 校验和 + 载荷。
//
// 校验和的意义不是防篡改（本地管理员本来就能改），而是防"半写坏"和"跨版本误读"：
// 断电写一半、手工编辑坏一行、旧版本格式当成新版本用，这三种都会让还原动作
// 作用到错误的网络状态上，比不还原更糟。
type snapshotEnvelope struct {
	Version int             `json:"version"`
	SavedAt string          `json:"saved_at"`
	SHA256  string          `json:"sha256"`
	Payload json.RawMessage `json:"payload"`
}

func (s *stateStore) writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // rename 成功时这里是空操作
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path) // Windows 上 os.Rename 走 MoveFileEx(REPLACE_EXISTING)
}

// compactJSON 去掉 JSON 空白，作为哈希的稳定输入。
func compactJSON(b []byte) []byte {
	var buf bytes.Buffer
	if err := json.Compact(&buf, b); err != nil {
		return b
	}
	return buf.Bytes()
}

// sealJSON 把任意载荷封进带版本与校验的信封。
//
// 校验值算在**紧凑化之后**的载荷上：信封用缩进格式落盘便于人工排查，
// 而 json.MarshalIndent 会重排 RawMessage 内部的空白，直接对原始字节取哈希
// 会在读回时对不上。两个方向都先紧凑化，哈希才稳定。
func sealJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	payload := compactJSON(raw)
	sum := sha256.Sum256(payload)
	env := snapshotEnvelope{
		Version: stateVersion,
		SavedAt: time.Now().Format(time.RFC3339),
		SHA256:  hex.EncodeToString(sum[:]),
		Payload: payload,
	}
	b, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// openEnvelope 校验信封；返回载荷与"是否旧格式（无信封）"。
func openEnvelope(data []byte) (payload []byte, legacy bool, err error) {
	var env snapshotEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, false, fmt.Errorf("状态文件不是合法 JSON: %w", err)
	}
	if env.Version == 0 || len(env.Payload) == 0 {
		return data, true, nil // 旧版裸状态，交给调用方按原结构解析
	}
	if env.Version > stateVersion {
		return nil, false, fmt.Errorf("状态文件版本 %d 高于当前支持 %d，拒绝解读", env.Version, stateVersion)
	}
	sum := sha256.Sum256(compactJSON(env.Payload))
	if got := hex.EncodeToString(sum[:]); got != env.SHA256 {
		return nil, false, fmt.Errorf("状态文件校验失败（期望 %s，实际 %s）", env.SHA256, got)
	}
	return env.Payload, false, nil
}

func (s *stateStore) saveSysproxy(st sysproxy.State) error {
	b, err := sealJSON(st)
	if err != nil {
		return err
	}
	return s.writeAtomic(s.sysproxyPath(), b)
}

// loadSysproxy 读取系统代理还原点。
//
// 旧格式（裸 State JSON）仍然接受，并立即以新格式重写一次——迁移只发生一次，
// 之后所有读取都走版本与校验。
func (s *stateStore) loadSysproxy() (sysproxy.State, error) {
	var st sysproxy.State
	b, err := os.ReadFile(s.sysproxyPath())
	if err != nil {
		return st, err
	}
	payload, legacy, err := openEnvelope(b)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(payload, &st); err != nil {
		return st, fmt.Errorf("解析代理快照失败: %w", err)
	}
	if legacy {
		if err := s.saveSysproxy(st); err != nil {
			log.Printf("代理快照升级为带校验格式失败（不影响本次还原）: %v", err)
		} else {
			log.Printf("代理快照已从旧格式升级: %s", s.sysproxyPath())
		}
	}
	return st, nil
}

// sysproxySnapshotInfo 给 /status 用：GUI 能显示还原点是否可信。
type sysproxySnapshotInfo struct {
	Path    string `json:"path"`
	Exists  bool   `json:"exists"`
	Valid   bool   `json:"valid"`
	Version int    `json:"version"`
	SavedAt string `json:"saved_at,omitempty"`
	Error   string `json:"error,omitempty"`
}

func (s *stateStore) sysproxySnapshotInfo() sysproxySnapshotInfo {
	info := sysproxySnapshotInfo{Path: s.sysproxyPath()}
	b, err := os.ReadFile(info.Path)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	info.Exists = true
	var env snapshotEnvelope
	if err := json.Unmarshal(b, &env); err == nil && env.Version > 0 {
		info.Version = env.Version
		info.SavedAt = env.SavedAt
	}
	if _, _, err := openEnvelope(b); err != nil {
		info.Error = err.Error()
		return info
	}
	info.Valid = true
	return info
}

// migrateLegacy 把旧版本的"exe 同目录"状态搬到状态目录，只搬一次。
//
// 先复制成新格式并校验，成功后才把旧文件改名作废；中途失败就保持原样，
// 让下次启动再试，绝不在迁移失败时丢掉唯一一份可还原的快照。
func (s *stateStore) migrateLegacy(exeDir string) {
	s.migrateSysproxy(filepath.Join(exeDir, "sysproxy-state.json"))
	s.migrateFile(filepath.Join(exeDir, "siphonge-tun.state"), s.tunStatePath())
}

func (s *stateStore) migrateSysproxy(old string) {
	if _, err := os.Stat(s.sysproxyPath()); err == nil {
		return // 新位置已有，不覆盖
	}
	b, err := os.ReadFile(old)
	if err != nil {
		return
	}
	var st sysproxy.State
	if err := json.Unmarshal(b, &st); err != nil {
		log.Printf("旧代理快照无法解析，跳过迁移: %v", err)
		return
	}
	if err := s.saveSysproxy(st); err != nil {
		log.Printf("旧代理快照迁移失败（保留原文件）: %v", err)
		return
	}
	_ = os.Rename(old, old+".migrated")
	log.Printf("代理快照已迁移到状态目录: %s", s.sysproxyPath())
}

func (s *stateStore) migrateFile(old, dst string) {
	if _, err := os.Stat(dst); err == nil {
		return
	}
	b, err := os.ReadFile(old)
	if err != nil {
		return
	}
	if err := s.writeAtomic(dst, b); err != nil {
		log.Printf("迁移 %s 失败: %v", old, err)
		return
	}
	_ = os.Rename(old, old+".migrated")
	log.Printf("状态文件已迁移: %s -> %s", old, dst)
}

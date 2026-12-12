//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TUN 安全事务。
//
// 背景：TUN 是唯一能真正把机器网络"接走"的操作——起 wintun 适配器、改路由表、
// 让所有流量改走内核。它成功时用户无感，失败时用户直接断网，而且断网这件事
// 会连带切断"用界面点回去"的操作路径。所以这里不做"点一下试试"，而是按事务处理：
//
//	1. 先在磁盘上落一条"事务未完成"的日志（服务被强杀也能在下次启动收尾）；
//	2. 再开 TUN；
//	3. 在确认窗口内做真实健康检查（设备在、内核认为开着、经过代理真的能出网）；
//	4. 全部通过才算提交；超时/任一检查失败就回滚；
//	5. 回滚幂等，且只关本次开的 TUN，不动用户的系统代理与其它网络设置。
//
// 确认窗口（默认 10s）是"必须拿到证据"的期限，不是"无条件关机"的定时器：
// 证据齐了就提前提交，没齐就回滚。

const (
	txPhasePreparing   = "PREPARING"
	txPhaseApplying    = "APPLYING"
	txPhaseVerifying   = "VERIFYING"
	txPhaseCommitted   = "COMMITTED"
	txPhaseRollingBack = "ROLLING_BACK"
	txPhaseRolledBack  = "ROLLED_BACK"
	txPhaseFailed      = "FAILED"

	defaultConfirmSeconds = 10
)

// tunTxMu 保证同一时刻只有一个 TUN 事务：两个并发事务会互相把对方的 TUN 关掉。
var tunTxMu sync.Mutex

type tunStep struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
	Ms     int64  `json:"ms"`
}

type tunTxReport struct {
	ID        string    `json:"id"`
	Phase     string    `json:"phase"`
	DryRun    bool      `json:"dry_run"`
	StartedAt string    `json:"started_at"`
	Deadline  string    `json:"deadline,omitempty"`
	Steps     []tunStep `json:"steps"`
	Result    string    `json:"result"` // committed / rolled_back / failed
	Error     string    `json:"error,omitempty"`
}

func newTxID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return time.Now().Format("20060102-150405") + "-" + hex.EncodeToString(b)
}

func (r *tunTxReport) step(name string, started time.Time, ok bool, detail string) {
	r.Steps = append(r.Steps, tunStep{
		Name: name, OK: ok, Detail: detail, Ms: time.Since(started).Milliseconds(),
	})
}

func (s *stateStore) saveTx(r *tunTxReport) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return s.writeAtomic(s.tunTxPath(), append(b, '\n'))
}

func (s *stateStore) saveTxLast(r *tunTxReport) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return
	}
	_ = s.writeAtomic(s.tunLastPath(), append(b, '\n'))
}

func (s *stateStore) loadTx() (*tunTxReport, error) {
	b, err := os.ReadFile(s.tunTxPath())
	if err != nil {
		return nil, err
	}
	var r tunTxReport
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// lastTunTx 供 IPC 查询：没有历史就返回 null。
func (s *stateStore) lastTunTx() *tunTxReport {
	b, err := os.ReadFile(s.tunLastPath())
	if err != nil {
		return nil
	}
	var r tunTxReport
	if err := json.Unmarshal(b, &r); err != nil {
		return nil
	}
	return &r
}

// adapterExists 判断某个网络适配器（按显示名）是否已出现。
// 用系统适配器表而不是"接口能 ping 通"：wintun 建好后即使路由还没生效，
// 适配器本身一定在，这是最早期、最稳定的观察点。
func adapterExists(name string) (bool, string) {
	// 用 uint64 切片当缓冲区：IpAdapterAddresses 要求 8 字节对齐，
	// [16*1024]byte 的 &buf[0] 只有 1 字节对齐，-race 的 checkptr 会直接 fatal。
	buf := make([]uint64, 16*1024/8)
	size := uint32(len(buf) * 8)
	first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
	err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
		windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER,
		0, first, &size)
	if err != nil {
		return false, "读取适配器表失败: " + err.Error()
	}
	for a := first; a != nil; a = a.Next {
		if windows.UTF16PtrToString(a.FriendlyName) == name {
			return true, "适配器 " + name + " 已存在"
		}
	}
	return false, "适配器表中没有 " + name
}

// probeThroughProxy 走一遍真实 HTTP：这是"代理到底通不通"唯一可信的判据。
// 只看 /configs 里的 enable=true 是不够的——那只是内核自己的记账。
func probeThroughProxy(port int, timeout time.Duration) error {
	if port <= 0 {
		return fmt.Errorf("内核端口未知")
	}
	proxyURL := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", fmt.Sprint(port))}
	cli := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
	}
	resp, err := cli.Get("https://www.gstatic.com/generate_204")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("探测返回 %d", resp.StatusCode)
	}
	return nil
}

// runTunTransaction 是 TUN 安全事务主体。dryRun=true 时只做前置检查，不动网络。
func (h *handler) runTunTransaction(confirm time.Duration, dryRun bool) (*tunTxReport, error) {
	if confirm <= 0 {
		confirm = defaultConfirmSeconds * time.Second
	}
	rep := &tunTxReport{
		ID:        newTxID(),
		Phase:     txPhasePreparing,
		DryRun:    dryRun,
		StartedAt: time.Now().Format(time.RFC3339),
	}
	if err := store.ensure(); err != nil {
		return rep, err
	}

	// 0) 事务日志先落盘：从这一刻起，任何异常退出都会被下次启动识别为"未完成"。
	if !dryRun {
		if err := store.saveTx(rep); err != nil {
			return rep, fmt.Errorf("写事务日志失败，拒绝在无回滚保障的情况下开 TUN: %w", err)
		}
	}

	// 1) 前置检查：内核在线、当前 TUN 必须是关的（不允许在已开启的 TUN 上叠测试）。
	t := time.Now()
	cfg, err := h.core().configs()
	if err != nil {
		rep.step("前置:内核可达", t, false, err.Error())
		rep.Phase, rep.Result = txPhaseFailed, "failed"
		rep.Error = err.Error()
		_ = store.saveTx(rep)
		store.saveTxLast(rep)
		return rep, err
	}
	rep.step("前置:内核可达", t, true, fmt.Sprintf("port=%d", cfg.MixedPort))

	t = time.Now()
	if cfg.Tun.Enable {
		msg := "TUN 当前已是开启状态，拒绝在现有 TUN 上做安全测试（先关闭再测）"
		rep.step("前置:TUN 未开启", t, false, msg)
		rep.Phase, rep.Result, rep.Error = txPhaseFailed, "failed", msg
		_ = store.saveTx(rep)
		store.saveTxLast(rep)
		return rep, fmt.Errorf("%s", msg)
	}
	rep.step("前置:TUN 未开启", t, true, "device="+cfg.Tun.Device)

	// 2) 基线：开 TUN 之前代理必须本来就是通的。
	//    否则回滚后"还是不通"，会把网络问题记到 TUN 头上，也失去对照。
	t = time.Now()
	if err := probeThroughProxy(cfg.MixedPort, 6*time.Second); err != nil {
		rep.step("基线:开 TUN 前代理可用", t, false, err.Error())
		rep.Phase, rep.Result, rep.Error = txPhaseFailed, "failed", "基线代理不通: "+err.Error()
		_ = store.saveTx(rep)
		store.saveTxLast(rep)
		return rep, fmt.Errorf("基线代理不通: %w", err)
	}
	rep.step("基线:开 TUN 前代理可用", t, true, "gstatic 204")

	if dryRun {
		rep.Phase = txPhaseCommitted
		rep.Result = "dry_run"
		rep.step("dry-run:未改动网络", time.Now(), true, "只做前置与基线检查")
		store.saveTxLast(rep)
		return rep, nil
	}

	// 3) 开 TUN（这一步会创建 wintun 适配器并改路由，是真正的危险动作）。
	rep.Phase = txPhaseApplying
	rep.Deadline = time.Now().Add(confirm).Format(time.RFC3339)
	_ = store.saveTx(rep)
	faultHold("tun-apply-hold") // 测试钩子：在开 TUN 之前被强杀，重启必须让 TUN 保持关闭

	t = time.Now()
	if err := h.core().setTUN(true); err != nil {
		rep.step("应用:开启 TUN", t, false, err.Error())
		rollbackTun(h, rep, "开启失败: "+err.Error())
		return rep, err
	}
	rep.step("应用:开启 TUN", t, true, "内核已接受")

	// 4) 确认窗口：必须拿到三项证据，早拿到就早提交。
	rep.Phase = txPhaseVerifying
	_ = store.saveTx(rep)
	deadline := time.Now().Add(confirm)
	var lastErr error
	attempts := 0
	for {
		attempts++
		ok, detail := tunEvidence(h, cfg.MixedPort)
		if ok {
			rep.step("验证:设备+内核+真实出网", time.Now(), true,
				fmt.Sprintf("第 %d 次即通过：%s", attempts, detail))
			rep.Phase = txPhaseCommitted
			rep.Result = "committed"
			_ = removeFile(store.tunTxPath())
			// 用户重新把 TUN 开起来并验证通过：上一次"自愈失败"的记录不再代表现状，
			// 留着会让 GET /status 永远报 degraded。
			_ = removeFile(store.tunFailPath())
			store.saveTxLast(rep)
			log.Printf("TUN 安全事务 %s 已提交（%d 次探针）：%s", rep.ID, attempts, detail)
			return rep, nil
		}
		lastErr = fmt.Errorf("第 %d 次未通过: %s", attempts, detail)
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}

	rep.step("验证:设备+内核+真实出网", time.Now(), false, lastErr.Error())
	rollbackTun(h, rep, "确认窗口内未取得健康证据: "+lastErr.Error())
	return rep, fmt.Errorf("TUN 未通过健康检查，已回滚: %w", lastErr)
}

// tunEvidence 是三项证据的合集：适配器在、内核认为开着、经过代理真的能出网。
func tunEvidence(h *handler, port int) (bool, string) {
	cfg, err := h.core().configs()
	if err != nil {
		return false, "内核不可达: " + err.Error()
	}
	if !cfg.Tun.Enable {
		return false, "内核仍报告 tun.enable=false"
	}
	if ok, detail := adapterExists(cfg.Tun.Device); !ok {
		return false, detail
	}
	if err := probeThroughProxy(port, 5*time.Second); err != nil {
		return false, "经代理出网失败: " + err.Error()
	}
	return true, fmt.Sprintf("device=%s 已就绪，代理出网正常", cfg.Tun.Device)
}

// rollbackTun 幂等回滚：关 TUN → 复核内核状态 → 清事务日志。
// 重复调用安全；只动 TUN，不碰系统代理与用户路由偏好。
func rollbackTun(h *handler, rep *tunTxReport, reason string) {
	rep.Phase = txPhaseRollingBack
	rep.Error = reason
	_ = store.saveTx(rep)

	t := time.Now()
	err := h.core().setTUN(false)
	rep.step("回滚:关闭 TUN", t, err == nil, errText(err))
	if err != nil {
		// 关不掉是严重状态：保留事务日志，下次服务启动会再试一次。
		rep.Phase, rep.Result = txPhaseFailed, "failed"
		store.saveTxLast(rep)
		log.Printf("TUN 回滚失败（%s），事务日志保留待下次启动重试: %v", rep.ID, err)
		return
	}

	t = time.Now()
	cfg, cerr := h.core().configs()
	ok := cerr == nil && !cfg.Tun.Enable
	rep.step("回滚:复核 tun.enable=false", t, ok, cmpDetail(cerr, cfg.Tun.Enable))
	if !ok {
		rep.Phase, rep.Result = txPhaseFailed, "failed"
		store.saveTxLast(rep)
		log.Printf("TUN 回滚后复核未通过（%s）: %s", rep.ID, rep.Error)
		return
	}

	rep.Phase = txPhaseRolledBack
	rep.Result = "rolled_back"
	if err := removeFile(store.tunTxPath()); err != nil && !os.IsNotExist(err) {
		rep.Result = "rolled_back_journal_stale"
		rep.Error += "；事务日志清理失败: " + err.Error()
		log.Printf("TUN 回滚成功但事务日志清理失败: %v", err)
	}
	store.saveTxLast(rep)
	log.Printf("TUN 安全事务 %s 已回滚：%s", rep.ID, reason)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func cmpDetail(err error, enabled bool) string {
	if err != nil {
		return "复核读取失败: " + err.Error()
	}
	if enabled {
		return "tun.enable 仍为 true"
	}
	return "tun.enable=false"
}

// recoverTunTransaction 在服务启动时收尾上次没走完的 TUN 事务。
//
// 关键点：**必须在启动内核之前**把 TUN 开关状态改成 false。
// 内核会按 tun.state 自动恢复上次的 TUN，如果事务其实是回滚到一半被打断，
// 直接启动内核等于把用户重新塞回那张可能已经坏掉的网络里。
func recoverTunTransaction() { recoverTunTransactionAt(store, opt.tunState) }

// recoverTunTransactionAt 是可测试的实现：注入状态目录与 tun.state 路径。
//
// 恢复的唯一正确顺序是"写 → 回读校验 → 才清日志"：
//   - 写失败：日志必须留着。下次启动还能再试，而此时内核一旦起来就可能读到 enable=true。
//   - 写成功但内容不对（半写、被别的进程改回 true）：同样算失败，日志继续留。
//   - 只有回读到 enable=false 才算恢复完成，这时删日志才是安全的。
//
// 清日志失败不算恢复失败（状态已经安全），但必须记录，让下一次启动知道"日志是陈旧的"。
func recoverTunTransactionAt(st *stateStore, tunStatePath string) {
	rep, err := st.loadTx()
	if err != nil {
		return
	}
	log.Printf("发现未完成的 TUN 事务 %s（phase=%s），按失败处理并回滚", rep.ID, rep.Phase)
	markTunRecoveryFailed := func(stage string, cause error) {
		rep.Phase, rep.Result = txPhaseFailed, "failed"
		rep.Error = fmt.Sprintf("服务重启时重置 tun.state 失败（%s），保留事务日志待下次启动重试: %v", stage, cause)
		rep.Steps = append(rep.Steps, tunStep{Name: "恢复:启动前重置 tun.state", OK: false, Detail: rep.Error})
		// 保留（或重写）事务日志：它现在是唯一的恢复依据。
		if err := st.saveTx(rep); err != nil {
			log.Printf("重写 TUN 事务日志失败（原日志仍在）: %v", err)
		}
		st.saveTxLast(rep)
		log.Printf("TUN 恢复未完成（%s）: %v", stage, cause)
	}

	if err := st.writeAtomic(tunStatePath, []byte("{\"enable\":false}\n")); err != nil {
		markTunRecoveryFailed("写入", err)
		return
	}
	if err := verifyTunDisabled(tunStatePath); err != nil {
		markTunRecoveryFailed("回读校验", err)
		return
	}

	rep.Phase, rep.Result = txPhaseRolledBack, "rolled_back"
	rep.Error = "服务重启时发现未完成事务，已按失败回滚（内核启动前已重置并校验 tun.state）"
	rep.Steps = append(rep.Steps, tunStep{Name: "恢复:启动前重置 tun.state", OK: true, Detail: "回读确认 enable=false"})
	if err := removeFile(st.tunTxPath()); err != nil && !os.IsNotExist(err) {
		// 状态已经安全，但日志没清掉：标记成陈旧，下次启动会再收尾一次（幂等）。
		rep.Result = "rolled_back_journal_stale"
		rep.Error += "；事务日志清理失败: " + err.Error()
		log.Printf("TUN 恢复成功但事务日志清理失败（下次启动重试）: %v", err)
	}
	st.saveTxLast(rep)
}

// verifyTunDisabled 回读 tun.state 并确认它确实是 enable=false。
//
// 只检查"写入函数没报错"是不够的：Windows 上写成功而内容被并发改回、
// 或写到一半被打断，都表现为"没有错误但状态是错的"。
func verifyTunDisabled(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var ts struct {
		Enable *bool `json:"enable"`
	}
	if err := json.Unmarshal(b, &ts); err != nil {
		return fmt.Errorf("tun.state 不是合法 JSON: %w", err)
	}
	if ts.Enable == nil {
		return fmt.Errorf("tun.state 缺少 enable 字段")
	}
	if *ts.Enable {
		return fmt.Errorf("tun.state 仍是 enable=true")
	}
	return nil
}

// tunLastReport 给 IPC 用。
func tunLastReport() *tunTxReport { return store.lastTunTx() }

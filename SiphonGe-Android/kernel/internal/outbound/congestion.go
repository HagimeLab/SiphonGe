package outbound

import (
	"fmt"
	"log"
	"strings"

	"github.com/metacubex/quic-go"
	qc "github.com/metacubex/quic-go/congestion"

	"github.com/HagimeLab/SiphonGe/internal/congestion"
	congestionv2 "github.com/HagimeLab/SiphonGe/internal/congestionv2"
)

// applyCongestion 在 QUIC 连接建好后换拥塞控制算法，语义对齐 mihomo 的
// transport/tuic/common.SetCongestionController（cwnd 与 profile 一并接上）：
//
//	""                什么都不做（fork 默认即 cubic）
//	cubic             v1 的 cubic sender（显式装一份，行为与 fork 默认一致）
//	new_reno / reno   v1 的 cubic sender，reno=true
//	bbr_meta_v1       v1 BBR，初始拥塞窗口 = cwnd × InitialMaxDatagramSize
//	bbr / bbr_meta_v2 v2 BBR，cwnd 的单位是**包**，profile = conservative / standard / aggressive
//
// sender 实现移植自 mihomo（GPL-3.0，源头是 Google quiche / Apache-2.0），见仓库根 NOTICE.md。
// cwnd ≤ 0 按 mihomo 的默认值 32 兜底；profile 认不出时 v2 自己落回默认参数（不会 panic）。
func applyCongestion(conn *quic.Conn, tag, cc string, cwnd int, profile string) {
	if cwnd <= 0 {
		cwnd = 32
	}
	switch strings.ToLower(strings.TrimSpace(cc)) {
	case "":
		return
	case "cubic":
		conn.SetCongestionControl(congestion.NewCubicSender(congestion.GetInitialPacketSize(conn), false))
	case "new_reno", "reno":
		conn.SetCongestionControl(congestion.NewCubicSender(congestion.GetInitialPacketSize(conn), true))
	case "bbr_meta_v1":
		conn.SetCongestionControl(congestion.NewBBRSender(
			congestion.GetInitialPacketSize(conn),
			qc.ByteCount(cwnd)*congestion.InitialMaxDatagramSize,
			congestion.DefaultBBRMaxCongestionWindow*congestion.InitialMaxDatagramSize,
		))
	case "bbr", "bbr_meta_v2":
		conn.SetCongestionControl(congestionv2.NewBbrSender(
			congestionv2.GetInitialPacketSize(conn),
			qc.ByteCount(cwnd),
			congestionv2.Profile(strings.ToLower(strings.TrimSpace(profile))),
		))
	default:
		log.Printf("[quic] %s: 未知的 congestion-controller %q，按默认 cubic 跑", tag, cc)
	}
}

// hy2CongestionPlan 决定 hysteria2 用哪种拥塞控制、Brutal 的目标速率是多少。
//
// Hysteria 系列的 up/down 语义是"这条链路我认的带宽上限"，客户端据此用 Brutal
// **固定速率**发送——丢包也不减速，这是它和高丢包链路上跑不快的原因所在。
// 选择顺序与 Hysteria 官方客户端、mihomo 一致：
//
//	cc 显式 brutal                → brutal，bps = up
//	cc 显式别的（bbr/cubic/…）     → 照办（用户明示优先）
//	cc 留空 + up > 0              → brutal，bps = up
//	cc 留空 + up == 0             → bbr（mihomo 对 hy2 的默认）
//
// up 为 0 时不能落 brutal：没有目标速率就等于没有 pacing 预算，会把 cwnd 压到最小。
func hy2CongestionPlan(cc string, upBps uint64) (name string, bps uint64) {
	c := strings.ToLower(strings.TrimSpace(cc))
	switch {
	case c == "brutal":
		if upBps == 0 {
			log.Printf("[quic] brutal 需要 up（带宽上限），未配置则退回 bbr")
			return "bbr", 0
		}
		return "brutal", upBps
	case c == "":
		if upBps > 0 {
			return "brutal", upBps
		}
		return "bbr", 0
	default:
		return c, 0
	}
}

// applyHysteria2Congestion 是 hy2 的专用入口：先按 hy2CongestionPlan 选，// 再交给 applyCongestion 装到连接上。返回最终生效的名字（供日志与测试断言）。
func applyHysteria2Congestion(conn *quic.Conn, tag, cc string, upBps uint64, cwnd int, profile string) string {
	name, bps := hy2CongestionPlan(cc, upBps)
	if name == "brutal" {
		conn.SetCongestionControl(congestionv2.NewBrutalSender(bps))
		return "brutal"
	}
	applyCongestion(conn, tag, name, cwnd, profile)
	return name
}

// humanRate 把 B/s 打成便于读的 Mbps（日志用）。
func humanRate(bps uint64) string {
	if bps == 0 {
		return "未设置"
	}
	return fmt.Sprintf("%.1f Mbps", float64(bps)*8/1e6)
}

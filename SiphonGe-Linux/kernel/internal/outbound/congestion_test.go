package outbound

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
)

// startEchoQUIC 起一个只做流回声的 QUIC 服务端，用来在**真实连接**上换拥塞控制算法。
func startEchoQUIC(t *testing.T) string {
	t.Helper()
	tlsCfg := selfSignedTLSQuic(t)
	tlsCfg.NextProtos = []string{"h3"}
	tlsCfg.MinVersion = tls.VersionTLS13
	ln, err := quic.ListenAddr("127.0.0.1:0", tlsCfg, &quic.Config{MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("ListenAddr: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for {
					st, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() {
						_, _ = io.Copy(st, st)
						_ = st.Close()
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func dialEchoQUIC(t *testing.T, addr string) *quic.Conn {
	t.Helper()
	tlsCfg := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}
	conn, err := quic.DialAddr(context.Background(), addr, tlsCfg, &quic.Config{MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("DialAddr: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
	return conn
}

// 每种 congestion-controller 都要能装上并且真的把数据传完：
// sender 类型对不上或实现里有 panic，只有在跑流量时才会暴露，光验构造是不够的。
func TestApplyCongestionVariants(t *testing.T) {
	addr := startEchoQUIC(t)
	payload := make([]byte, 256*1024)
	for i := range payload {
		payload[i] = byte(i)
	}

	for _, tc := range []struct {
		cc      string
		cwnd    int
		profile string
	}{
		{"", 0, ""},
		{"cubic", 0, ""},
		{"new_reno", 0, ""},
		{"reno", 0, ""},
		{"bbr", 0, ""},
		{"bbr", 64, "aggressive"},
		{"bbr_meta_v1", 32, ""},
		{"bbr_meta_v2", 0, "conservative"},
		{"不存在的值", 0, ""},
	} {
		name := tc.cc
		if name == "" {
			name = "默认"
		}
		t.Run(name, func(t *testing.T) {
			conn := dialEchoQUIC(t, addr)
			applyCongestion(conn, "t", tc.cc, tc.cwnd, tc.profile)

			st, err := conn.OpenStreamSync(context.Background())
			if err != nil {
				t.Fatalf("OpenStreamSync: %v", err)
			}
			go func() {
				_, _ = st.Write(payload)
				_ = st.Close()
			}()
			got, err := io.ReadAll(st)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("回声不一致：收到 %d 字节，期望 %d 字节", len(got), len(payload))
			}
		})
	}
}

// hy2CongestionPlan 是"用不用 Brutal"的唯一判据，四条分支都要锁住：
// 订阅里 up/down 的常见写法（只有 up、只有 down、都没有、显式指定别的）行为各不相同。
func TestHy2CongestionPlan(t *testing.T) {
	const mbps100 = 100 * 1e6 / 8 // config.rateToBytes("100 Mbps")
	for _, tc := range []struct {
		name    string
		cc      string
		up      uint64
		want    string
		wantBps uint64
	}{
		{"缺省 + 有 up → brutal", "", mbps100, "brutal", mbps100},
		{"缺省 + 无 up → bbr", "", 0, "bbr", 0},
		{"大小写/空格不影响", "  BRUTAL ", mbps100, "brutal", mbps100},
		{"显式 brutal 但没 up → 退回 bbr", "brutal", 0, "bbr", 0},
		{"显式 bbr 优先于 up", "bbr", mbps100, "bbr", 0},
		{"显式 cubic 也照办", "cubic", mbps100, "cubic", 0},
		{"显式 bbr_meta_v2 照办", "bbr_meta_v2", mbps100, "bbr_meta_v2", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, bps := hy2CongestionPlan(tc.cc, tc.up)
			if got != tc.want || bps != tc.wantBps {
				t.Fatalf("hy2CongestionPlan(%q, %d) = (%q, %d)，期望 (%q, %d)",
					tc.cc, tc.up, got, bps, tc.want, tc.wantBps)
			}
		})
	}
}

// Brutal 是"固定速率 + 自己实现 pacing"的 sender，最容易出问题的是
// cwnd 算成 0 或者 pacing 预算永远为 0（那会卡住不发包），所以真跑一遍流量。
func TestApplyHysteria2Brutal(t *testing.T) {
	addr := startEchoQUIC(t)
	payload := make([]byte, 512*1024)
	for i := range payload {
		payload[i] = byte(i * 7)
	}

	conn := dialEchoQUIC(t, addr)
	name := applyHysteria2Congestion(conn, "t", "", 50*1e6/8, 0, "") // up=50Mbps
	if name != "brutal" {
		t.Fatalf("期望 brutal，实际 %q", name)
	}

	st, err := conn.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatalf("OpenStreamSync: %v", err)
	}
	done := make(chan struct{})
	go func() {
		_, _ = st.Write(payload)
		_ = st.Close()
		close(done)
	}()
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	<-done
	if !bytes.Equal(got, payload) {
		t.Fatalf("回声不一致：收到 %d 字节，期望 %d 字节", len(got), len(payload))
	}
}

func TestHumanRate(t *testing.T) {
	if got := humanRate(0); got != "未设置" {
		t.Fatalf("0 应显示未设置，实际 %q", got)
	}
	if got := humanRate(100 * 1e6 / 8); got != "100.0 Mbps" {
		t.Fatalf("100 Mbps 格式化错: %q", got)
	}
}

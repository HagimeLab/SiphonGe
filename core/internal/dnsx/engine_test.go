package dnsx

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// startUDPUpstream 起一个假的明文 DNS 上游，按 fn 造应答；count 记录收到的查询数。
func startUDPUpstream(t *testing.T, fn func(q []byte) []byte, count *int32) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("起假上游失败: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if count != nil {
				atomic.AddInt32(count, 1)
			}
			q := append([]byte(nil), buf[:n]...)
			resp := fn(q)
			if resp != nil {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func answerWith(ip string, ttl uint32) func(q []byte) []byte {
	return func(q []byte) []byte {
		qq, ok := ParseQuestion(q)
		if !ok {
			return nil
		}
		return BuildAnswer(q, qq, []netip.Addr{netip.MustParseAddr(ip)}, ttl)
	}
}

func answersIPs(resp []byte) []string {
	var out []string
	for _, a := range Answers(resp) {
		if a.IP.IsValid() {
			out = append(out, a.IP.String())
		}
	}
	return out
}

func resolveA(t *testing.T, e *Engine, name string) ([]byte, Source) {
	t.Helper()
	q := NewQuery(name, TypeA)
	if q == nil {
		t.Fatalf("造查询失败: %s", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return e.Resolve(ctx, q, netip.MustParseAddrPort("1.1.1.1:53"))
}

// 缓存 + single-flight：N 个并发同名查询只打一次上游，之后命中缓存。
func TestResolveCachesAndSingleFlight(t *testing.T) {
	var count int32
	addr := startUDPUpstream(t, answerWith("1.2.3.4", 60), &count)
	e := New(Config{Nameservers: []string{addr}}, Deps{})

	var wg sync.WaitGroup
	results := make([][]byte, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, src := resolveA(t, e, "hot.example.com")
			t.Logf("i=%d src=%v len=%d answers=%d", i, src, len(resp), len(Answers(resp)))
			if src == SourceFail {
				return
			}
			results[i] = resp
		}(i)
	}
	wg.Wait()
	if got := atomic.LoadInt32(&count); got != 1 {
		t.Fatalf("8 个并发查询应只打 1 次上游，实际 %d", got)
	}
	for i, r := range results {
		if len(answersIPs(r)) != 1 || answersIPs(r)[0] != "1.2.3.4" {
			t.Fatalf("第 %d 个结果不对: %v", i, answersIPs(r))
		}
	}

	// 再来一次：必须命中缓存，count 不变
	_, src := resolveA(t, e, "hot.example.com")
	if src != SourceCache {
		t.Fatalf("第二次应命中缓存，来源 %v", src)
	}
	if got := atomic.LoadInt32(&count); got != 1 {
		t.Fatalf("缓存命中不该再打上游，实际 %d", got)
	}
	if e.Stats().CacheHit == 0 {
		t.Fatal("CacheHit 计数没涨")
	}
}

// 缓存按应答 TTL 过期（这里把 TTLMax 压到 200ms，避免等 30 秒）。
func TestCacheHonorsTTL(t *testing.T) {
	var count int32
	addr := startUDPUpstream(t, answerWith("1.2.3.4", 3600), &count)
	e := New(Config{Nameservers: []string{addr}, TTLMax: 200 * time.Millisecond}, Deps{})
	resolveA(t, e, "ttl.example.com")
	resolveA(t, e, "ttl.example.com")
	if got := atomic.LoadInt32(&count); got != 1 {
		t.Fatalf("TTL 内应命中缓存，上游被打了 %d 次", got)
	}
	time.Sleep(250 * time.Millisecond)
	resolveA(t, e, "ttl.example.com")
	if got := atomic.LoadInt32(&count); got != 2 {
		t.Fatalf("TTL 过期后应重新查询，上游被打了 %d 次", got)
	}
}

// NXDOMAIN 用负缓存（默认 10s）挡住重复查询。
func TestNegativeCache(t *testing.T) {
	var count int32
	addr := startUDPUpstream(t, func(q []byte) []byte {
		resp := ServFail(q)
		resp[3] = 0x83 // NXDOMAIN
		return resp
	}, &count)
	e := New(Config{Nameservers: []string{addr}}, Deps{})
	r1, _ := resolveA(t, e, "nx.example.com")
	if RCode(r1) != 3 {
		t.Fatalf("应返回 NXDOMAIN，得到 RCODE=%d", RCode(r1))
	}
	resolveA(t, e, "nx.example.com")
	if got := atomic.LoadInt32(&count); got != 1 {
		t.Fatalf("NXDOMAIN 应负缓存，上游被打了 %d 次", got)
	}
}

// nameserver-policy：命中的域名走指定上游，其余走默认。
func TestNameserverPolicy(t *testing.T) {
	var c1, c2 int32
	addr1 := startUDPUpstream(t, answerWith("1.1.1.1", 60), &c1)
	addr2 := startUDPUpstream(t, answerWith("2.2.2.2", 60), &c2)
	e := New(Config{
		Nameservers: []string{addr1},
		Policy:      [][2]any{{"+.special.test", []string{addr2}}},
	}, Deps{})

	resp, _ := resolveA(t, e, "api.special.test")
	if got := answersIPs(resp); len(got) != 1 || got[0] != "2.2.2.2" {
		t.Fatalf("policy 命中的域名应走 addr2，得到 %v", got)
	}
	resp, _ = resolveA(t, e, "other.test")
	if got := answersIPs(resp); len(got) != 1 || got[0] != "1.1.1.1" {
		t.Fatalf("未命中 policy 应走 addr1，得到 %v", got)
	}
}

// hosts 命中就直接给真实 IP，且不产生上游流量。
func TestHostsAnswer(t *testing.T) {
	var count int32
	addr := startUDPUpstream(t, answerWith("9.9.9.9", 60), &count)
	e := New(Config{
		Nameservers: []string{addr},
		Hosts:       map[string][]string{"router.lan": {"192.168.1.1"}},
	}, Deps{})
	q := NewQuery("router.lan", TypeA)
	resp := e.HostsAnswer(q)
	if resp == nil {
		t.Fatal("hosts 应命中")
	}
	if got := answersIPs(resp); len(got) != 1 || got[0] != "192.168.1.1" {
		t.Fatalf("hosts 应答不对: %v", got)
	}
	if e.HostsAnswer(NewQuery("other.lan", TypeA)) != nil {
		t.Fatal("未命中的域名应返回 nil")
	}
	// 走完整 Resolve 也要命中 hosts（/dns/query 与真实解析必须是同一个结果）
	resp, src := resolveA(t, e, "router.lan")
	if src != SourceHosts {
		t.Fatalf("hosts 域名来源应为 hosts，得到 %v", src)
	}
	if got := answersIPs(resp); len(got) != 1 || got[0] != "192.168.1.1" {
		t.Fatalf("hosts 解析结果不对: %v", got)
	}
	if atomic.LoadInt32(&count) != 0 {
		t.Fatal("hosts 命中不该打上游")
	}
}

// fallback-filter.domain：命中的域名即使主上游有答案也要改用 fallback。
func TestFallbackByDomain(t *testing.T) {
	var c1, c2 int32
	addr1 := startUDPUpstream(t, answerWith("9.9.9.9", 60), &c1)
	addr2 := startUDPUpstream(t, answerWith("8.8.8.8", 60), &c2)
	e := New(Config{
		Nameservers:    []string{addr1},
		Fallback:       []string{addr2},
		FallbackFilter: FallbackFilter{Domain: []string{"+.polluted.test"}},
	}, Deps{})

	resp, src := resolveA(t, e, "www.polluted.test")
	if got := answersIPs(resp); len(got) != 1 || got[0] != "8.8.8.8" {
		t.Fatalf("被污染的域名应走 fallback，得到 %v", got)
	}
	if src != SourceFallback {
		t.Fatalf("来源应为 fallback，得到 %v", src)
	}
	resp, _ = resolveA(t, e, "clean.test")
	if got := answersIPs(resp); len(got) != 1 || got[0] != "9.9.9.9" {
		t.Fatalf("干净域名应保留主上游答案，得到 %v", got)
	}
}

// fallback-filter.ipcidr：主上游答案落在指定网段（典型是运营商劫持页）时改用 fallback。
func TestFallbackByIPCIDR(t *testing.T) {
	addr1 := startUDPUpstream(t, answerWith("10.0.0.1", 60), new(int32))
	addr2 := startUDPUpstream(t, answerWith("8.8.8.8", 60), new(int32))
	e := New(Config{
		Nameservers:    []string{addr1},
		Fallback:       []string{addr2},
		FallbackFilter: FallbackFilter{IPCIDR: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
	}, Deps{})
	resp, src := resolveA(t, e, "hijacked.test")
	if got := answersIPs(resp); len(got) != 1 || got[0] != "8.8.8.8" {
		t.Fatalf("命中 ipcidr 应改用 fallback，得到 %v", got)
	}
	if src != SourceFallback {
		t.Fatalf("来源应为 fallback，得到 %v", src)
	}
}

// fallback-filter.geoip：答案 IP 属于 CN 时判污染（国内 DNS 对境外域名的典型投毒结果）。
func TestFallbackByGeoIP(t *testing.T) {
	addr1 := startUDPUpstream(t, answerWith("1.2.3.4", 60), new(int32))
	addr2 := startUDPUpstream(t, answerWith("93.184.216.34", 60), new(int32))
	deps := Deps{
		CountryPrefixes: func(code string) []netip.Prefix {
			if code == "CN" {
				return []netip.Prefix{netip.MustParsePrefix("1.0.0.0/8")}
			}
			return nil
		},
	}
	e := New(Config{
		Nameservers:    []string{addr1},
		Fallback:       []string{addr2},
		FallbackFilter: FallbackFilter{GeoIP: true, GeoIPCode: "CN"},
	}, deps)
	resp, src := resolveA(t, e, "blocked.example")
	if got := answersIPs(resp); len(got) != 1 || got[0] != "93.184.216.34" {
		t.Fatalf("CN 答案应改用 fallback，得到 %v", got)
	}
	if src != SourceFallback {
		t.Fatalf("来源应为 fallback，得到 %v", src)
	}
}

// tunnel:// 上游：走 Deps.Tunnel（生产里是代理节点），并沿用查询原本的目的地址。
type fakeSess struct {
	resp     []byte
	wrote    []byte
	gotDst   string
	deadline time.Time
}

func (s *fakeSess) SetReadDeadline(t time.Time) error { s.deadline = t; return nil }
func (s *fakeSess) WriteTo(p []byte, addr string) error {
	s.wrote = append([]byte(nil), p...)
	s.gotDst = addr
	return nil
}
func (s *fakeSess) ReadFrom(p []byte) (int, string, error) {
	n := copy(p, s.resp)
	return n, s.gotDst, nil
}

func TestTunnelUpstream(t *testing.T) {
	var gotDst string
	sess := &fakeSess{}
	deps := Deps{Tunnel: func(ctx context.Context, dst netip.AddrPort) (Session, func(), error) {
		gotDst = dst.String()
		sess.resp = answerWith("7.7.7.7", 60)(NewQuery("tunnel.example", TypeA))
		return sess, func() {}, nil
	}}
	e := New(Config{Nameservers: []string{"tunnel://"}, DirectFallback: true}, deps)
	resp, src := resolveA(t, e, "tunnel.example")
	if src != SourceTunnel {
		t.Fatalf("来源应为 tunnel，得到 %v", src)
	}
	if got := answersIPs(resp); len(got) != 1 || got[0] != "7.7.7.7" {
		t.Fatalf("隧道应答不对: %v", got)
	}
	if gotDst != "1.1.1.1:53" {
		t.Fatalf("隧道目标应沿用查询目的地址，得到 %s", gotDst)
	}
}

// 一条上游挂了要自动用下一条（竞速语义）。
func TestUpstreamFailover(t *testing.T) {
	var count int32
	good := startUDPUpstream(t, answerWith("5.5.5.5", 60), &count)
	e := New(Config{Nameservers: []string{"udp://127.0.0.1:1", good}}, Deps{})
	resp, src := resolveA(t, e, "failover.example")
	if src != SourceUpstream {
		t.Fatalf("来源应为 upstream，得到 %v", src)
	}
	if got := answersIPs(resp); len(got) != 1 || got[0] != "5.5.5.5" {
		t.Fatalf("应从第二条上游拿到答案，得到 %v", got)
	}
}

// 全部上游失败且没开直连兜底 → 明确失败，由上层回 SERVFAIL。
func TestAllUpstreamsFail(t *testing.T) {
	e := New(Config{Nameservers: []string{"udp://127.0.0.1:1"}}, Deps{})
	_, src := resolveA(t, e, "dead.example")
	if src != SourceFail {
		t.Fatalf("应返回失败，得到 %v", src)
	}
	if e.Stats().Fail == 0 {
		t.Fatal("Fail 计数没涨")
	}
}

// geosite: 形式的 policy 在没有 geosite 数据时要跳过（且明显不报错），注入回调后才生效。
func TestGeoSitePolicy(t *testing.T) {
	var c1, c2 int32
	addr1 := startUDPUpstream(t, answerWith("1.1.1.1", 60), &c1)
	addr2 := startUDPUpstream(t, answerWith("2.2.2.2", 60), &c2)
	cfg := Config{
		Nameservers: []string{addr1},
		Policy:      [][2]any{{"geosite:cn", []string{addr2}}},
	}
	// 没注入 GeoSiteMatch：规则被跳过，走默认上游
	e := New(cfg, Deps{})
	resp, _ := resolveA(t, e, "qq.com")
	if got := answersIPs(resp); len(got) != 1 || got[0] != "1.1.1.1" {
		t.Fatalf("无 geosite 数据应走默认上游，得到 %v", got)
	}
	// 注入回调后生效
	e2 := New(cfg, Deps{GeoSiteMatch: func(site, domain string) bool {
		return site == "cn" && MatchDomain("+.qq.com", domain)
	}})
	resp, _ = resolveA(t, e2, "www.qq.com")
	if got := answersIPs(resp); len(got) != 1 || got[0] != "2.2.2.2" {
		t.Fatalf("注入 geosite 后应走 policy 上游，得到 %v", got)
	}
}

// Query 给面板用：返回解析出的记录与 RCODE。
func TestQueryAPI(t *testing.T) {
	addr := startUDPUpstream(t, answerWith("3.3.3.3", 60), new(int32))
	e := New(Config{Nameservers: []string{addr}}, Deps{})
	ans, status, err := e.Query(context.Background(), "api.example", TypeA)
	if err != nil {
		t.Fatalf("Query 失败: %v", err)
	}
	if status != 0 || len(ans) != 1 || ans[0].IP.String() != "3.3.3.3" {
		t.Fatalf("Query 结果不对: %d %v", status, ans)
	}
	if _, _, err := e.Query(context.Background(), "a..b", TypeA); err == nil {
		t.Fatal("非法域名应报错")
	}
}

// RCODE 解析：把 NXDOMAIN 塞进 ServFail 的骨架里（tests 里用它造负应答）。
func TestRCode(t *testing.T) {
	q := NewQuery("x.example", TypeA)
	resp := ServFail(q)
	if RCode(resp) != 2 {
		t.Fatalf("SERVFAIL 应为 2")
	}
	resp[3] = 0x83
	if RCode(resp) != 3 {
		t.Fatalf("NXDOMAIN 应为 3")
	}
	if RCode([]byte{1}) != -1 {
		t.Fatal("短报文应返回 -1")
	}
}

var _ = binary.BigEndian // 保留 encoding/binary 供后续断言使用

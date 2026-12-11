package tun

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// TUN 模式下的 DNS 处理。
//
// 背景（实测踩出来的）：TUN 把 /1 抓进来以后，Windows 的 DNS 客户端会拿它自己那套
// DNS 服务器（这台机器上是 223.5.5.5 / 119.29.29.29）狂问；每次问都是一个新的
// 源端口 = 一个新的 UDP 会话 = 一次完整"开端点 + 拨节点 + 转发"。只要有一次没及时
// 回包，系统就换端口重试，重试又生新会话——放大到 1400 查询/秒、8000+ 会话、1.9GB 内存。
//
// 所以 DNS 不能"一问一会话"地裸转发，必须：
//  1. 按 (域名, 类型, 类别) 缓存应答；
//  2. 同名同时只放一个上游查询（single-flight），其余等它的结果；
//  3. 隧道转发失败时兜底走物理链路直连问一次，保证"永远能解析"；
//  4. 彻底失败就给 SERVFAIL，让应用立刻失败重试，而不是干等超时。

const (
	dnsCacheTTL   = 2 * time.Minute          // 正常应答的缓存时间上限
	dnsNegTTL     = 10 * time.Second         // NXDOMAIN / 无应答的缓存时间
	dnsForwardTTL = 2500 * time.Millisecond  // 走隧道的等待上限
	dnsDirectTTL  = 2 * time.Second          // 直连兜底的等待上限
	// 等待者的上限必须 ≥ leader 的总预算（隧道 + 直连兜底），否则 leader 还在跑、
	// 等待者已经先超时回 SERVFAIL，single-flight 就变成了"leader 白干 + 等待者全失败"。
	dnsWaiterTTL = dnsForwardTTL + dnsDirectTTL + time.Second
	dnsCacheMax  = 4096
	dnsMaxLive   = 256 // DNS 自己的并发上限，与数据面 UDP 完全隔离
)

const (
	// DNS over TCP：单次读的超时、单条连接处理的查询数上限、单条报文长度上限。
	// 查询数上限是为了让客户端复用连接时不会把协程长期占住；到上限就主动关，
	// 客户端会自己重开一条（DoT/DoH 那种长连接本来也不走 :53/tcp）。
	dnsTCPIdle       = 10 * time.Second
	dnsTCPMaxQueries = 8
	dnsTCPMaxMsg     = 4096
)

type dnsEntry struct {
	resp []byte
	exp  time.Time
}

type dnsCache struct {
	mu       sync.Mutex
	m        map[string]dnsEntry
	inflight map[string]chan []byte
}

func newDNSCache() *dnsCache {
	return &dnsCache{m: make(map[string]dnsEntry, 256), inflight: make(map[string]chan []byte, 32)}
}

// begin 返回：命中就直接给应答；没命中且有人在做就等它的 chan；否则自己是 leader。
func (c *dnsCache) begin(key string) (cached []byte, wait chan []byte, leader bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[key]; ok && time.Now().Before(e.exp) {
		return e.resp, nil, false
	}
	if ch, ok := c.inflight[key]; ok {
		return nil, ch, false
	}
	ch := make(chan []byte, 1)
	c.inflight[key] = ch
	return nil, ch, true
}

// finish 写入缓存并把结果广播给等待者。resp 为 nil 时只唤醒等待者并给它们 SERVFAIL。
//
// 写缓存 + 摘 inflight 必须在同一个临界区里：分两段锁的话，中间会有一个窗口
// 既没有缓存也没有 inflight，别的查询会误当 leader 再开一次上游查询，
// 两个 leader 的 finish 还会互相抢对方的等待者 chan（等待者拿不到应答）。
func (c *dnsCache) finish(key string, resp []byte) {
	c.mu.Lock()
	if resp != nil {
		ttl := dnsCacheTTL
		if len(resp) > 3 && resp[3]&0x0f != 0 {
			ttl = dnsNegTTL // NXDOMAIN / SERVFAIL 之类，短缓存
		}
		if len(c.m) >= dnsCacheMax {
			// 简单粗暴的淘汰：整表清掉，DNS 缓存本来就可以随时丢
			c.m = make(map[string]dnsEntry, 256)
		}
		c.m[key] = dnsEntry{resp: resp, exp: time.Now().Add(ttl)}
	}
	ch := c.inflight[key]
	delete(c.inflight, key)
	c.mu.Unlock()
	if ch != nil {
		ch <- resp
		close(ch)
	}
}

// dnsQuestion 解析查询里的第一个 question。
func dnsQuestion(q []byte) (name string, qtype, qclass uint16, end int, ok bool) {
	if len(q) < 17 || binary.BigEndian.Uint16(q[4:6]) == 0 {
		return "", 0, 0, 0, false
	}
	var sb strings.Builder
	i := 12
	for i < len(q) {
		l := int(q[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(q) {
			return "", 0, 0, 0, false
		}
		sb.Write(q[i : i+l])
		sb.WriteByte('.')
		i += l
	}
	if i+4 > len(q) {
		return "", 0, 0, 0, false
	}
	// 末尾的 "." 一定要去掉：域名要直接拿去匹配 DOMAIN-SUFFIX 规则，
	// 带点的 "github.com." 一条都匹配不上。
	name = strings.TrimSuffix(strings.ToLower(sb.String()), ".")
	return name, binary.BigEndian.Uint16(q[i : i+2]),
		binary.BigEndian.Uint16(q[i+2 : i+4]), i + 4, true
}

// dnsKey 解析查询报文里的 question，做成缓存键；解析不了返回空串（那就退回裸转发）。
func dnsKey(q []byte) string {
	name, qtype, qclass, _, ok := dnsQuestion(q)
	if !ok {
		return ""
	}
	return name + "|" + uitoa(int(qtype)) + "|" + uitoa(int(qclass))
}

// fakeAAnswer 用查询报文造一个"A 记录 = 假 IP"的应答。
func fakeAAnswer(q []byte, qend int, ip netip.Addr) []byte {
	if qend <= 0 || qend > len(q) || !ip.Is4() {
		return nil
	}
	resp := make([]byte, qend+16)
	copy(resp, q[:qend])
	resp[2] = 0x80 | (q[2] & 0x01) // QR=1，保留 RD
	resp[3] = 0x80                 // RA=1, RCODE=0
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT
	binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	// 压缩指针指向 question 的名字，紧跟 type/class/TTL/rdlength/IPv4
	a := resp[qend:]
	a[0], a[1] = 0xc0, 0x0c
	binary.BigEndian.PutUint16(a[2:4], 1)  // TYPE A
	binary.BigEndian.PutUint16(a[4:6], 1)  // CLASS IN
	binary.BigEndian.PutUint32(a[6:10], 60) // TTL 60s，短一点好让映射能自然轮换
	binary.BigEndian.PutUint16(a[10:12], 4)
	b := ip.As4()
	copy(a[12:16], b[:])
	return resp
}

// emptyAnswer 造一个"没有记录但成功"的应答（用于 AAAA，逼应用走 IPv4）。
func emptyAnswer(q []byte, qend int) []byte {
	if qend <= 0 || qend > len(q) {
		return nil
	}
	resp := make([]byte, qend)
	copy(resp, q[:qend])
	resp[2] = 0x80 | (q[2] & 0x01)
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

// fakeIPAllowed 判断这个域名的 A 查询能不能合成假 IP。
//
// 内核自己要解析的域名（节点服务端、dialer-proxy 下一跳、订阅/规则集下载）必须排除：
// 拿到假 IP 的出站拨号必然 i/o timeout（实测 TUN + fake-ip 下 627 次拨号失败里 600 次是这个）。
func fakeIPAllowed(name string) bool {
	return !fakeFiltered(name) && !netx.IsSelfHost(name)
}

// fakeFiltered 判断哪些域名不该用假 IP。
// 原则：直连判定（NCIS 连通性检查）、本地域名、反查域名一旦被假 IP 劫持会直接表现为"没网"。
func fakeFiltered(domain string) bool {
	d := strings.TrimSuffix(domain, ".")
	for _, s := range []string{"local", "lan", "localhost", "home.arpa", "in-addr.arpa", "ip6.arpa"} {
		if d == s || strings.HasSuffix(d, "."+s) {
			return true
		}
	}
	for _, s := range []string{"msftconnecttest.com", "msftncsi.com", "windowsupdate.com"} {
		if d == s || strings.HasSuffix(d, "."+s) {
			return true
		}
	}
	return false
}

func uitoa(v int) string {
	if v == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

// withTxID 把应答报文的 transaction ID 改成当前查询的 ID。
//
// 缓存命中和 single-flight 等待者拿到的都是"第一个查询"的应答，ID 是别人的。
// 原样回过去，解析器会因 ID 不匹配直接丢包，然后换源端口重试 —— 又是一轮会话风暴。
// 必须拷贝：缓存里的那份是所有查询共享的，不能就地改。
func withTxID(resp, q []byte) []byte {
	if len(resp) < 2 || len(q) < 2 {
		return resp
	}
	out := make([]byte, len(resp))
	copy(out, resp)
	out[0], out[1] = q[0], q[1]
	return out
}

// servFail 用查询报文造一个 SERVFAIL 应答，让应用立刻重试而不是干等。
func servFail(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	resp := make([]byte, len(q))
	copy(resp, q)
	resp[2] = 0x80 | (q[2] & 0x01)          // QR=1，保留 RD
	resp[3] = 0x82                          // RA=1, RCODE=2(SERVFAIL)
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

// handleDNS 处理一条发往 :53 的 UDP 查询。
//
// 注意：DNS 必须有自己的并发额度，不能和普通 UDP 共用。
// 实测（fake-ip 首轮）：国内 App 的 QUIC 在校园网里连不上，10 秒内对同一个
// 112.47.x.x:443 开出 2000+ 个 5 元组，把 MaxUDP=2048 吃满；
// DNS 排在同一个计数器后面，于是**全机的域名解析被 QUIC 挤死**，
// 表现就是浏览器/curl 全部 12 秒超时、但代理本身好好的。
func (t *Tun) handleDNS(r *udp.ForwarderRequest, dst netip.AddrPort) {
	if n := atomic.AddInt64(&t.dnsLive, 1); n > dnsMaxLive {
		atomic.AddInt64(&t.dnsLive, -1)
		atomic.AddInt64(&t.udpDrop, 1)
		return
	}
	defer atomic.AddInt64(&t.dnsLive, -1)
	t.noteDst(dst)

	var wq waiter.Queue
	ep, gerr := r.CreateEndpoint(&wq)
	if gerr != nil {
		return
	}
	local := gonet.NewUDPConn(&wq, ep)
	defer local.Close()

	buf := t.getBuf()
	defer t.putBuf(buf)
	_ = local.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := local.Read(buf)
	if err != nil || n < 12 {
		return
	}
	q := append([]byte(nil), buf[:n]...)
	resp := t.answerDNS(q, dst)
	if resp == nil {
		resp = servFail(q)
	}
	if resp != nil {
		_, _ = local.Write(resp)
	}
}

// answerDNS 是一条查询的完整应答路径：fake-ip → 缓存/single-flight → 隧道 → 直连兜底。
// 返回 nil 表示彻底失败（调用方回 SERVFAIL）。
//
// UDP 与 TCP(:53) 两条入站共用它：两条路的语义必须完全一致，否则"UDP 回 fake-ip、
// TCP 回真 IP"会让应用看到两套互相矛盾的解析结果（同一域名在不同协议下不同 IP）。
func (t *Tun) answerDNS(q []byte, dst netip.AddrPort) []byte {
	key := dnsKey(q)
	t.initDNS()

	// fake-ip：A 直接回假 IP，AAAA 回空（逼应用走 IPv4）。
	// 这一步把 DNS 从"一到两跳隧道往返"变成"0 跳"，顺带把域名带进了规则匹配。
	if t.fake != nil {
		if name, qtype, _, qend, okq := dnsQuestion(q); okq && !fakeFiltered(name) {
			switch qtype {
			case 1: // A
				if !fakeIPAllowed(name) {
					// 内核自己的域名：不做假 IP，落到下面的真实解析（fake-ip 模式下直连优先）
					atomic.AddInt64(&t.selfBypass, 1)
					break
				}
				if resp := fakeAAnswer(q, qend, t.fake.Get(name)); resp != nil {
					atomic.AddInt64(&t.fakeHit, 1)
					return resp
				}
			case 28: // AAAA
				// AAAA 一律回空逼 IPv4（内核自己的域名也一样，别让出站去拨 IPv6）
				if resp := emptyAnswer(q, qend); resp != nil {
					atomic.AddInt64(&t.fakeHit, 1)
					return resp
				}
			}
		}
	}

	if key != "" {
		cached, wait, leader := t.dns.begin(key)
		if cached != nil {
			atomic.AddInt64(&t.dnsHit, 1)
			return withTxID(cached, q)
		}
		if !leader {
			select {
			case resp := <-wait:
				if resp != nil {
					return withTxID(resp, q)
				}
			case <-time.After(dnsWaiterTTL):
			}
			return servFail(q)
		}
		resp := t.dnsResolve(q, dst, t.fake != nil)
		t.dns.finish(key, resp) // 无论成败都要放行等待者
		if resp == nil {
			return servFail(q)
		}
		return resp
	}

	// 解析不出 question 的报文（极少见）：裸转发一次
	return t.dnsResolve(q, dst, t.fake != nil)
}

// dnsResolve 先走隧道；失败再直连兜底。返回完整应答报文。
// directFirst 用于 fake-ip 模式：A 记录都已被本地合成，能走到这里的只剩
// 本地域、连通性检查域名和非 A 类型；这些走物理链路又快又稳，没必要先开节点。
func (t *Tun) dnsResolve(q []byte, dst netip.AddrPort, directFirst bool) []byte {
	if directFirst {
		if resp := t.dnsDirect(q, dst); resp != nil {
			atomic.AddInt64(&t.dnsDirectHit, 1)
			return resp
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), dnsForwardTTL)
	defer cancel()

	// 源地址在这里拿不到（DNS 隧道是内部短会话），传零值即可。
	if sess, release, err := t.h.OpenUDP(ctx, netip.AddrPort{}, dst, ""); err == nil {
		resp := exchangeSession(sess, q, dst, dnsForwardTTL)
		release()
		if resp != nil {
			atomic.AddInt64(&t.dnsProxyOK, 1)
			return resp
		}
	} else {
		t.logf("[TUN] DNS 隧道打开失败 %s: %v", dst, err)
	}

	if resp := t.dnsDirect(q, dst); resp != nil {
		atomic.AddInt64(&t.dnsDirectHit, 1)
		return resp
	}
	return nil
}

// handleTCPDNS 处理回退到 TCP 的 DNS（UDP 被丢/超时后，Windows 与多数解析器会自动改走 :53/tcp）。
//
// 不接管这条路的后果很具体：TCP:53 会被当成普通 TCP 连接拨到上游，一是绕过 fake-ip
// 与缓存，二是拿到的是真 IP，同一域名在 UDP/TCP 两条路上给出两套答案。
// 长度前缀是 DNS over TCP 的帧格式（2 字节大端），一条连接可以串多个查询。
func (t *Tun) handleTCPDNS(r *tcp.ForwarderRequest, dst netip.AddrPort) {
	if n := atomic.AddInt64(&t.dnsLive, 1); n > dnsMaxLive {
		atomic.AddInt64(&t.dnsLive, -1)
		atomic.AddInt64(&t.tcpDrop, 1)
		r.Complete(true)
		return
	}
	defer atomic.AddInt64(&t.dnsLive, -1)
	t.noteDst(dst)

	var wq waiter.Queue
	ep, gerr := r.CreateEndpoint(&wq)
	if gerr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	local := gonet.NewTCPConn(&wq, ep)
	defer local.Close()
	t.serveDNSStream(local, dst)
}

// serveDNSStream 是 DNS over TCP 的帧循环：读到 2 字节长度 + 报文 → 应答 → 回写同样格式。
// 单独拆出来是为了能用 net.Pipe 直接测（不依赖 netstack 与管理员）。
func (t *Tun) serveDNSStream(rw net.Conn, dst netip.AddrPort) {
	var hdr [2]byte
	for i := 0; i < dnsTCPMaxQueries; i++ {
		_ = rw.SetReadDeadline(time.Now().Add(dnsTCPIdle))
		if _, err := io.ReadFull(rw, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n < 12 || n > dnsTCPMaxMsg {
			return // 长度非法：直接把连接关掉，别在这里分配奇怪大小的缓冲
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(rw, q); err != nil {
			return
		}
		resp := t.answerDNS(q, dst)
		if resp == nil {
			resp = servFail(q)
		}
		if resp == nil || len(resp) > dnsTCPMaxMsg {
			return
		}
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
		copy(out[2:], resp)
		_ = rw.SetWriteDeadline(time.Now().Add(dnsTCPIdle))
		if _, err := rw.Write(out); err != nil {
			return
		}
		atomic.AddInt64(&t.down, int64(len(out)))
	}
}

// exchangeSession 在同一条出站 UDP 会话上发一问、收一答。
func exchangeSession(sess UDPSession, q []byte, dst netip.AddrPort, timeout time.Duration) []byte {
	if err := sess.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil
	}
	if err := sess.WriteTo(q, dst.String()); err != nil {
		return nil
	}
	buf := make([]byte, 1500)
	n, _, err := sess.ReadFrom(buf)
	if err != nil || n < 12 {
		return nil
	}
	return append([]byte(nil), buf[:n]...)
}

// dnsDirect 用绑定了物理网卡的 socket 直接问，绕开隧道。
func (t *Tun) dnsDirect(q []byte, dst netip.AddrPort) []byte {
	c, err := netx.ListenUDP()
	if err != nil {
		t.logDNSFail("直连建 socket 失败 dst=%s: %v", dst, err)
		return nil
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(dnsDirectTTL))
	ua := &net.UDPAddr{IP: net.IP(dst.Addr().AsSlice()), Port: int(dst.Port())}
	if _, err := c.WriteToUDP(q, ua); err != nil {
		t.logDNSFail("直连发送失败 dst=%s: %v", dst, err)
		return nil
	}
	buf := make([]byte, 1500)
	n, _, err := c.ReadFromUDP(buf)
	if err != nil || n < 12 {
		t.logDNSFail("直连无应答 dst=%s n=%d err=%v", dst, n, err)
		return nil
	}
	return append([]byte(nil), buf[:n]...)
}

// logDNSFail 限量打印 DNS 失败原因：前 20 条全打，之后每 200 条打一条。
// DNS 风暴时（上千查询/秒）逐条打会把日志管道打爆，反而拖死转发。
func (t *Tun) logDNSFail(format string, a ...any) {
	if n := atomic.AddInt64(&t.dnsDirectFail, 1); n <= 20 || n%200 == 0 {
		t.logf("[TUN] DNS "+format, a...)
	}
}

// initDNS 懒建 DNS 缓存。必须用 sync.Once：handleDNS 是并发的，
// 原先无锁写 t.dns 会被 -race 抓到（两个 goroutine 同时建、其中一个的缓存被覆盖）。
func (t *Tun) initDNS() {
	t.dnsOnce.Do(func() { t.dns = newDNSCache() })
}

// DNSStats 返回 DNS 计数：缓存命中 / 隧道成功 / 直连兜底。
func (t *Tun) DNSStats() (hit, proxyOK, directHit int64) {
	return atomic.LoadInt64(&t.dnsHit), atomic.LoadInt64(&t.dnsProxyOK), atomic.LoadInt64(&t.dnsDirectHit)
}

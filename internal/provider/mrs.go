package provider

// mrs 是 mihomo（Clash.Meta）私有的规则集二进制格式，现代订阅里 rule-provider
// 的现代形态大量用它：体积比 yaml 小 3–5 倍，解析也不用再过一遍 YAML。
//
// 文件布局（对齐 mihomo v1.19 的 rules/provider/mrs_converter.go）：
//
//	整个文件就是一个 zstd 流，**明文 magic 在压缩流内部**：
//	  magic     [4]byte = "MRS" 0x01
//	  behavior  uint8   0=domain 1=ipcidr 2=classical
//	  count     int64   条目数（大端）
//	  extraLen  int64   + extra 字节（保留字段）
//	  载荷      behavior 各自的结构
//
// 载荷两型（都自带 version=1 的二次头）：
//
//	domain  → 反转域名的双数组 trie：leaves(uint64[])、labelBitmap(uint64[])、labels([]byte)
//	ipcidr  → 已合并的 IP 区间列表：每个区间 16 字节起 + 16 字节止（IPv4 走 ::ffff: 映射）
//
// classical 不能存 mrs（mihomo 的 classicalStrategy 没实现 WriteMrs），所以见到
// behavior=2 直接报错而不是猜。

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/rule"
)

var (
	mrsMagic  = [4]byte{'M', 'R', 'S', 1}
	zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}

	// mrs 里 behavior 的取值，与 mihomo constant/provider.RuleBehavior.Byte() 一致。
	mrsBehaviorByte = map[string]byte{"domain": 0, "ipcidr": 1, "classical": 2}
	mrsBehaviorName = map[byte]string{0: "domain", 1: "ipcidr", 2: "classical"}

	errNotMRS = errors.New("不是 mrs")
)

// looksLikeMRS 用内容嗅探判断：zstd 帧开头 + 解压后是 MRSv1 头。
// 订阅里 format 字段经常不写或写错，靠内容判断比靠声明可靠。
func looksLikeMRS(b []byte) bool {
	if len(b) < len(zstdMagic) || !bytes.HasPrefix(b, zstdMagic) {
		return false
	}
	zr, err := zstd.NewReader(bytes.NewReader(b), zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
	if err != nil {
		return false
	}
	defer zr.Close()
	var head [4]byte
	if _, err := io.ReadFull(zr, head[:]); err != nil {
		return false
	}
	return head == mrsMagic
}

// parseMRS 解出 mrs 并转成与 yaml/text 同构的 rule.Set。
func parseMRS(b []byte, spec config.RuleProvider) (*rule.Set, error) {
	zr, err := zstd.NewReader(bytes.NewReader(b), zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
	if err != nil {
		return nil, fmt.Errorf("mrs zstd 解压失败: %w", err)
	}
	defer zr.Close()

	var head [4]byte
	if _, err := io.ReadFull(zr, head[:]); err != nil {
		return nil, fmt.Errorf("mrs 头读取失败: %w", err)
	}
	if head != mrsMagic {
		return nil, errNotMRS
	}

	var behavior [1]byte
	if _, err := io.ReadFull(zr, behavior[:]); err != nil {
		return nil, fmt.Errorf("mrs behavior 读取失败: %w", err)
	}
	want := strings.ToLower(strings.TrimSpace(spec.Behavior))
	if want != "" {
		if wb, ok := mrsBehaviorByte[want]; !ok {
			return nil, fmt.Errorf("behavior %q 暂不支持（支持 domain/ipcidr/classical）", spec.Behavior)
		} else if wb != behavior[0] {
			return nil, fmt.Errorf("mrs 内 behavior=%s 与配置的 %s 不一致", mrsBehaviorName[behavior[0]], want)
		}
	}

	var count int64
	if err := binary.Read(zr, binary.BigEndian, &count); err != nil {
		return nil, fmt.Errorf("mrs count 读取失败: %w", err)
	}
	if count <= 0 {
		return nil, fmt.Errorf("mrs 条目数为 %d", count)
	}

	var extra int64
	if err := binary.Read(zr, binary.BigEndian, &extra); err != nil {
		return nil, fmt.Errorf("mrs extra 读取失败: %w", err)
	}
	if extra < 0 || extra > maxBody {
		return nil, fmt.Errorf("mrs extra 长度非法: %d", extra)
	}
	if extra > 0 {
		if _, err := io.CopyN(io.Discard, zr, extra); err != nil {
			return nil, fmt.Errorf("mrs extra 读取失败: %w", err)
		}
	}

	switch behavior[0] {
	case 0:
		return parseMRSDomain(zr, int(count))
	case 1:
		return parseMRSIPCidr(zr, int(count))
	default:
		return nil, fmt.Errorf("mrs 不支持 behavior=%s（mihomo 只生成 domain / ipcidr）", mrsBehaviorName[behavior[0]])
	}
}

// ---- domain：双数组 trie ----

type mrsDomainTrie struct {
	leaves  []uint64
	bitmap  []uint64
	labels  []byte
	ones    []int32 // bitmap 里每个 1 的位置（升序），把 select 变成 O(1)
	maxKeys int
}

func (t *mrsDomainTrie) bit(i int) bool {
	return t.bitmap[i>>6]&(1<<uint(i&63)) != 0
}

func (t *mrsDomainTrie) leaf(node int) bool {
	if node < 0 || node>>6 >= len(t.leaves) {
		return false
	}
	return t.leaves[node>>6]&(1<<uint(node&63)) != 0
}

// select1 返回第 i 个（0 基）1 的位置。
func (t *mrsDomainTrie) select1(i int) (int, bool) {
	if i < 0 || i >= len(t.ones) {
		return 0, false
	}
	return int(t.ones[i]), true
}

func parseMRSDomain(r io.Reader, count int) (*rule.Set, error) {
	t := &mrsDomainTrie{maxKeys: count + 1}
	if err := t.read(r); err != nil {
		return nil, err
	}
	if err := t.index(); err != nil {
		return nil, err
	}

	exact := make(map[string]struct{}, count)
	suffix := make(map[string]struct{}, count)
	var regexes []rule.Domain

	t.walk(func(rev []byte) bool {
		d, _ := mrsKeyToDomain(reverseLower(rev))
		switch d.Kind {
		case rule.DExact:
			exact[d.Value] = struct{}{}
		case rule.DSuffix:
			suffix[d.Value] = struct{}{}
		case rule.DRegex:
			regexes = append(regexes, d)
		}
		return true
	})

	// mihomo 的 "+.x" 会同时写进 "x"（精确）和 "+.x"（含子域）两个 key，
	// 后缀已含自身，所以同名的精确项是冗余的，去掉能少一次查表分配。
	set := &rule.Set{Domains: make([]rule.Domain, 0, len(suffix)+len(exact)+len(regexes))}
	for v := range suffix {
		set.Domains = append(set.Domains, rule.Domain{Kind: rule.DSuffix, Value: v})
		delete(exact, v)
	}
	for v := range exact {
		set.Domains = append(set.Domains, rule.Domain{Kind: rule.DExact, Value: v})
	}
	set.Domains = append(set.Domains, regexes...)

	if len(set.Domains) == 0 {
		return nil, fmt.Errorf("mrs domain 里没有解析出任何域名")
	}
	// 每条 pattern 最多膨胀成两个 key（"+" 前缀那条），超出说明文件或解码有问题。
	if len(set.Domains) > count*2+8 {
		return nil, fmt.Errorf("mrs domain 解析出 %d 条，远超声明的 %d 条（文件可能损坏）", len(set.Domains), count)
	}
	return set, nil
}

func (t *mrsDomainTrie) read(r io.Reader) error {
	var version [1]byte
	if _, err := io.ReadFull(r, version[:]); err != nil {
		return fmt.Errorf("mrs domain 版本读取失败: %w", err)
	}
	if version[0] != 1 {
		return fmt.Errorf("mrs domain 版本 %d 不支持", version[0])
	}
	var err error
	if t.leaves, err = readU64s(r); err != nil {
		return fmt.Errorf("mrs domain leaves: %w", err)
	}
	if t.bitmap, err = readU64s(r); err != nil {
		return fmt.Errorf("mrs domain labelBitmap: %w", err)
	}
	var n int64
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return fmt.Errorf("mrs domain labels 长度: %w", err)
	}
	if n < 1 || n > maxBody {
		return fmt.Errorf("mrs domain labels 长度非法: %d", n)
	}
	t.labels = make([]byte, n)
	if _, err := io.ReadFull(r, t.labels); err != nil {
		return fmt.Errorf("mrs domain labels: %w", err)
	}
	return nil
}

func readU64s(r io.Reader) ([]uint64, error) {
	var n int64
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if n < 1 || n > maxBody/8 {
		return nil, fmt.Errorf("长度非法: %d", n)
	}
	out := make([]uint64, n)
	for i := range out {
		if err := binary.Read(r, binary.BigEndian, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (t *mrsDomainTrie) index() error {
	if len(t.labels) == 0 || len(t.bitmap) == 0 {
		return errors.New("mrs domain trie 为空")
	}
	t.ones = make([]int32, 0, len(t.labels)+1)
	for i := 0; i < len(t.bitmap)*64; i++ {
		if t.bit(i) {
			t.ones = append(t.ones, int32(i))
		}
	}
	// 每个非根节点都以一个 1 结尾，1 的个数应与标签数 + 1（根）相当。
	if len(t.ones) == 0 {
		return errors.New("mrs domain labelBitmap 里没有终止位")
	}
	return nil
}

// walk 按 mihomo DomainSet.keys 的方式深度优先遍历 trie，
// 回调收到的是"反转后的域名"（与 trie 内部存储一致）。
func (t *mrsDomainTrie) walk(f func(rev []byte) bool) bool {
	cur := make([]byte, 0, 64)
	var count int

	var rec func(node, bmIdx int) bool
	rec = func(node, bmIdx int) bool {
		if t.leaf(node) {
			count++
			if count > t.maxKeys*2+16 {
				return false
			}
			// 回调必须当场用掉 rev：cur 是复用的缓冲区。
			if !f(cur) {
				return false
			}
		}
		for ; ; bmIdx++ {
			if bmIdx>>6 >= len(t.bitmap) {
				return true
			}
			if t.bit(bmIdx) {
				return true
			}
			pos := bmIdx - node
			if pos < 0 || pos >= len(t.labels) {
				return true
			}
			cur = append(cur, t.labels[pos])
			nextNode := bmIdx - node + 1
			nextBm, ok := t.select1(nextNode - 1)
			if !ok {
				cur = cur[:len(cur)-1]
				return true
			}
			if !rec(nextNode, nextBm+1) {
				cur = cur[:len(cur)-1]
				return false
			}
			cur = cur[:len(cur)-1]
		}
	}
	return rec(0, 0)
}

// mrsKeyToDomain 把 trie 里的原始 pattern 翻成 rule.Domain。
//
//	"+" 前缀 → 含自身后缀（mihomo 用 +.x 表示 x 及其子域）
//	"*" 段   → 单标签通配，转成正则（mihomo 的 * 只吃到下一个点为止）
//	其余     → 精确
func mrsKeyToDomain(pat string) (rule.Domain, bool) {
	p := strings.ToLower(strings.TrimSpace(pat))
	if p == "" {
		return rule.Domain{Kind: rule.DExact, Value: ""}, false
	}
	if strings.HasPrefix(p, "+.") {
		return rule.Domain{Kind: rule.DSuffix, Value: p[2:]}, false
	}
	if strings.HasPrefix(p, ".") {
		return rule.Domain{Kind: rule.DSuffix, Value: p[1:]}, false
	}
	if strings.ContainsRune(p, '*') {
		return rule.Domain{Kind: rule.DRegex, Value: mrsWildcardRegex(p)}, true
	}
	return rule.Domain{Kind: rule.DExact, Value: p}, false
}

// mrsWildcardRegex 把 a.*.com 这类 pattern 转成等价正则：* 只匹配单标签里的任意字符。
func mrsWildcardRegex(p string) string {
	labels := strings.Split(p, ".")
	var b strings.Builder
	b.Grow(len(p)*2 + 8)
	b.WriteString("^")
	for i, l := range labels {
		if i > 0 {
			b.WriteString(`\.`)
		}
		if l == "*" {
			b.WriteString(`[^.]+`)
			continue
		}
		b.WriteString(regexp.QuoteMeta(l))
	}
	b.WriteString("$")
	return b.String()
}

// reverseLower 把 trie 内部的反转 key 还原成域名（顺带转小写）。
// 用 Builder 拼，String() 不复制，每个 key 只分配一次。
func reverseLower(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for i := len(b) - 1; i >= 0; i-- {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

// ---- ipcidr：已合并的区间列表 ----

func parseMRSIPCidr(r io.Reader, count int) (*rule.Set, error) {
	var version [1]byte
	if _, err := io.ReadFull(r, version[:]); err != nil {
		return nil, fmt.Errorf("mrs ipcidr 版本读取失败: %w", err)
	}
	if version[0] != 1 {
		return nil, fmt.Errorf("mrs ipcidr 版本 %d 不支持", version[0])
	}
	var n int64
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, fmt.Errorf("mrs ipcidr 区间数读取失败: %w", err)
	}
	if n < 1 || n > maxBody/32 {
		return nil, fmt.Errorf("mrs ipcidr 区间数非法: %d", n)
	}

	set := &rule.Set{Prefixes: make([]netip.Prefix, 0, n)}
	for i := int64(0); i < n; i++ {
		var raw [32]byte
		if _, err := io.ReadFull(r, raw[:]); err != nil {
			return nil, fmt.Errorf("mrs ipcidr 第 %d 段读取失败: %w", i+1, err)
		}
		var fb, tb [16]byte
		copy(fb[:], raw[:16])
		copy(tb[:], raw[16:])
		from := netip.AddrFrom16(fb).Unmap()
		to := netip.AddrFrom16(tb).Unmap()
		ps, err := rangeToPrefixes(from, to)
		if err != nil {
			return nil, fmt.Errorf("mrs ipcidr 第 %d 段 [%s, %s] 非法: %w", i+1, from, to, err)
		}
		set.Prefixes = append(set.Prefixes, ps...)
	}
	if len(set.Prefixes) == 0 {
		return nil, fmt.Errorf("mrs ipcidr 里没有解析出任何网段")
	}
	return set, nil
}

// rangeToPrefixes 把闭区间 [from, to] 拆成最少的 CIDR 前缀。
// mihomo 的 mrs 存的是合并后的区间而不是原始前缀，这一步是把区间还原成可匹配的前缀。
func rangeToPrefixes(from, to netip.Addr) ([]netip.Prefix, error) {
	if !from.IsValid() || !to.IsValid() {
		return nil, errors.New("地址非法")
	}
	if from.Is4() != to.Is4() {
		return nil, errors.New("起止地址族不同")
	}
	if to.Compare(from) < 0 {
		return nil, errors.New("终点小于起点")
	}
	bits := 128
	if from.Is4() {
		bits = 32
	}

	var out []netip.Prefix
	for cur := from; cur.IsValid() && cur.Compare(to) <= 0; {
		// 前缀越短块越大。cur 能当起点的最短前缀是 bits-alignBits（再短就会向左越界），
		// 从最具体的一端往上走，第一个越过 to 的前一个就是本块能取的最大前缀。
		minLen := bits - alignBits(cur, bits)
		best := -1
		for l := bits; l >= minLen; l-- {
			p := netip.PrefixFrom(cur, l)
			if prefixLast(p).Compare(to) > 0 {
				break // 前缀再短块更大，只会更超
			}
			best = l
		}
		if best < 0 {
			return nil, errors.New("无法拆分区间")
		}
		picked := netip.PrefixFrom(cur, best)
		out = append(out, picked)
		cur = prefixLast(picked).Next()
		if len(out) > 1<<20 {
			return nil, errors.New("区间拆分结果过多")
		}
	}
	return out, nil
}

// prefixLast 返回前缀块里的最后一个地址（广播地址）。
func prefixLast(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	if a.Is4() {
		b := a.As4()
		host := uint(32 - p.Bits())
		for i := uint(0); i < host; i++ {
			b[3-i/8] |= 1 << (i % 8)
		}
		return netip.AddrFrom4(b)
	}
	b := a.As16()
	host := uint(128 - p.Bits())
	for i := uint(0); i < host; i++ {
		b[15-i/8] |= 1 << (i % 8)
	}
	return netip.AddrFrom16(b)
}

// alignBits 返回地址在给定位宽下"末位连续 0"的个数，即它能作为最长前缀的长度。
func alignBits(a netip.Addr, bits int) int {
	var raw []byte
	if a.Is4() {
		b := a.As4()
		raw = b[:]
	} else {
		b := a.As16()
		raw = b[:]
	}
	n := 0
	for i := len(raw) - 1; i >= 0; i-- {
		b := raw[i]
		if b == 0 {
			n += 8
			if n >= bits {
				return bits
			}
			continue
		}
		for b&1 == 0 {
			n++
			b >>= 1
		}
		break
	}
	if n > bits {
		n = bits
	}
	return n
}

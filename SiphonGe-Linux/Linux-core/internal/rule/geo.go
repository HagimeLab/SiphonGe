package rule

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// GeoIP 是 v2ray/xray 的 geoip.dat 的只读索引。
//
// 设计取舍：geoip.dat 有 14MB、覆盖所有国家，全量展开成前缀树会吃掉几十 MB 常驻内存，
// 而规则里真正引用的国家通常只有一两个（本机订阅只有 GEOIP,cn）。
// 所以这里只做**浅解析**：记下每个国家每条 CIDR 的偏移与长度（每条 8 字节），
// 等规则编译时只解码被引用的那几个 code，其余一律不碰。
type GeoIP struct {
	data  []byte
	parts map[string][]geoSpan // code(大写) -> 该国的 CIDR 消息载荷位置
}

type geoSpan struct {
	off uint32
	n   uint32
}

// LoadGeoIP 读取 geoip.dat。文件缺失时返回 (nil, nil)，调用方按"不支持 GEOIP"处理。
func LoadGeoIP(path string) (*GeoIP, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	g := &GeoIP{data: b, parts: make(map[string][]geoSpan, 64)}
	// GeoIPList { repeated GeoIP entry = 1 }
	err = pbEach(b, 0, func(num int, wire int, v uint64, val []byte, off int) error {
		if num != 1 || wire != 2 {
			return nil
		}
		// GeoIP { string country_code = 1; repeated CIDR cidr = 2; }
		code := ""
		var spans []geoSpan
		if err := pbEach(val, off, func(n int, w int, vv uint64, sub []byte, soff int) error {
			switch {
			case n == 1 && w == 2:
				code = string(sub)
			case n == 2 && w == 2:
				spans = append(spans, geoSpan{off: uint32(soff), n: uint32(len(sub))})
			}
			return nil
		}); err != nil {
			return err
		}
		if code != "" && len(spans) > 0 {
			g.parts[strings.ToUpper(code)] = spans
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("geoip.dat 解析失败: %w", err)
	}
	return g, nil
}

// Prefixes 取出某个国家的全部 CIDR。未收录返回 nil。
func (g *GeoIP) Prefixes(code string) []netip.Prefix {
	if g == nil {
		return nil
	}
	spans, ok := g.parts[strings.ToUpper(code)]
	if !ok {
		return nil
	}
	out := make([]netip.Prefix, 0, len(spans))
	for _, sp := range spans {
		payload := g.data[sp.off : sp.off+sp.n]
		var ip []byte
		bits := -1
		// CIDR { bytes ip = 1; uint32 prefix = 2; }
		_ = pbEach(payload, 0, func(nn int, ww int, vv uint64, sub []byte, _ int) error {
			switch {
			case nn == 1 && ww == 2:
				ip = sub
			case nn == 2 && ww == 0:
				bits = int(vv)
			}
			return nil
		})
		if len(ip) != 4 && len(ip) != 16 {
			continue
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		if bits < 0 || bits > addr.BitLen() {
			bits = addr.BitLen()
		}
		out = append(out, netip.PrefixFrom(addr, bits))
	}
	return out
}

// Codes 返回文件里出现的国家代码（调试用）。
func (g *GeoIP) Codes() []string {
	out := make([]string, 0, len(g.parts))
	for k := range g.parts {
		out = append(out, k)
	}
	return out
}

// pbEach 是极简 protobuf 遍历器：只处理 geoip.dat 用到的 varint / length-delimited。
// base 是 b 在整个文件里的偏移，用来把子段的绝对位置回传给调用方（零拷贝索引）。
func pbEach(b []byte, base int, fn func(num int, wire int, v uint64, val []byte, off int) error) error {
	pos := base
	for len(b) > 0 {
		key, n := binary.Uvarint(b)
		if n <= 0 {
			return fmt.Errorf("protobuf 长度声明损坏")
		}
		b = b[n:]
		pos += n
		num := int(key >> 3)
		wire := int(key & 7)
		switch wire {
		case 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return fmt.Errorf("protobuf varint 损坏")
			}
			b = b[m:]
			pos += m
			if err := fn(num, wire, v, nil, 0); err != nil {
				return err
			}
		case 2:
			l, m := binary.Uvarint(b)
			if m <= 0 || int(l) > len(b)-m {
				return fmt.Errorf("protobuf 段长度越界")
			}
			b = b[m:]
			pos += m
			val := b[:l]
			b = b[l:]
			off := pos
			pos += int(l)
			if err := fn(num, wire, 0, val, off); err != nil {
				return err
			}
		case 1:
			if len(b) < 8 {
				return fmt.Errorf("protobuf fixed64 越界")
			}
			b = b[8:]
			pos += 8
		case 5:
			if len(b) < 4 {
				return fmt.Errorf("protobuf fixed32 越界")
			}
			b = b[4:]
			pos += 4
		default:
			return fmt.Errorf("protobuf wire type %d 不支持", wire)
		}
	}
	return nil
}

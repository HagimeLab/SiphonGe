package sniff

import (
	"encoding/binary"
	"testing"
)

// buildClientHello 造一个最小可解析的 TLS ClientHello，带指定 SNI。
func buildClientHello(sni string) []byte {
	var ext []byte
	if sni != "" {
		name := []byte(sni)
		sn := make([]byte, 0, 5+len(name))
		sn = append(sn, 0x00) // name_type = host_name
		sn = binary.BigEndian.AppendUint16(sn, uint16(len(name)))
		sn = append(sn, name...)
		list := binary.BigEndian.AppendUint16(nil, uint16(len(sn)))
		list = append(list, sn...)
		ext = binary.BigEndian.AppendUint16(ext, extServerName)
		ext = binary.BigEndian.AppendUint16(ext, uint16(len(list)))
		ext = append(ext, list...)
	}

	hs := binary.BigEndian.AppendUint16(nil, 0x0303) // client version TLS1.2
	hs = append(hs, make([]byte, 32)...)             // random
	hs = append(hs, 0x00)                            // session id len
	hs = binary.BigEndian.AppendUint16(hs, 2)        // cipher suites len
	hs = binary.BigEndian.AppendUint16(hs, 0x1301)   // TLS_AES_128_GCM_SHA256
	hs = append(hs, 0x01, 0x00)                      // compression: len=1, null
	hs = binary.BigEndian.AppendUint16(hs, uint16(len(ext)))
	hs = append(hs, ext...)

	body := []byte{handshakeClientHello}
	body = append(body, byte(len(hs)>>16), byte(len(hs)>>8), byte(len(hs)))
	body = append(body, hs...)

	rec := []byte{recordTypeHandshake, 0x03, 0x01}
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(body)))
	return append(rec, body...)
}

func TestTLSServerName(t *testing.T) {
	for _, want := range []string{"www.example.com", "a.b.c.d.example.org", "localhost.localdomain"} {
		got, ok := Host(buildClientHello(want))
		if !ok || got.Host != want || got.Proto != "tls" {
			t.Fatalf("SNI %q: got %+v ok=%v", want, got, ok)
		}
	}
}

func TestTLSRejectsNonTLS(t *testing.T) {
	cases := map[string][]byte{
		"空":              nil,
		"SSH 横幅":         []byte("SSH-2.0-OpenSSH_9.0\r\n"),
		"截断的记录头":         {0x16, 0x03},
		"不是 ClientHello": func() []byte { b := buildClientHello("a.com"); b[5] = 0x02; return b }(),
		"没有 SNI 扩展":      buildClientHello(""),
		"SNI 里是 IP":      buildClientHello("1.2.3.4"),
	}
	for name, b := range cases {
		if r, ok := Host(b); ok {
			t.Fatalf("%s 不该嗅探成功，得到 %+v", name, r)
		}
	}
}

func TestHTTPHost(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"GET /index HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: x\r\n\r\n", "www.example.com"},
		{"POST /a HTTP/1.0\r\nhost: api.example.com:8443\r\n\r\n", "api.example.com"},
		{"CONNECT mirror.example.com:443 HTTP/1.1\r\nHost: mirror.example.com:443\r\n\r\n", "mirror.example.com"},
	}
	for _, c := range cases {
		r, ok := Host([]byte(c.raw))
		if !ok || r.Host != c.want || r.Proto != "http" {
			t.Fatalf("%q → %+v ok=%v，想要 %q", c.raw, r, ok, c.want)
		}
	}
}

func TestHTTPRejectsBadHost(t *testing.T) {
	cases := []string{
		"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n",  // IP 字面量没意义
		"GET / HTTP/1.1\r\nX-Nothing: a\r\n\r\n",   // 没有 Host
		"GET / HTTP/1.1\r\nHost: bad host\r\n\r\n", // 含空格
		"GET / HTTP/1.1\r\nHost: " + string(make([]byte, 300)) + "\r\n\r\n",
	}
	for _, raw := range cases {
		if r, ok := Host([]byte(raw)); ok {
			t.Fatalf("%q 不该嗅探成功，得到 %+v", raw, r)
		}
	}
}

// 首包被截断（真实网络里很常见：SNI 在扩展区靠后）时不能崩。
func TestTruncatedHelloNoPanic(t *testing.T) {
	full := buildClientHello("very.long.subdomain.example.com")
	for i := 0; i < len(full); i++ {
		_ = func() (ok bool) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("截到 %d 字节时 panic: %v", i, r)
				}
			}()
			_, ok = Host(full[:i])
			return ok
		}()
	}
	// 完整包必须还能认出来
	if r, ok := Host(full); !ok || r.Host != "very.long.subdomain.example.com" {
		t.Fatalf("完整包认不出: %+v ok=%v", r, ok)
	}
}

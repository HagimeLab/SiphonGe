package outbound

import (
	"bytes"
	"io"
	"testing"
)

type memWriter struct{ b bytes.Buffer }

func (w *memWriter) Write(p []byte) (int, error) { return w.b.Write(p) }

// TestVisionRoundTrip 锁住 Vision 帧格式：写端产出必须能被读端原样还原，
// 且在检测到内层 TLS 应用数据后正确切到裸流。
func TestVisionRoundTrip(t *testing.T) {
	uuid := bytes.Repeat([]byte{0xAB}, 16)
	var out memWriter
	w := newVisionWriter(&out, uuid)

	payloads := [][]byte{
		[]byte("GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\n\r\n"),
		append([]byte{0x17, 0x03, 0x03, 0x04, 0x00}, bytes.Repeat([]byte{0x5A}, 1024)...), // 内层 TLS 应用数据
		[]byte("tail-after-tls"),
	}
	var want []byte
	for _, p := range payloads {
		if _, err := w.Write(p); err != nil {
			t.Fatalf("写失败: %v", err)
		}
		want = append(want, p...)
	}
	// padding 结束后应该是裸流
	raw := []byte("raw-after-vision")
	if _, err := w.Write(raw); err != nil {
		t.Fatalf("写裸流失败: %v", err)
	}
	want = append(want, raw...)

	r := newVisionReader(bytes.NewReader(out.b.Bytes()), uuid)
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("读失败: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("回环不一致: got %d 字节, want %d 字节", len(got), len(want))
	}
}

// TestVisionReaderPassthrough 服务端未做 Vision 封装时，读端必须直接放行裸流。
func TestVisionReaderPassthrough(t *testing.T) {
	uuid := bytes.Repeat([]byte{0xAB}, 16)
	raw := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	r := newVisionReader(bytes.NewReader(raw), uuid)
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("读失败: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("裸流未原样返回: %q", got)
	}
}

// TestVisionEmitEmpty 首包无业务数据时，要能发出一个纯 padding 块把头带出去。
func TestVisionEmitEmpty(t *testing.T) {
	uuid := bytes.Repeat([]byte{0xCD}, 16)
	hdr := []byte("VLESS-HEADER-BYTES")
	var out memWriter
	w := newVisionWriter(&out, uuid)
	w.setPrefix(hdr)
	if err := w.emitEmpty(); err != nil {
		t.Fatalf("emitEmpty 失败: %v", err)
	}
	b := out.b.Bytes()
	if !bytes.HasPrefix(b, hdr) {
		t.Fatal("首块没有带出 VLESS 头")
	}
	if len(b) < len(hdr)+vUUIDLen+5+900 {
		t.Fatalf("padding 不足，头容易被识别：总长 %d", len(b))
	}
	if !bytes.Equal(b[len(hdr):len(hdr)+vUUIDLen], uuid) {
		t.Fatal("首块 UUID 不对")
	}
}

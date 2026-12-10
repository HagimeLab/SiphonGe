package outbound

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// 用标准库的 h2c（明文 HTTP/2 prior-knowledge）起一个测试服务端，
// 分别模拟 gun 的 gRPC 帧协议与 mihomo 的 h2（PUT + 流式 body）。
func newH2CServer(t *testing.T, h http.HandlerFunc) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: h, Protocols: p}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln
}

func TestGRPCStreamRoundTrip(t *testing.T) {
	ln := newH2CServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pvgrpc/Tun" {
			t.Errorf("路径不对: %s", r.URL.Path)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/grpc" {
			t.Errorf("Content-Type 不对: %s", ct)
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		br := bufio.NewReader(r.Body)
		for {
			var head [5]byte
			if _, err := io.ReadFull(br, head[:]); err != nil {
				return
			}
			msgLen := binary.BigEndian.Uint32(head[1:5])
			msg := make([]byte, msgLen)
			if _, err := io.ReadFull(br, msg); err != nil {
				return
			}
			// 原样把 Hunk 回弹
			out := append([]byte{0x00}, head[1:5]...)
			out = append(out, msg...)
			if _, err := w.Write(out); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
	})

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	c, err := dialGRPCStream(context.Background(), raw, "localhost", "pvgrpc", "")
	if err != nil {
		t.Fatalf("dialGRPCStream 失败: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := c.Write([]byte("hello-grpc")); err != nil {
		t.Fatalf("写失败: %v", err)
	}
	buf := make([]byte, 32)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("读失败: %v", err)
	}
	if string(buf[:n]) != "hello-grpc" {
		t.Fatalf("回显不对: %q", buf[:n])
	}
}

func TestH2StreamRoundTrip(t *testing.T) {
	ln := newH2CServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("方法不对: %s", r.Method)
		}
		if r.URL.Path != "/pvpath" {
			t.Errorf("路径不对: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		br := bufio.NewReader(r.Body)
		buf := make([]byte, 4096)
		for {
			n, err := br.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
				if fl != nil {
					fl.Flush()
				}
			}
			if err != nil {
				return
			}
		}
	})

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	c, err := dialH2Stream(context.Background(), raw, http.MethodPut, "localhost", "/pvpath", nil)
	if err != nil {
		t.Fatalf("dialH2Stream 失败: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := c.Write([]byte("hello-h2")); err != nil {
		t.Fatalf("写失败: %v", err)
	}
	buf := make([]byte, 32)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("读失败: %v", err)
	}
	if string(buf[:n]) != "hello-h2" {
		t.Fatalf("回显不对: %q", buf[:n])
	}
}

// 服务端返回非 200 时必须报错，而不是把连接当隧道用。
func TestH2StreamRejectsBadStatus(t *testing.T) {
	ln := newH2CServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	c, err := dialH2Stream(context.Background(), raw, http.MethodPut, "localhost", "/nope", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := c.Write([]byte("x")); err != nil {
		return // 写的时候就发现失败，正确
	}
	buf := make([]byte, 8)
	if _, err := c.Read(buf); err == nil {
		t.Fatal("404 时 Read 必须失败")
	}
}

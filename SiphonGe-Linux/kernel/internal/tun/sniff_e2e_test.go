// 端到端验证：用"另一套 gVisor 栈"当客户端，真实跑三次握手 + 首包 + 回程。
//
// 为什么不用手工拼包：SYN 之后直接带 payload 的合成包会被 netstack 丢掉
// （CreateEndpoint 的握手期语义），拼得再合规也验证不到数据面。这里让对端
// 栈自己维护 TCP 状态机，我们只搬包，等价于真机流量，但不需要管理员权限。
package tun

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// startPeerStack 建一个对端栈（地址 10.0.0.2/24），并与我们的 fakeDevice 对接：
// 对端发出的包 → dev.in；dev.out 的包 → 对端 InjectInbound。
func startPeerStack(t *testing.T, dev *fakeDevice) *stack.Stack {
	t.Helper()
	cep := channel.New(64, 1500, "")
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	const nicID = tcpip.NICID(2)
	if err := st.CreateNIC(nicID, cep); err != nil {
		t.Fatalf("对端建网卡: %v", err)
	}
	st.SetPromiscuousMode(nicID, true)
	st.SetSpoofing(nicID, true)
	local := netip.MustParseAddr("10.0.0.2")
	if err := st.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol: header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFromSlice(local.AsSlice()),
			PrefixLen: 24,
		},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("对端配地址: %v", err)
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		cep.Close()
		st.Close()
	})

	// 对端 → 我方
	go func() {
		for {
			pkt := cep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			b := append([]byte(nil), v.AsSlice()...)
			pkt.DecRef()
			if len(b) == 0 {
				continue
			}
			select {
			case dev.in <- b:
			case <-ctx.Done():
				return
			}
		}
	}()
	// 我方 → 对端
	go func() {
		for {
			select {
			case b := <-dev.out:
				pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
				cep.InjectInbound(header.IPv4ProtocolNumber, pb)
				pb.DecRef()
			case <-ctx.Done():
				return
			}
		}
	}()
	return st
}

// 端到端：对端栈真实拨号 93.184.216.34:443 → 发 ClientHello → 嗅探出 SNI →
// 首包逐个字节回放到下游 → 下游回包能原路回到对端（证明双向通路 + 半关闭都没丢）。
func TestStackSniffEndToEndWithPeerStack(t *testing.T) {
	h := &fakeHandler{peer: make(chan net.Conn, 1)}
	_, dev := startFakeTunWith(t, h, Config{Sniffer: DefaultSniffConfig(), Logf: t.Logf})
	clientStack := startPeerStack(t, dev)

	type dialResult struct {
		conn *gonet.TCPConn
		err  error
	}
	resCh := make(chan dialResult, 1)
	go func() {
		c, err := gonet.DialTCP(clientStack,
			tcpip.FullAddress{Addr: tcpip.AddrFromSlice(net.IPv4(93, 184, 216, 34).To4()), Port: 443},
			header.IPv4ProtocolNumber)
		resCh <- dialResult{conn: c, err: err}
	}()

	var res dialResult
	select {
	case res = <-resCh:
	case <-time.After(5 * time.Second):
		t.Fatal("对端栈拨号超时（数据面没通）")
	}
	if res.err != nil {
		t.Fatalf("对端栈拨号失败: %v", res.err)
	}
	client := res.conn
	defer client.Close()

	hello := sniffClientHello("e2e.example.com")
	if _, err := client.Write(hello); err != nil {
		t.Fatalf("对端写首包: %v", err)
	}

	// 1) 嗅探：DialTCP 必须拿到首包里的域名
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && h.dialed.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if h.dialed.Load() == 0 {
		t.Fatal("DialTCP 没被调用")
	}
	if got, _ := h.lastHost.Load().(string); got != "e2e.example.com" {
		t.Fatalf("嗅探域名 = %q，想要 e2e.example.com", got)
	}

	// 2) 回放：下游读到的必须与首包逐字节一致
	var peer net.Conn
	select {
	case peer = <-h.peer:
	case <-time.After(3 * time.Second):
		t.Fatal("拿不到下游连接")
	}
	defer peer.Close()
	got := make([]byte, len(hello))
	if _, err := io.ReadFull(peer, got); err != nil {
		t.Fatalf("下游没收到回放首包: %v", err)
	}
	if !bytes.Equal(got, hello) {
		t.Fatalf("回放内容不一致：%d vs %d 字节", len(got), len(hello))
	}

	// 3) 回程：下游写响应，对端必须读到（双向 + prefixConn 不挡写）
	want := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	if _, err := peer.Write(want); err != nil {
		t.Fatalf("下游写响应: %v", err)
	}
	echo := make([]byte, len(want))
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatalf("对端没收到响应: %v", err)
	}
	if !bytes.Equal(echo, want) {
		t.Fatalf("响应不一致：%q", string(echo))
	}
}

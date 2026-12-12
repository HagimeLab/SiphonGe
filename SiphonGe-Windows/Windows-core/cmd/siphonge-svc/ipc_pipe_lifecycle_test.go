package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// 探针：不存在的管道名必须拨不通；建了再关也必须拨不通。
func TestProbePipeLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	if c, err := dialPipe(ctx, `\\.\pipe\SiphonGe\deadbeefdeadbeef`); err == nil {
		_ = c.Close()
		t.Fatal("不存在的管道居然能连上：openPipe/dialPipe 有 bug")
	}

	name := pipeNameFor(`C:\Windows\Temp\pvipc\probe-lifecycle.sock`)
	l, err := listenPipe(name, "")
	if err != nil {
		t.Fatalf("listenPipe: %v", err)
	}
	ctx1, c1 := context.WithTimeout(context.Background(), 2*time.Second)
	if c, err := dialPipe(ctx1, name); err != nil {
		c1()
		t.Fatalf("建好之后必须能连上: %v", err)
	} else {
		_ = c.Close()
	}
	c1()
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	ctx2, c2 := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer c2()
	if c, err := dialPipe(ctx2, name); err == nil {
		_ = c.Close()
		t.Fatal("关闭后仍能连上：实例没被销毁")
	}
}

// Close 必须把首实例（FIRST_PIPE_INSTANCE）也一起收掉，不能只关后续实例。
func TestSeedInstanceClosedWithListener(t *testing.T) {
	name := pipeNameFor(`C:\Windows\Temp\pvipc\seed-close.sock`)
	l, err := listenPipe(name, "")
	if err != nil {
		t.Fatalf("listenPipe: %v", err)
	}
	_ = l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	if c, err := dialPipe(ctx, name); err == nil {
		_ = c.Close()
		t.Fatal("关掉 Listener 后首实例仍可连：seed 没被登记进 pending")
	}
}

// 同名管道已被占用时，listenPipe 必须拒绝而不是接到别人后面。
func TestListenPipeRefusesSquattedName(t *testing.T) {
	name := pipeNameFor(`C:\Windows\Temp\pvipc\squat.sock`)
	foreign, err := createPipeInstanceEx(name, pipeSDDL(), fileFlagFirstPipeInstance)
	if err != nil {
		t.Fatalf("造占位实例失败: %v", err)
	}
	defer windows.CloseHandle(foreign)

	if l, err := listenPipe(name, ""); err == nil {
		_ = l.Close()
		t.Fatal("同名管道已被占用时不得监听成功")
	}
}

// Read/Write 超时后必须等内核真的收掉这次 IO 再释放 Overlapped。
// 高频反复超时是唯一能稳定暴露 use-after-free 的姿势：一旦没排空，
// 进程会随机崩在 defer 之后（-race 下更明显）。
func TestPipeTimeoutCancelIsSafeUnderChurn(t *testing.T) {
	name := pipeNameFor(`C:\Windows\Temp\pvipc\timeout-churn.sock`)
	l, err := listenPipe(name, "")
	if err != nil {
		t.Fatalf("listenPipe: %v", err)
	}
	defer l.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cli, err := dialPipe(ctx, name)
	if err != nil {
		t.Fatalf("连管道失败: %v", err)
	}
	defer cli.Close()

	// 服务端拿到这条连接（accept 侧不读，让客户端的读一直挂到超时）。
	srv, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer srv.Close()

	buf := make([]byte, 4)
	for i := 0; i < 200; i++ {
		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
		_, err := cli.Read(buf)
		if err == nil {
			t.Fatalf("第 %d 次读不该有数据", i)
		}
		var te interface{ Timeout() bool }
		if !errors.As(err, &te) || !te.Timeout() {
			t.Fatalf("第 %d 次读的期望是超时错误，实际是 %v", i, err)
		}
	}
	// 超时分支复用了同一批事件/Overlapped 语义，跑完仍要能正常收发一次。
	_ = cli.SetReadDeadline(time.Time{})
	if _, err := srv.Write([]byte("ok")); err != nil {
		t.Fatalf("服务端写失败: %v", err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := cli.Read(buf); err != nil || n != 2 {
		t.Fatalf("收尾读失败: n=%d err=%v", n, err)
	}
}

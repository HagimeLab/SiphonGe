package main

import (
	"context"
	"testing"
	"time"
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

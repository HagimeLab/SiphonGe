//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/sysproxy"
)

func tempStore(t *testing.T) *stateStore {
	t.Helper()
	dir := t.TempDir()
	s := newStateStore(dir)
	if err := s.ensure(); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	return s
}

func sampleState() sysproxy.State {
	return sysproxy.State{
		ProxyEnable:   0,
		ProxyServer:   "127.0.0.1:17890",
		ProxyOverride: "<local>",
		HadServer:     true,
		HadOverride:   true,
	}
}

func TestSysproxySnapshotRoundTrip(t *testing.T) {
	s := tempStore(t)
	want := sampleState()
	if err := s.saveSysproxy(want); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := s.loadSysproxy()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got != want {
		t.Fatalf("roundtrip mismatch: got %+v want %+v", got, want)
	}
	info := s.sysproxySnapshotInfo()
	if !info.Exists || !info.Valid || info.Version != stateVersion || info.SavedAt == "" {
		t.Fatalf("unexpected info: %+v", info)
	}
	// 原子写不应留下临时文件
	entries, _ := os.ReadDir(s.dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("残留临时文件: %s", e.Name())
		}
	}
}

func TestSnapshotTamperRejected(t *testing.T) {
	s := tempStore(t)
	if err := s.saveSysproxy(sampleState()); err != nil {
		t.Fatalf("save: %v", err)
	}
	b, _ := os.ReadFile(s.sysproxyPath())
	// 改载荷但保留旧 sha256：必须被判为损坏
	tampered := strings.Replace(string(b), `"proxy_enable": 0`, `"proxy_enable": 1`, 1)
	if tampered == string(b) {
		t.Fatal("测试前提失效：载荷未被修改")
	}
	if err := os.WriteFile(s.sysproxyPath(), []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadSysproxy(); err == nil {
		t.Fatal("篡改后的快照不应被接受")
	}
	if info := s.sysproxySnapshotInfo(); info.Valid {
		t.Fatalf("info 仍报告有效: %+v", info)
	}
}

func TestSnapshotFutureVersionRejected(t *testing.T) {
	s := tempStore(t)
	env := map[string]any{
		"version":  stateVersion + 1,
		"saved_at": time.Now().Format(time.RFC3339),
		"sha256":   "deadbeef",
		"payload":  map[string]any{"proxy_enable": 1},
	}
	b, _ := json.Marshal(env)
	if err := os.WriteFile(s.sysproxyPath(), b, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := s.loadSysproxy()
	if err == nil || !strings.Contains(err.Error(), "版本") {
		t.Fatalf("期望版本拒绝，得到 %v", err)
	}
}

func TestLegacyMigration(t *testing.T) {
	s := tempStore(t)
	exeDir := t.TempDir()
	old := filepath.Join(exeDir, "sysproxy-state.json")
	raw, _ := json.MarshalIndent(sampleState(), "", "  ")
	if err := os.WriteFile(old, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	s.migrateLegacy(exeDir)

	if _, err := os.Stat(old + ".migrated"); err != nil {
		t.Fatalf("旧文件应被改名作废: %v", err)
	}
	got, err := s.loadSysproxy()
	if err != nil {
		t.Fatalf("迁移后应可读取: %v", err)
	}
	if got != sampleState() {
		t.Fatalf("迁移内容不符: %+v", got)
	}
	if !s.sysproxySnapshotInfo().Valid {
		t.Fatal("迁移后快照应带有效信封")
	}
}

func TestMigrationDoesNotOverwriteExisting(t *testing.T) {
	s := tempStore(t)
	current := sysproxy.State{ProxyEnable: 1, ProxyServer: "127.0.0.1:1", HadServer: true}
	if err := s.saveSysproxy(current); err != nil {
		t.Fatal(err)
	}
	exeDir := t.TempDir()
	raw, _ := json.Marshal(sampleState())
	_ = os.WriteFile(filepath.Join(exeDir, "sysproxy-state.json"), raw, 0o644)

	s.migrateLegacy(exeDir)

	got, err := s.loadSysproxy()
	if err != nil {
		t.Fatal(err)
	}
	if got != current {
		t.Fatalf("新快照被旧文件覆盖: %+v", got)
	}
}

package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"safety-gateway/internal/admin"
	"safety-gateway/internal/config"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitStatus(t *testing.T, m *moderationManager, wantAddr string, wantErr bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		addr, errMsg := m.Status()
		if addr == wantAddr && (errMsg != "") == wantErr {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	addr, errMsg := m.Status()
	t.Fatalf("moderation status = (%q, %q), want addr=%q err=%v", addr, errMsg, wantAddr, wantErr)
}

func httpGetStatus(t *testing.T, url string) int {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func TestModerationManagerHotReload(t *testing.T) {
	m := newModerationManager(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(m.Close)

	addr1 := freeAddr(t)
	m.Reconcile(true, addr1)
	waitStatus(t, m, addr1, false)
	if code := httpGetStatus(t, "http://"+addr1+"/healthz"); code != http.StatusOK {
		t.Fatalf("addr1 healthz = %d", code)
	}

	// Reconciling the same address keeps the listener alive.
	m.Reconcile(true, addr1)
	waitStatus(t, m, addr1, false)

	// Rebinding to a new address closes the old listener and starts the new one.
	addr2 := freeAddr(t)
	m.Reconcile(true, addr2)
	waitStatus(t, m, addr2, false)
	if code := httpGetStatus(t, "http://"+addr2+"/healthz"); code != http.StatusOK {
		t.Fatalf("addr2 healthz = %d", code)
	}
	if conn, err := net.DialTimeout("tcp", addr1, 200*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("old moderation listener %s still accepts connections", addr1)
	}

	// A failed bind keeps the previous listener running and reports the error.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy port: %v", err)
	}
	defer occupied.Close()
	m.Reconcile(true, occupied.Addr().String())
	waitStatus(t, m, addr2, true)
	if code := httpGetStatus(t, "http://"+addr2+"/healthz"); code != http.StatusOK {
		t.Fatalf("addr2 healthz after failed rebind = %d", code)
	}

	// Disabling stops the listener and clears the error.
	m.Reconcile(false, addr2)
	waitStatus(t, m, "", false)
	if conn, err := net.DialTimeout("tcp", addr2, 200*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("disabled moderation listener %s still accepts connections", addr2)
	}
}

func TestServerReconcilesModerationFromSettings(t *testing.T) {
	store, err := config.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	webFS := fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("<!doctype html><html></html>")}}
	addr := freeAddr(t)
	set := store.Settings()
	set.ModerationAPIEnabled = true
	set.ModerationAPIAddr = addr
	if err := store.UpdateSettings(set); err != nil {
		t.Fatalf("enable moderation: %v", err)
	}

	info := &admin.Info{}
	srv := New(store, webFS, Options{ProxyAddr: freeAddr(t), AdminAddr: freeAddr(t)}, info, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})

	waitStatus(t, srv.moderation, addr, false)
	if code := httpGetStatus(t, "http://"+addr+"/healthz"); code != http.StatusOK {
		t.Fatalf("moderation healthz = %d", code)
	}

	// Disabling from settings stops the listener synchronously, before the save returns.
	next := store.Settings()
	next.ModerationAPIEnabled = false
	if err := store.UpdateSettings(next); err != nil {
		t.Fatalf("disable moderation: %v", err)
	}
	if addr, errMsg := srv.moderation.Status(); addr != "" || errMsg != "" {
		t.Fatalf("status after disable = (%q, %q)", addr, errMsg)
	}

	// Re-enabling on a new address starts the listener again.
	addr2 := freeAddr(t)
	next = store.Settings()
	next.ModerationAPIEnabled = true
	next.ModerationAPIAddr = addr2
	if err := store.UpdateSettings(next); err != nil {
		t.Fatalf("re-enable moderation: %v", err)
	}
	if addr, errMsg := srv.moderation.Status(); addr != addr2 || errMsg != "" {
		t.Fatalf("status after re-enable = (%q, %q), want %q", addr, errMsg, addr2)
	}
	waitStatus(t, srv.moderation, addr2, false)
	if code := httpGetStatus(t, "http://"+addr2+"/healthz"); code != http.StatusOK {
		t.Fatalf("moderation healthz after re-enable = %d", code)
	}

	// The admin version endpoint reflects the live listener state.
	client := &http.Client{Timeout: 2 * time.Second}
	var version map[string]string
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, err := client.Get("http://" + info.AdminAddr + "/api/version")
		if err == nil {
			decodeErr := json.NewDecoder(resp.Body).Decode(&version)
			_ = resp.Body.Close()
			if decodeErr != nil {
				t.Fatalf("decode version: %v", decodeErr)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET /api/version: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if version["moderation_addr"] != addr2 || version["moderation_error"] != "" {
		t.Fatalf("version moderation fields = %q / %q", version["moderation_addr"], version["moderation_error"])
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server run: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not stop")
	}
}

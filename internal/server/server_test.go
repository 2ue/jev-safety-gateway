package server

import (
	"path/filepath"
	"testing"
	"testing/fstest"

	"safety-gateway/internal/admin"
	"safety-gateway/internal/config"
)

func TestNewConfiguresOptionalModerationListener(t *testing.T) {
	store, err := config.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	webFS := fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("<!doctype html><html></html>")}}

	srv := New(store, webFS, Options{
		ProxyAddr:         ":8080",
		AdminAddr:         "127.0.0.1:8081",
		ModerationAddr:    "127.0.0.1:8082",
		ModerationAPIKeys: []string{"secret"},
	}, &admin.Info{}, nil)
	if srv.moderationSrv == nil {
		t.Fatal("moderation listener not configured")
	}
	if srv.moderationSrv.Addr != "127.0.0.1:8082" {
		t.Errorf("moderation addr = %q", srv.moderationSrv.Addr)
	}
	if srv.moderationSrv.Handler == nil {
		t.Error("moderation handler is nil")
	}

	disabled := New(store, webFS, Options{ProxyAddr: ":8080", AdminAddr: "127.0.0.1:8081"}, &admin.Info{}, nil)
	if disabled.moderationSrv != nil {
		t.Error("moderation listener configured with empty address")
	}
}

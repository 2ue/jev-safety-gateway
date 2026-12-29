package audit

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"safety-gateway/internal/config"
)

func openStore(t *testing.T) *config.Store {
	t.Helper()
	s, err := config.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestSyncSink(t *testing.T) {
	store := openStore(t)
	sink := NewSync(store)
	row := sink.Add(config.LogEntry{TraceID: "req_1", Decision: "allow", RiskLevel: "none"})
	if row.ID == 0 {
		t.Fatal("sync Add returned zero id")
	}
	sink.Complete(row, 12, 34)
	rows, _, err := store.QueryLogs(config.LogFilter{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %d, err = %v", len(rows), err)
	}
	if rows[0].UpstreamMS == nil || *rows[0].UpstreamMS != 12 || rows[0].LatencyMS != 34 {
		t.Errorf("completed row = %+v", rows[0])
	}
	sink.Close()
}

func TestAsyncSinkFlushAndComplete(t *testing.T) {
	store := openStore(t)
	sink := NewAsync(store)
	row := sink.Add(config.LogEntry{TraceID: "req_async", Decision: "allow", RiskLevel: "none"})
	sink.Complete(row, 20, 40)
	sink.Flush()
	rows, _, err := store.QueryLogs(config.LogFilter{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %d, err = %v", len(rows), err)
	}
	if rows[0].TraceID != "req_async" || rows[0].UpstreamMS == nil || *rows[0].UpstreamMS != 20 || rows[0].LatencyMS != 40 {
		t.Errorf("row = %+v", rows[0])
	}
	sink.Close()
	if sink.Dropped() != 0 {
		t.Errorf("dropped = %d, want 0", sink.Dropped())
	}
}

func TestAsyncSinkBatchAndClose(t *testing.T) {
	store := openStore(t)
	sink := NewAsync(store)
	for i := 0; i < 250; i++ {
		sink.Add(config.LogEntry{TraceID: "req", Decision: "allow", RiskLevel: "none", TS: time.Now()})
	}
	sink.Close()
	_, total, err := store.QueryLogs(config.LogFilter{Limit: 1000})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if total != 250 {
		t.Errorf("total = %d, want 250", total)
	}
}

func TestAsyncSinkAfterClose(t *testing.T) {
	store := openStore(t)
	sink := NewAsync(store)
	sink.Close()
	row := sink.Add(config.LogEntry{TraceID: "late", Decision: "allow", RiskLevel: "none"})
	sink.Complete(row, 1, 2)
	sink.Flush()
	sink.Close()
	if sink.Dropped() == 0 {
		t.Error("expected dropped count after close")
	}
}

func TestAsyncSinkReadsQueueConfig(t *testing.T) {
	store := openStore(t)
	if _, err := store.PatchSettings(map[string]json.RawMessage{
		"audit_queue_size":        json.RawMessage(`256`),
		"audit_batch_size":        json.RawMessage(`2`),
		"audit_flush_interval_ms": json.RawMessage(`10`),
	}); err != nil {
		t.Fatalf("patch settings: %v", err)
	}
	sink := NewAsync(store)
	if got := sink.QueueCap(); got != 256 {
		t.Fatalf("QueueCap = %d, want 256", got)
	}
	if _, err := store.PatchSettings(map[string]json.RawMessage{"audit_queue_size": json.RawMessage(`512`)}); err != nil {
		t.Fatalf("patch queue size: %v", err)
	}
	if got := sink.QueueCap(); got != 512 {
		t.Fatalf("QueueCap after update = %d, want 512", got)
	}
	sink.Add(config.LogEntry{TraceID: "req_cfg", Decision: "allow", RiskLevel: "none"})
	sink.Flush()
	if sink.QueueLen() != 0 {
		t.Errorf("QueueLen = %d, want 0 after flush", sink.QueueLen())
	}
	sink.Close()
}

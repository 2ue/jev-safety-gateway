// Package audit provides the audit sink used by the proxy. The synchronous
// sink writes directly to SQLite (used by tests); the asynchronous sink batches
// inserts and forward-completion updates on a bounded queue so the request path
// is not blocked by SQLite.
package audit

import (
	"sync"
	"sync/atomic"
	"time"

	"safety-gateway/internal/config"
)

// Row identifies an audit row for a later forward-completion update.
type Row struct {
	ID      int64
	TraceID string
}

// Sink receives audit rows and forward-completion updates.
type Sink interface {
	Add(config.LogEntry) Row
	Complete(r Row, upstreamMS, totalMS int64)
	Close()
}

// NewSync returns a sink that writes synchronously.
func NewSync(store *config.Store) Sink { return &syncSink{store: store} }

type syncSink struct{ store *config.Store }

func (s *syncSink) Add(e config.LogEntry) Row {
	id := s.store.AddLog(e)
	return Row{ID: id, TraceID: e.TraceID}
}

func (s *syncSink) Complete(r Row, upstreamMS, totalMS int64) {
	s.store.UpdateLogForward(r.ID, upstreamMS, totalMS)
}

func (s *syncSink) Close() {}

// NewAsync returns a sink with a bounded queue and batched writes. Queue size,
// batch size and flush interval are read from store settings and can be
// changed while the gateway is running.
func NewAsync(store *config.Store) *AsyncSink {
	a := &AsyncSink{
		store: store,
		wake:  make(chan struct{}, 1),
		done:  make(chan struct{}),
	}
	a.cond = sync.NewCond(&a.mu)
	a.mu.Lock()
	a.applyConfigLocked(store.Settings())
	a.mu.Unlock()
	a.wg.Add(1)
	go a.run()
	return a
}

// AsyncSink batches audit writes on a background goroutine.
type AsyncSink struct {
	store *config.Store
	mu    sync.Mutex
	cond  *sync.Cond
	buf   []op
	head  int
	count int

	limit      int
	batchSize  int
	flushEvery time.Duration

	closed  bool
	dropped atomic.Int64
	wake    chan struct{}
	wg      sync.WaitGroup
	done    chan struct{}
	once    sync.Once
}

type opKind int

const (
	opAdd opKind = iota
	opComplete
	opBarrier
)

type op struct {
	kind       opKind
	entry      config.LogEntry
	row        Row
	upstreamMS int64
	totalMS    int64
	barrier    chan struct{}
}

func (a *AsyncSink) applyConfigLocked(set config.Settings) {
	limit := set.AuditQueueSize
	if limit <= 0 {
		limit = config.DefaultAuditQueueSize
	}
	if limit > config.MaxAuditQueueSize {
		limit = config.MaxAuditQueueSize
	}
	batch := set.AuditBatchSize
	if batch <= 0 {
		batch = config.DefaultAuditBatchSize
	}
	if batch > config.MaxAuditBatchSize {
		batch = config.MaxAuditBatchSize
	}
	flush := time.Duration(set.AuditFlushIntervalMS) * time.Millisecond
	if flush <= 0 {
		flush = time.Duration(config.DefaultAuditFlushIntervalMS) * time.Millisecond
	}
	if maxFlush := time.Duration(config.MaxAuditFlushIntervalMS) * time.Millisecond; flush > maxFlush {
		flush = maxFlush
	}
	a.limit = limit
	a.batchSize = batch
	a.flushEvery = flush
	a.resizeLocked(limit)
}

// resizeLocked resizes the ring buffer while keeping already queued items.
// When the configured limit shrinks below the current queue length, existing
// items stay until drained and new pushes are rejected until the queue drops
// below the new limit.
func (a *AsyncSink) resizeLocked(limit int) {
	if limit < 1 {
		limit = 1
	}
	target := limit
	if a.count > target {
		target = a.count
	}
	if len(a.buf) == target {
		return
	}
	next := make([]op, target)
	for i := 0; i < a.count; i++ {
		next[i] = a.buf[(a.head+i)%len(a.buf)]
	}
	a.buf = next
	a.head = 0
}

func (a *AsyncSink) refreshLocked() {
	a.applyConfigLocked(a.store.Settings())
}

func (a *AsyncSink) pushLocked(o op) bool {
	if a.closed {
		return false
	}
	a.refreshLocked()
	if a.count >= a.limit {
		return false
	}
	if len(a.buf) < a.limit {
		a.resizeLocked(a.limit)
	}
	if len(a.buf) == 0 {
		a.buf = make([]op, 1)
	}
	idx := (a.head + a.count) % len(a.buf)
	a.buf[idx] = o
	a.count++
	a.signal()
	return true
}

func (a *AsyncSink) popLocked() op {
	o := a.buf[a.head]
	a.buf[a.head] = op{}
	a.head = (a.head + 1) % len(a.buf)
	a.count--
	return o
}

func (a *AsyncSink) signal() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *AsyncSink) Add(e config.LogEntry) Row {
	row := Row{TraceID: e.TraceID}
	a.mu.Lock()
	if !a.pushLocked(op{kind: opAdd, entry: e}) {
		a.dropped.Add(1)
	}
	a.mu.Unlock()
	return row
}

func (a *AsyncSink) Complete(r Row, upstreamMS, totalMS int64) {
	a.mu.Lock()
	if !a.pushLocked(op{kind: opComplete, row: r, upstreamMS: upstreamMS, totalMS: totalMS}) {
		a.dropped.Add(1)
	}
	a.mu.Unlock()
}

// Flush blocks until every operation enqueued before the call has been written.
func (a *AsyncSink) Flush() {
	barrier := make(chan struct{})
	a.mu.Lock()
	for {
		a.refreshLocked()
		if a.closed {
			a.mu.Unlock()
			return
		}
		if a.count < a.limit {
			if a.pushLocked(op{kind: opBarrier, barrier: barrier}) {
				a.mu.Unlock()
				<-barrier
				return
			}
			continue
		}
		a.cond.Wait()
	}
}

// Dropped returns the number of operations dropped because the queue was full.
func (a *AsyncSink) Dropped() int64 { return a.dropped.Load() }

// QueueLen returns the current number of queued operations.
func (a *AsyncSink) QueueLen() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.count
}

// QueueCap returns the configured queue capacity.
func (a *AsyncSink) QueueCap() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.refreshLocked()
	return a.limit
}

func (a *AsyncSink) Close() {
	a.once.Do(func() {
		a.mu.Lock()
		a.closed = true
		a.cond.Broadcast()
		a.mu.Unlock()
		a.signal()
		a.wg.Wait()
		close(a.done)
	})
}

func (a *AsyncSink) run() {
	defer a.wg.Done()
	var batch []op
	var timer *time.Timer
	var timerC <-chan time.Time
	var timerInterval time.Duration

	stopTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timerC = nil
		timerInterval = 0
	}
	resetTimer := func(d time.Duration) {
		if timer == nil {
			timer = time.NewTimer(d)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(d)
		}
		timerC = timer.C
		timerInterval = d
	}
	flush := func() {
		if len(batch) == 0 {
			return
		}
		for _, o := range batch {
			switch o.kind {
			case opAdd:
				a.store.AddLog(o.entry)
			case opComplete:
				a.store.UpdateLogForwardByTrace(o.row.TraceID, o.upstreamMS, o.totalMS)
			case opBarrier:
				close(o.barrier)
			}
		}
		batch = batch[:0]
		stopTimer()
	}

	for {
		a.mu.Lock()
		a.refreshLocked()
		batchSize := a.batchSize
		flushEvery := a.flushEvery
		for len(batch) < batchSize && a.count > 0 {
			batch = append(batch, a.popLocked())
			a.cond.Broadcast()
		}
		closed := a.closed
		remaining := a.count
		a.mu.Unlock()

		if len(batch) >= batchSize {
			flush()
			continue
		}
		if closed && remaining == 0 {
			flush()
			return
		}
		if len(batch) > 0 {
			if timerC == nil || timerInterval != flushEvery {
				resetTimer(flushEvery)
			}
			select {
			case <-a.wake:
			case <-timerC:
				flush()
			}
			continue
		}
		select {
		case <-a.wake:
		}
	}
}

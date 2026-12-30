package server

import (
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// moderationManager owns the optional standalone moderation API listener. The
// console settings are reconciled at runtime: enabling/disabling or changing
// the listen address starts, stops or rebinds the listener without restarting
// the process; API key changes are read by the handler from the store directly.
type moderationManager struct {
	handler http.Handler

	mu         sync.Mutex
	srv        *http.Server
	ln         net.Listener
	configured string
	boundAddr  string
	lastErr    string
	closed     bool
}

func newModerationManager(handler http.Handler) *moderationManager {
	return &moderationManager{handler: handler}
}

// Reconcile applies the desired enabled/address state. When rebinding to a new
// address fails, the previous listener is kept running and the error is
// reported through Status.
func (m *moderationManager) Reconcile(enabled bool, addr string) {
	addr = strings.TrimSpace(addr)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	if !enabled {
		m.stopLocked()
		m.configured = ""
		m.lastErr = ""
		return
	}
	if addr == "" {
		m.stopLocked()
		m.configured = ""
		m.lastErr = "moderation_api_addr is required"
		return
	}
	if m.srv != nil && m.configured == addr {
		m.lastErr = ""
		return
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		m.lastErr = err.Error()
		log.Printf("moderation API listen on %s failed: %v", addr, err)
		return
	}
	old := m.srv
	srv := &http.Server{
		Addr:              addr,
		Handler:           m.handler,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	m.srv = srv
	m.ln = ln
	m.configured = addr
	m.boundAddr = displayAddr(ln.Addr())
	m.lastErr = ""
	go func() {
		log.Printf("moderation API listening on %s", ln.Addr())
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("moderation API error: %v", err)
			m.mu.Lock()
			if m.srv == srv {
				m.srv = nil
				m.ln = nil
				m.configured = ""
				m.boundAddr = ""
				m.lastErr = err.Error()
			}
			m.mu.Unlock()
		}
	}()
	if old != nil {
		_ = old.Close()
	}
}

// Status returns the currently bound address (empty when not listening) and
// the last listener error (empty when healthy/disabled).
func (m *moderationManager) Status() (addr, errMsg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.boundAddr, m.lastErr
}

// Close stops the listener and prevents any further reconcile from starting it.
func (m *moderationManager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	m.stopLocked()
	m.configured = ""
}

func (m *moderationManager) stopLocked() {
	if m.srv != nil {
		_ = m.srv.Close()
		m.srv = nil
		m.ln = nil
	}
	m.boundAddr = ""
}

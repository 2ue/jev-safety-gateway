package admin

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	sessionTTL     = 24 * time.Hour
	maxSessions    = 64
	exportTokenTTL = 60 * time.Second
)

// sessions is an in-memory bearer-token store with absolute expiry and a cap.
type sessions struct {
	mu  sync.Mutex
	m   map[string]sessionEntry
	ttl time.Duration
	max int
}

type sessionEntry struct {
	expires time.Time
	created time.Time
}

func newSessions(ttl time.Duration) *sessions {
	return &sessions{m: make(map[string]sessionEntry), ttl: ttl, max: maxSessions}
}

func (s *sessions) create() string {
	tok := randToken()
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.m) >= s.max {
		var oldestKey string
		var oldest time.Time
		first := true
		for k, e := range s.m {
			if first || e.created.Before(oldest) {
				oldestKey, oldest, first = k, e.created, false
			}
		}
		if !first {
			delete(s.m, oldestKey)
		}
	}
	s.m[tok] = sessionEntry{expires: now.Add(s.ttl), created: now}
	return tok
}

func (s *sessions) valid(tok string) bool {
	if tok == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[tok]
	if !ok {
		return false
	}
	if time.Now().After(e.expires) {
		delete(s.m, tok)
		return false
	}
	return true
}

func (s *sessions) revoke(tok string) {
	s.mu.Lock()
	delete(s.m, tok)
	s.mu.Unlock()
}

// exportTokens holds one-time CSV export tokens.
type exportTokens struct {
	mu sync.Mutex
	m  map[string]time.Time
}

func newExportTokens() *exportTokens { return &exportTokens{m: make(map[string]time.Time)} }

func (t *exportTokens) create() string {
	tok := randToken()
	now := time.Now()
	t.mu.Lock()
	for k, exp := range t.m {
		if now.After(exp) {
			delete(t.m, k)
		}
	}
	t.m[tok] = now.Add(exportTokenTTL)
	t.mu.Unlock()
	return tok
}

func (t *exportTokens) consume(tok string, now time.Time) bool {
	if tok == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	exp, ok := t.m[tok]
	if !ok {
		return false
	}
	delete(t.m, tok)
	return now.Before(exp)
}

// loginLimiter throttles failed admin logins per source IP.
type loginLimiter struct {
	mu      sync.Mutex
	entries map[string]*loginEntry
}

type loginEntry struct {
	failures     int
	first        time.Time
	blockedUntil time.Time
}

func newLoginLimiter() *loginLimiter { return &loginLimiter{entries: map[string]*loginEntry{}} }

func (l *loginLimiter) allow(ip string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[ip]
	if e == nil {
		return true, 0
	}
	if now.Before(e.blockedUntil) {
		return false, e.blockedUntil.Sub(now)
	}
	if now.Sub(e.first) > time.Minute {
		delete(l.entries, ip)
		return true, 0
	}
	return true, 0
}

func (l *loginLimiter) fail(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[ip]
	if e == nil || now.Sub(e.first) > time.Minute {
		e = &loginEntry{first: now}
		l.entries[ip] = e
	}
	e.failures++
	if e.failures >= 5 {
		e.blockedUntil = now.Add(5 * time.Minute)
		e.failures = 0
		e.first = now
	}
}

func (l *loginLimiter) success(ip string) {
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

func randToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hashPassword(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	return string(b), err
}

func checkPassword(hash, pw string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const p = "Bearer "
	if len(h) > len(p) && h[:len(p)] == p {
		return h[len(p):]
	}
	return ""
}

func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

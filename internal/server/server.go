// Package server wires the config store, review service, filtering proxy and
// admin UI into HTTP listeners: the proxy (public), the admin console (private)
// and the optional standalone moderation API listener.
package server

import (
	"context"
	"io/fs"
	"log"
	"net"
	"net/http"
	"time"

	"safety-gateway/internal/admin"
	"safety-gateway/internal/audit"
	"safety-gateway/internal/config"
	"safety-gateway/internal/proxy"
	"safety-gateway/internal/review"
	_ "safety-gateway/internal/review/aliyun"
	_ "safety-gateway/internal/review/openai"
	_ "safety-gateway/internal/review/qwenguard"
	_ "safety-gateway/internal/review/typesafe"
)

// Options holds the fixed proxy and admin listener addresses. The optional
// standalone moderation API listener is configured in the console settings and
// reconciled dynamically at runtime.
type Options struct {
	ProxyAddr string
	AdminAddr string
}

// Server holds the HTTP listeners.
type Server struct {
	store      *config.Store
	proxySrv   *http.Server
	adminSrv   *http.Server
	moderation *moderationManager
	proxy      *proxy.Handler
	info       *admin.Info
}

// New constructs the HTTP servers. info may be nil; when it is not, Run
// populates its addresses with the endpoints that actually came up. geo may be
// nil (no GeoIP configured).
func New(store *config.Store, webFS fs.FS, opts Options, info *admin.Info, geo config.GeoResolver) *Server {
	reviewer := review.NewService(store)
	sink := audit.NewAsync(store)
	proxyHandler := proxy.New(store, reviewer, sink)

	proxyMux := http.NewServeMux()
	proxyMux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	proxyMux.Handle("/", proxyHandler)

	moderation := newModerationManager(proxy.NewModerationHandler(proxyHandler))
	adminHandler := admin.New(store, webFS, info, proxyHandler.Abuse(), geo, reviewer)
	adminHandler.SetAuditStats(proxyHandler.AuditStats)
	adminHandler.SetModerationStatus(moderation.Status)

	s := &Server{
		store:      store,
		proxy:      proxyHandler,
		moderation: moderation,
		info:       info,
		proxySrv: &http.Server{
			Addr:              opts.ProxyAddr,
			Handler:           proxyMux,
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    64 << 10,
		},
		adminSrv: &http.Server{
			Addr:              opts.AdminAddr,
			Handler:           adminHandler,
			ReadHeaderTimeout: 15 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      5 * time.Minute,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    64 << 10,
		},
	}
	return s
}

// Run starts all configured listeners and blocks until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	proxyLn, err := net.Listen("tcp", s.proxySrv.Addr)
	if err != nil {
		return err
	}
	adminLn, err := net.Listen("tcp", s.adminSrv.Addr)
	if err != nil {
		_ = proxyLn.Close()
		return err
	}
	if s.info != nil {
		s.info.ProxyAddr = displayAddr(proxyLn.Addr())
		s.info.AdminAddr = displayAddr(adminLn.Addr())
	}
	s.store.SetOnSettingsChanged(s.reconcileModeration)
	s.reconcileModeration()

	go s.retentionLoop(ctx)

	errc := make(chan error, 2)
	go func() {
		log.Printf("proxy listening on %s", proxyLn.Addr())
		if err := s.proxySrv.Serve(proxyLn); err != nil && err != http.ErrServerClosed {
			errc <- err
		}
	}()
	go func() {
		log.Printf("admin listening on %s", adminLn.Addr())
		if err := s.adminSrv.Serve(adminLn); err != nil && err != http.ErrServerClosed {
			errc <- err
		}
	}()
	select {
	case <-ctx.Done():
	case err := <-errc:
		return err
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = s.proxySrv.Shutdown(shutCtx)
	_ = s.adminSrv.Shutdown(shutCtx)
	s.store.SetOnSettingsChanged(nil)
	s.moderation.Close()
	s.proxy.Close()
	return nil
}

func (s *Server) reconcileModeration() {
	set := s.store.Settings()
	s.moderation.Reconcile(set.ModerationAPIEnabled, set.ModerationAPIAddr)
}

func (s *Server) retentionLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		set := s.store.Settings()
		if set.LogRetentionDays > 0 {
			if n, err := s.store.PruneLogs(set.LogRetentionDays); err != nil {
				log.Printf("audit retention prune failed: %v", err)
			} else if n > 0 {
				log.Printf("pruned %d audit rows older than %d days", n, set.LogRetentionDays)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// displayAddr renders a bound listener address for the console.
func displayAddr(a net.Addr) string {
	host, port, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	if host == "::" || host == "0.0.0.0" {
		host = ""
	}
	return net.JoinHostPort(host, port)
}

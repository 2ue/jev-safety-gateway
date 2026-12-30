// Command safety-gateway is a multi-channel content safety reverse proxy.
//
// It reads each incoming request, extracts configured review scopes and images,
// runs local pre-interception rules, asks the configured review channels, and
// forwards allowed requests to the upstream while blocking harmful ones with
// HTTP 403.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"safety-gateway/internal/config"
	"safety-gateway/internal/geoip"
	"safety-gateway/internal/logx"
	"safety-gateway/internal/server"
	"safety-gateway/web"
)

func main() {
	if _, err := logx.InitFile(os.Getenv("SAFETY_LOG_FILE")); err != nil {
		log.Fatalf("open log file: %v", err)
	}
	if err := runMain(); err != nil {
		log.Fatalf("server: %v", err)
	}
	log.Println("shutdown complete")
}

func serve(ctx context.Context) error {
	dbPath := env("SAFETY_DB_PATH", "./data/safety-gateway.db")
	proxyAddr := env("SAFETY_PROXY_ADDR", ":8080")
	adminAddr := env("SAFETY_ADMIN_ADDR", "127.0.0.1:8081")
	moderationAddr := env("SAFETY_MODERATION_ADDR", "")
	moderationAPIKeys := splitList(os.Getenv("SAFETY_MODERATION_API_KEYS"))

	logx.Debug = truthy(os.Getenv("SAFETY_DEBUG"))
	if logx.Debug {
		log.Println("debug logging enabled (SAFETY_DEBUG)")
	}

	store, err := config.Open(dbPath)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer store.Close()

	bootstrap(store)

	geo, _ := geoip.Open(os.Getenv("SAFETY_GEOIP_COUNTRY_DB"), os.Getenv("SAFETY_GEOIP_ASN_DB"))
	defer geo.Close()
	if lat, lon, ok := gatewayLocation(); ok {
		geo.SetGatewayLocation(lat, lon)
		log.Printf("geoip: gateway location declared at %.4f,%.4f", lat, lon)
	}

	info := buildInfo()
	srv := server.New(store, web.FS(), server.Options{
		ProxyAddr:         proxyAddr,
		AdminAddr:         adminAddr,
		ModerationAddr:    moderationAddr,
		ModerationAPIKeys: moderationAPIKeys,
	}, &info, geo)
	return srv.Run(ctx)
}

func consoleContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
}

// bootstrap applies optional first-run configuration from environment variables:
// upstream URL and the initial admin password. Existing values are never
// overwritten. Review channels are configured from the console/API.
func bootstrap(store *config.Store) {
	set := store.Settings()
	changed := false
	if v := os.Getenv("SAFETY_UPSTREAM_URL"); v != "" && set.UpstreamBaseURL == "" {
		set.UpstreamBaseURL = v
		changed = true
	}
	if changed {
		if err := store.UpdateSettings(set); err != nil {
			log.Printf("bootstrap settings: %v", err)
		}
	}
	if v := os.Getenv("SAFETY_ADMIN_PASSWORD"); v != "" && store.AdminHash() == "" {
		if len(v) < 8 {
			log.Printf("bootstrap admin password ignored: must be at least 8 characters")
		} else if err := store.SetAdminPasswordPlain(v); err != nil {
			log.Printf("bootstrap admin password: %v", err)
		}
	}
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// splitList parses a comma-separated environment list, trimming whitespace,
// dropping empty entries and de-duplicating while preserving order.
func splitList(raw string) []string {
	out := make([]string, 0)
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		out = append(out, part)
	}
	return out
}

func gatewayLocation() (lat, lon float64, ok bool) {
	rawLat, rawLon := os.Getenv("SAFETY_GATEWAY_LAT"), os.Getenv("SAFETY_GATEWAY_LON")
	if rawLat == "" || rawLon == "" {
		return 0, 0, false
	}
	la, errLat := strconv.ParseFloat(rawLat, 64)
	lo, errLon := strconv.ParseFloat(rawLon, 64)
	if errLat != nil || errLon != nil || la < -90 || la > 90 || lo < -180 || lo > 180 {
		log.Printf("geoip: ignoring SAFETY_GATEWAY_LAT/SAFETY_GATEWAY_LON (%q, %q): want lat -90..90 and lon -180..180", rawLat, rawLon)
		return 0, 0, false
	}
	return la, lo, true
}

func truthy(v string) bool {
	switch v {
	case "1", "true", "TRUE", "True", "yes", "on":
		return true
	}
	return false
}

package config

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestMaskSecretIsRuneSafe(t *testing.T) {
	key := "密钥前缀甲乙丙丁戊己庚辛壬癸密钥后缀"
	masked := MaskSecret(key)
	if !utf8.ValidString(masked) || strings.ContainsRune(masked, utf8.RuneError) {
		t.Fatalf("MaskSecret produced invalid UTF-8: %q", masked)
	}
	if strings.Contains(masked, key) || !strings.Contains(masked, "…") {
		t.Fatalf("MaskSecret did not mask key: %q", masked)
	}
	if got := MaskSecret("短密钥"); got != "****" {
		t.Fatalf("short non-ASCII mask = %q, want ****", got)
	}
}

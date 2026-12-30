package textenc

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

func encodeGBK(t *testing.T, s string) []byte {
	t.Helper()
	b, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte(s))
	if err != nil {
		t.Fatalf("encode GBK: %v", err)
	}
	return b
}

func encodeUTF16(s string, bigEndian bool) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(units)*2)
	for _, u := range units {
		if bigEndian {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return out
}

func TestDecodeValidUTF8Unchanged(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":"你好，世界"}]}`)
	got := Decode(body, "application/json; charset=utf-8")
	if !bytes.Equal(got, body) {
		t.Fatalf("Decode changed valid UTF-8: %q", got)
	}
}

func TestDecodeStripsUTF8BOM(t *testing.T) {
	body := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"text":"中文"}`)...)
	got := Decode(body, "application/json")
	if want := `{"text":"中文"}`; string(got) != want {
		t.Fatalf("Decode BOM = %q, want %q", got, want)
	}
	if !bytes.HasPrefix(body, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatal("Decode mutated caller body")
	}
}

func TestDecodeGBKWithoutCharset(t *testing.T) {
	want := `{"content":"你好，请介绍一下你自己"}`
	body := encodeGBK(t, want)
	got := Decode(body, "application/json")
	if string(got) != want {
		t.Fatalf("Decode GBK = %q, want %q", got, want)
	}
	if strings.ContainsRune(string(got), utf8.RuneError) {
		t.Fatalf("Decode GBK left replacement rune: %q", got)
	}
}

func TestDecodeGBKWithCharset(t *testing.T) {
	want := "测试文本"
	body := encodeGBK(t, want)
	for _, ct := range []string{
		"application/json; charset=GBK",
		`application/json; charset="gb2312"`,
		"text/plain; charset=cp936",
		"application/json; charset=gb18030",
	} {
		if got := Decode(body, ct); string(got) != want {
			t.Errorf("Decode(%q) = %q, want %q", ct, got, want)
		}
	}
}

func TestDecodeUTF16WithBOM(t *testing.T) {
	want := `{"content":"你好"}`
	for _, tc := range []struct {
		name string
		bom  []byte
		be   bool
	}{
		{"le", []byte{0xFF, 0xFE}, false},
		{"be", []byte{0xFE, 0xFF}, true},
	} {
		body := append(append([]byte{}, tc.bom...), encodeUTF16(want, tc.be)...)
		if got := Decode(body, "application/json"); string(got) != want {
			t.Errorf("%s: got %q, want %q", tc.name, got, want)
		}
	}
}

func TestDecodeUTF16WithoutBOM(t *testing.T) {
	want := `{"content":"你好","ok":true}`
	for _, tc := range []struct {
		name string
		be   bool
	}{
		{"le", false},
		{"be", true},
	} {
		body := encodeUTF16(want, tc.be)
		if got := Decode(body, "application/json"); string(got) != want {
			t.Errorf("%s: got %q, want %q", tc.name, got, want)
		}
	}
}

func TestDecodeUTF16ASCIIOnlyWithoutBOM(t *testing.T) {
	want := `{"content":"hello"}`
	for _, be := range []bool{false, true} {
		body := encodeUTF16(want, be)
		if !utf8.Valid(body) {
			t.Fatalf("test precondition: ASCII UTF-16 should be valid UTF-8 bytes with NULs")
		}
		if got := Decode(body, "application/json"); string(got) != want {
			t.Errorf("be=%v: got %q, want %q", be, got, want)
		}
	}
}

func TestDecodeExplicitUTF16Charset(t *testing.T) {
	want := `{"content":"中文"}`
	le := encodeUTF16(want, false)
	if got := Decode(le, "application/json; charset=utf-16le"); string(got) != want {
		t.Errorf("utf-16le = %q, want %q", got, want)
	}
	be := encodeUTF16(want, true)
	if got := Decode(be, "application/json; charset=utf-16be"); string(got) != want {
		t.Errorf("utf-16be = %q, want %q", got, want)
	}
}

func TestDecodeBig5WithExplicitCharset(t *testing.T) {
	want := "繁體中文"
	body, err := traditionalchinese.Big5.NewEncoder().Bytes([]byte(want))
	if err != nil {
		t.Fatalf("encode Big5: %v", err)
	}
	if got := Decode(body, "text/plain; charset=big5"); string(got) != want {
		t.Fatalf("Decode Big5 = %q, want %q", got, want)
	}
}

func TestDecodeInvalidBytesProducesValidUTF8(t *testing.T) {
	body := []byte{0x7b, 0xff, 0xff, 0x7d}
	got := Decode(body, "application/json")
	if !utf8.Valid(got) {
		t.Fatalf("Decode returned invalid UTF-8: %x", got)
	}
}

func TestCleanGBKQueryString(t *testing.T) {
	want := "测试"
	raw := string(encodeGBK(t, want))
	if got := Clean(raw); got != want {
		t.Fatalf("Clean = %q, want %q", got, want)
	}
	if got := Clean("正常中文"); got != "正常中文" {
		t.Fatalf("Clean valid = %q", got)
	}
}

func TestCharsetAliases(t *testing.T) {
	cases := map[string]string{
		"application/json; charset=GBK":      "gb18030",
		"application/json; charset=gb2312":   "gb18030",
		"application/json; charset=cp936":    "gb18030",
		"application/json; charset=utf8":     "utf-8",
		"application/json; charset=utf-16le": "utf-16le",
		"text/plain; charset=big5":           "big5",
		"application/json":                   "",
		"":                                   "",
	}
	for ct, want := range cases {
		if got := Charset(ct); got != want {
			t.Errorf("Charset(%q) = %q, want %q", ct, got, want)
		}
	}
}

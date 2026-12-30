// Package textenc normalizes inspection copies of request and response text to
// UTF-8. Forwarded bytes are never modified; only extracted text, audit rows and
// review payloads use the decoded copy.
package textenc

import (
	"bytes"
	"mime"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

var (
	utf8BOM    = []byte{0xEF, 0xBB, 0xBF}
	utf16LEBOM = []byte{0xFF, 0xFE}
	utf16BEBOM = []byte{0xFE, 0xFF}
)

// Decode returns a UTF-8 copy of body suitable for inspection. It recognizes
// UTF-8/UTF-16 byte-order marks, explicit charset declarations for GBK/GB18030,
// UTF-16 and Big5, UTF-16 without a BOM, and finally falls back to GB18030 for
// bodies that are not valid UTF-8 (the common case for Chinese Windows clients).
// Valid UTF-8 without a BOM is returned unchanged.
func Decode(body []byte, contentType string) []byte {
	if len(body) == 0 {
		return body
	}

	switch {
	case bytes.HasPrefix(body, utf8BOM):
		rest := body[len(utf8BOM):]
		if utf8.Valid(rest) {
			return rest
		}
		body = rest
	case bytes.HasPrefix(body, utf16LEBOM):
		if out, ok := decodeUTF16(body[len(utf16LEBOM):], false); ok {
			return out
		}
	case bytes.HasPrefix(body, utf16BEBOM):
		if out, ok := decodeUTF16(body[len(utf16BEBOM):], true); ok {
			return out
		}
	}

	charset := Charset(contentType)
	switch charset {
	case "utf-16", "utf-16le", "utf-16be":
		if bigEndian, ok := utf16Endian(body, charset); ok {
			if out, ok := decodeUTF16(body, bigEndian); ok {
				return out
			}
		}
	}

	if bigEndian, ok := detectUTF16NoBOM(body); ok {
		if out, ok := decodeUTF16(body, bigEndian); ok {
			return out
		}
	}

	if utf8.Valid(body) {
		return body
	}

	switch charset {
	case "gb18030":
		if out, ok := decodeGB18030(body); ok {
			return out
		}
	case "big5":
		if out, ok := decodeCharset(body, traditionalchinese.Big5); ok {
			return out
		}
	}
	if out, ok := decodeGB18030(body); ok {
		return out
	}
	return []byte(strings.ToValidUTF8(string(body), "\uFFFD"))
}

// DecodeString is Decode for callers that need a string.
func DecodeString(body []byte, contentType string) string {
	return string(Decode(body, contentType))
}

// Clean repairs a string that may carry non-UTF-8 bytes, such as a GBK-encoded
// URL query value. Valid UTF-8 strings are returned unchanged.
func Clean(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return string(Decode([]byte(s), ""))
}

// Charset extracts and normalizes the charset parameter from a Content-Type.
// GBK/GB2312/CP936 aliases are folded into GB18030, which is a superset.
func Charset(contentType string) string {
	if strings.TrimSpace(contentType) == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return ""
	}
	cs := strings.ToLower(strings.TrimSpace(params["charset"]))
	cs = strings.Trim(cs, `"'`)
	switch cs {
	case "gbk", "gb2312", "gb_2312-80", "cp936", "ms936", "windows-936", "x-gbk", "gb18030":
		return "gb18030"
	case "utf8", "utf-8", "us-ascii", "ascii":
		return "utf-8"
	case "utf-16", "utf16", "unicode":
		return "utf-16"
	case "utf-16le", "utf16le":
		return "utf-16le"
	case "utf-16be", "utf16be":
		return "utf-16be"
	case "big5", "big5-hkscs", "x-big5":
		return "big5"
	default:
		return cs
	}
}

func utf16Endian(body []byte, charset string) (bigEndian bool, ok bool) {
	switch charset {
	case "utf-16le":
		return false, len(body) >= 2
	case "utf-16be":
		return true, len(body) >= 2
	}
	if bigEndian, ok := detectUTF16NoBOM(body); ok {
		return bigEndian, true
	}
	if len(body) >= 2 {
		return false, true
	}
	return false, false
}

func detectUTF16NoBOM(body []byte) (bigEndian bool, ok bool) {
	if len(body) < 4 || len(body)%2 != 0 {
		return false, false
	}
	evenNul, oddNul := 0, 0
	for i, b := range body {
		if b != 0 {
			continue
		}
		if i%2 == 0 {
			evenNul++
		} else {
			oddNul++
		}
	}
	total := evenNul + oddNul
	if total < len(body)/8 || total < 2 {
		return false, false
	}
	if oddNul > evenNul*3 && oddNul >= 2 {
		return false, true
	}
	if evenNul > oddNul*3 && evenNul >= 2 {
		return true, true
	}
	return false, false
}

func decodeUTF16(body []byte, bigEndian bool) ([]byte, bool) {
	n := len(body) &^ 1
	if n == 0 {
		return nil, false
	}
	units := make([]uint16, n/2)
	for i := 0; i < n; i += 2 {
		if bigEndian {
			units[i/2] = uint16(body[i])<<8 | uint16(body[i+1])
		} else {
			units[i/2] = uint16(body[i]) | uint16(body[i+1])<<8
		}
	}
	return []byte(string(utf16.Decode(units))), true
}

func decodeGB18030(body []byte) ([]byte, bool) {
	if out, ok := decodeCharset(body, simplifiedchinese.GB18030); ok {
		return out, true
	}
	return decodeCharset(body, simplifiedchinese.GBK)
}

func decodeCharset(body []byte, enc encoding.Encoding) ([]byte, bool) {
	out, err := enc.NewDecoder().Bytes(body)
	if err != nil || !utf8.Valid(out) {
		return nil, false
	}
	return out, true
}

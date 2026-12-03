// Package jcs implements the strict subset of RFC 8785 (JSON Canonicalization
// Scheme) used by Serinus statements: integers only, unique member names, no
// lone surrogates, and a fixed nesting limit. The bytes stored are the bytes
// signed.
package jcs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	MaxSafeInteger = int64(1<<53 - 1)
	MaxDepth       = 32
)

type Error string

func (e Error) Error() string { return string(e) }

func Parse(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, Error("invalid UTF-8")
	}
	if err := validateSurrogates(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("jcs: trailing token %v", tok)
		}
		return nil, fmt.Errorf("jcs: trailing data: %w", err)
	}
	return v, nil
}

func parseValue(dec *json.Decoder, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, Error("nesting exceeds 32 levels")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, Error("member name is not a string")
				}
				if _, dup := obj[key]; dup {
					return nil, Error("duplicate member name")
				}
				val, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				val, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		default:
			return nil, Error("unexpected delimiter")
		}
	case json.Number:
		s := string(t)
		if strings.ContainsAny(s, ".eE") {
			return nil, Error("only integers are allowed")
		}
		if len(strings.TrimPrefix(s, "-")) > len(strconv.FormatInt(MaxSafeInteger, 10)) {
			return nil, Error("integer outside the exact range")
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < -MaxSafeInteger || n > MaxSafeInteger {
			return nil, Error("integer outside the exact range")
		}
		return n, nil
	case string, bool, nil:
		return t, nil
	default:
		return nil, Error("unsupported JSON value")
	}
}

func validateSurrogates(data []byte) error {
	inString := false
	escaped := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if escaped {
			escaped = false
			if c == 'u' {
				if i+4 >= len(data) {
					return Error("truncated unicode escape")
				}
				u, ok := hex4(data[i+1 : i+5])
				if !ok {
					return Error("invalid unicode escape")
				}
				if u >= 0xD800 && u <= 0xDBFF {
					// A high surrogate must be followed by a low surrogate escape.
					if i+10 >= len(data) || data[i+5] != '\\' || data[i+6] != 'u' {
						return Error("lone surrogate")
					}
					lo, ok := hex4(data[i+7 : i+11])
					if !ok || lo < 0xDC00 || lo > 0xDFFF {
						return Error("lone surrogate")
					}
					i += 10
				} else if u >= 0xDC00 && u <= 0xDFFF {
					return Error("lone surrogate")
				} else {
					i += 4
				}
			}
			continue
		}
		if c == '\\' {
			escaped = true
		} else if c == '"' {
			inString = false
		}
	}
	return nil
}

func hex4(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var v uint16
	for _, c := range b {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			v |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= uint16(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

// Marshal canonicalizes a Go value by first encoding it as JSON.
func Marshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	parsed, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	return Canonicalize(parsed)
}

func Canonicalize(v any) ([]byte, error) {
	var b strings.Builder
	if err := write(&b, v, 0); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

func write(b *strings.Builder, v any, depth int) error {
	if depth > MaxDepth {
		return Error("nesting exceeds 32 levels")
	}
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case int:
		return writeInt(b, int64(t))
	case int64:
		return writeInt(b, t)
	case json.Number:
		n, err := strconv.ParseInt(string(t), 10, 64)
		if err != nil {
			return Error("only integers are allowed")
		}
		return writeInt(b, n)
	case string:
		writeString(b, t)
	case []any:
		b.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, item, depth+1); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, k)
			b.WriteByte(':')
			if err := write(b, t[k], depth+1); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("jcs: unsupported value %T", v)
	}
	return nil
}

func writeInt(b *strings.Builder, n int64) error {
	if n < -MaxSafeInteger || n > MaxSafeInteger {
		return Error("integer outside the exact range")
	}
	b.WriteString(strconv.FormatInt(n, 10))
	return nil
}

func writeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				const hex = "0123456789abcdef"
				b.WriteString(`\u00`)
				b.WriteByte(hex[(r>>4)&0xf])
				b.WriteByte(hex[r&0xf])
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

func utf16Less(a, b string) bool {
	aa := utf16.Encode([]rune(a))
	bb := utf16.Encode([]rune(b))
	for i := 0; i < len(aa) && i < len(bb); i++ {
		if aa[i] != bb[i] {
			return aa[i] < bb[i]
		}
	}
	return len(aa) < len(bb)
}

// Hash is SHA-256 over canonical bytes, returned as lowercase hex.
func Hash(v any) (string, error) {
	raw, err := Marshal(v)
	if err != nil {
		return "", err
	}
	return HashBytes(raw), nil
}

func HashBytes(b []byte) string {
	return fmt.Sprintf("%x", sha256sum(b))
}

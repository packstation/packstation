package server

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

var oddNames = []string{
	"report 1.pdf", "gr\u00f6\u00dfe.pdf", "\u65e5\u672c.txt", "100%.txt", "%41.txt", "a;b='c'.txt", "a.b.", "a\u200c\u200db.txt", "\U0001f468\u200d\U0001f469.png", "e\u0301.txt",
	`a.pdf"; filename="evil.exe`, "a'b*c=utf-8''d.txt", "../../etc/passwd", `..\evil.exe`, "a\r\nSet-Cookie: b", "a\x00", "invoice\u202efdp.exe", "a\u200bb", "a\u2028b", "a\u00a0b", "a\u3000b", "a\xffb", "a\ufffdb", "\u0301",
	"", ".", "..", " . ", "...", ".\u200d.", ".curlrc", " a", "a ", "\u200d", strings.Repeat("\u00f6", 255), strings.Repeat("a", 256),
}

// FuzzFilename checks that nothing in a filename can add to the header of a download, and that every program finds the same name in it.
func FuzzFilename(f *testing.F) {
	for _, name := range oddNames {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		saved := saveAs(name)
		header := attachment(saved)
		if strings.ContainsFunc(header, func(c rune) bool { return c < ' ' || c > '~' }) {
			t.Fatalf("%q: a character in the header that must not be there: %q", name, header)
		}
		kind, all, err := mime.ParseMediaType(header)
		if err != nil || kind != "attachment" || len(all) != 1 || all["filename"] != saved {
			t.Fatalf("%q: %q is read as %q %q, %v", name, header, kind, all, err)
		}
		plain, _, _ := strings.Cut(header, "; filename*=") // what a program finds that knows only ASCII
		if _, all, err = mime.ParseMediaType(plain); err != nil || len(all) != 1 || utf8.RuneCountInString(all["filename"]) != utf8.RuneCountInString(saved) {
			t.Fatalf("%q: %q is read as %q, %v", name, plain, all, err)
		}
		if saved == "" || saved[0] == '.' || strings.ContainsAny(saved, `/\"`) || saveAs(saved) != saved {
			t.Fatalf("%q is saved as %q, and that as %q", name, saved, saveAs(saved))
		}
		if checkFilename(name) != nil || !utf8.ValidString(name) { // decode refuses it before
			return
		}
		if n := utf8.RuneCountInString(name); n < 1 || n > 255 || strings.ContainsAny(name, `/\`) || strings.ContainsFunc(name, unicode.IsControl) || strings.Trim(name, ".") == "" && n < 3 {
			t.Fatalf("%q is accepted", name)
		}
		if name[0] != '.' && !strings.Contains(name, `"`) && !strings.ContainsFunc(name, func(c rune) bool { return !unicode.IsPrint(c) || c == unicode.ReplacementChar }) && saved != name {
			t.Fatalf("%q is accepted, and saved as %q", name, saved)
		}
	})
}

// FuzzClientIP checks that nothing in front of what the first proxy wrote changes the address of the client.
func FuzzClientIP(f *testing.F) {
	for _, made := range []string{
		"", ",", "1.1.1.1", "1.1.1.1, 10.0.0.2", "10.0.0.2", "unknown", "[", "[]", "[2001:db9::7", "[2001:db9::7]:4711", "198.51.100.1:4711", "::ffff:198.51.100.1", "fe80::1%eth0", "fe80::1%a,b", "a\r\nX-Forwarded-For: 1.1.1.1", "\"1.1.1.1\"", "1.1.1.1 ,",
	} {
		f.Add(made, []byte{203, 0, 113, 5}, uint16(80))
		f.Add(made, []byte{0: 0x20, 1: 0x01, 2: 0x0d, 3: 0xb9, 15: 7}, uint16(0))
	}
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/32")}
	ask := func(remote string, header ...string) string {
		return clientIP(&http.Request{RemoteAddr: remote, Header: http.Header{"X-Forwarded-For": header}}, proxies)
	}
	f.Fuzz(func(t *testing.T, made string, address []byte, port uint16) {
		if a, err := netip.ParseAddr(ask("10.0.0.1:1000", made)); err != nil || a.Zone() != "" || a.Is4In6() {
			t.Fatalf("%q: %s, %v", made, a, err)
		}
		real, ok := netip.AddrFromSlice(address)
		if !ok {
			return
		}
		real = real.Unmap()
		want := real.String()
		written := []string{want, netip.AddrPortFrom(real, port).String(), "[" + want + "]", netip.AddrFrom16(real.As16()).String()}
		for _, s := range written {
			if a, ok := parseHop(s); !ok || a.Unmap() != real {
				t.Fatalf("%q is read as %s, %t", s, a, ok)
			}
		}
		if proxies[0].Contains(real) || proxies[1].Contains(real) {
			return
		}
		if got := ask(netip.AddrPortFrom(real, port).String(), made); got != want {
			t.Fatalf("not from a proxy, with %q: %s, want %s", made, got, want)
		}
		for _, s := range written {
			for _, header := range [][]string{{made, s}, {made + "," + s}, {made + ", " + s + ", 10.0.0.2"}, {made, s, "[2001:db8::7]:80"}} {
				if got := ask("10.0.0.1:1000", header...); got != want {
					t.Fatalf("%q: %s, want %s", header, got, want)
				}
			}
		}
	})
}

// FuzzDecode compares what is accepted with the older decoder of Go. Everything else has to be a mistake of the caller.
func FuzzDecode(f *testing.F) {
	for _, body := range []string{
		`{"audience":{"groups":["a","b"]},"more":{"a":1,"b":[{"a":1},{"a":1}]}}`, `{"audience":{"groups":["a",1]}}`, `{"audience":{"group":["a"]}}`, `{"Audience":{}}`, `{"audience":[]}`, `{"audience":{},"audience":{}}`,
		`{"more":{"a":[{"b":1e999,"b":null}]}}`, `{"more":{"\u0061":1,"a":2}}`, "{\"more\":\"\xff\"}", `"text"`, `{} {}`, `null`, ``, `{`, `{"text":"\u0000"}`, `{"text":"\\u0000"}`, "{\"text\":\"\x00\"}", `{"text":"\ud800"}`, `{"text":"\ud83d\udc4d"}`,
		`{"number":9223372036854775808}`, `{"number":1.0}`, `{"number":-0}`, `{"more":1e700}`, `{"text":null,"number":null}`, `{"\u0000":1}`, `{""`, `{"":1}`, `{"more":{"/~":1,"/~":2}}`, "\ufeff{}", strings.Repeat(`{"more":`, 200), `{"more":` + strings.Repeat("[", 11000) + strings.Repeat("]", 11000) + `}`,
	} {
		f.Add(body, 200)
		f.Add(body, len(body))
		f.Add(body, max(len(body), 1)-1)
	}
	type request struct {
		Audience *struct {
			Groups []string `json:"groups"`
		} `json:"audience"`
		Text   *string         `json:"text"`
		Number int64           `json:"number"`
		More   json.RawMessage `json:"more"`
	}
	f.Fuzz(func(t *testing.T, body string, longest int) {
		longest = max(longest, 0)
		var got, want request
		data, err := decodeUpTo(int64(longest), httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), "POST", "/", strings.NewReader(body)), &got)
		if err != nil {
			p := new(problem)
			if !errors.As(err, &p) || (p.status == http.StatusRequestEntityTooLarge) != (len(body) > longest) {
				t.Fatalf("%q, at most %d: %v", body, longest, err)
			}
			if data != nil || p.message == "" || p.status != http.StatusBadRequest && p.status != http.StatusRequestEntityTooLarge && (p.status != http.StatusUnprocessableEntity || len(p.fields) != 1 || p.fields[0].Message == "") {
				t.Fatalf("%q: %+v", body, p)
			}
			return
		}
		if string(data) != body || len(body) > longest {
			t.Fatalf("%q, at most %d: accepted as %q", body, longest, data)
		}
		if err := json.Unmarshal([]byte(body), &want); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%q: %+v, want %+v, %v", body, got, want, err)
		}
		var all any
		read := json.NewDecoder(strings.NewReader(body))
		read.UseNumber()
		if err := read.Decode(&all); err != nil || strings.Contains(texts(all), "\x00") || !utf8.ValidString(texts(all)) {
			t.Fatalf("%q: accepted, with a text that the database cannot store: %v", body, err)
		}
	})
}

// texts joins all texts in a JSON value, also the names of the fields.
func texts(v any) string {
	var b strings.Builder
	switch v := v.(type) {
	case string:
		b.WriteString(v)
	case []any:
		for _, e := range v {
			b.WriteString(texts(e))
		}
	case map[string]any:
		for name, e := range v {
			b.WriteString(name + texts(e))
		}
	}
	return b.String()
}

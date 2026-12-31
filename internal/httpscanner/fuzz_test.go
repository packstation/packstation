package httpscanner

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/packstation/packstation/internal/scanner"
)

// FuzzAnswer checks that nothing but a complete and correct answer makes a file clean. The head can be empty: then it is a normal one.
func FuzzAnswer(f *testing.F) {
	clean := `{"verdict":"CLEAN","bytes":6}`
	for _, body := range []string{
		clean, `{"verdict":"CLEAN","bytes":6,"findings":[],"coverage_gaps":null}`, ` {"bytes":6,"verdict":"CLEAN"} ` + "\n", `{"verdict":"CLEAN","bytes":5}`, `{"verdict":"CLEAN","bytes":7}`, `{"verdict":"CLEAN","bytes":60}`, `{"verdict":"CLEAN","bytes":6.0}`, `{"verdict":"CLEAN","bytes":6e0}`,
		`{"verdict":"CLEAN","bytes":-1}`, `{"verdict":"CLEAN","bytes":18446744073709551622}`, `{"verdict":"CLEAN"}`, `{"verdict":"clean","bytes":6}`, `{"verdict":"CLEAN\u0000","bytes":6}`, `{"VERDICT":"CLEAN","bytes":6}`, `{"verdict":"MALICIOUS","verdict":"CLEAN","bytes":6}`,
		`{"verdict":"CLEAN","bytes":2,"coverage_gaps":["A"]}`, `{"verdict":"CLEAN","bytes":6,"coverage_gaps":["A"],"Coverage_Gaps":[]}`, `{"verdict":"CLEAN","bytes":6,"findings":[{"type":"malware","name":"A"}]}`, `{"verdict":"CLEAN","bytes":6,"error":"stopped"}`, clean + clean, clean + " x",
		`{"verdict":"MALICIOUS","bytes":0,"findings":[{"type":"malware","name":"A"}]}`, `{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"malware","name":"a\u0000\u202e\ufffd"}]}`, `{"verdict":"MALICIOUS","bytes":6,"findings":[]}`, `{"verdict":"MALICIOUS","bytes":6,"findings":[` + strings.Repeat(`{"type":"malware","name":"a"},`, 100) + `{"type":"malware","name":"b"}]}`,
		`{"verdict":"SUSPICIOUS","bytes":2,"findings":[{"type":"secret","name":"A"}],"coverage_gaps":["B"]}`, `{"verdict":"UNKNOWN","bytes":0,"coverage_gaps":["B"]}`, `{"verdict":"UNSUPPORTED","bytes":0,"coverage_gaps":[""]}`, ``, `null`, `[]`, `{}`,
	} {
		f.Add("", body, len(body)/2)
	}
	for _, head := range []string{
		"HTTP/1.0 200 OK\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 29\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 28\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1d\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 29\r\n\r\n1d\r\n", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", "HTTP/1.1 206 Partial Content\r\n\r\n", "HTTP/1.1 500 Internal Server Error\r\n\r\n", "HTTP/1.1 503 Busy\r\n\r\n", "HTTP/1.1 504 Slow\r\n\r\n", "HTTP/1.1 101 Switching Protocols\r\n\r\n", "\n",
	} {
		f.Add(head, clean, len(head)+8)
		f.Add(head, clean+"\r\n0\r\n\r\n", len(head)+31)
		f.Add(head, clean+"\r\nno length\r\n", len(head)+31)
	}
	answer := make(chan string, 1)
	l, err := (&net.ListenConfig{}).Listen(f.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			request(bufio.NewReader(c), everything)
			_, _ = io.WriteString(c, <-answer)
			_ = c.Close()
		}
	}()
	e, err := New("acme", "http://"+l.Addr().String())
	if err != nil {
		f.Fatal(err)
	}
	const file = "a file"
	scan := func(t *testing.T, says string) (scanner.Result, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		answer <- says
		return e.scan(ctx, strings.NewReader(file), int64(len(file)))
	}
	f.Fuzz(func(t *testing.T, head, body string, cut int) {
		whole := head + body
		if head == "" {
			whole = ok(body)
		}
		if len(whole) > 20000 { // it has to fit into the connection
			return
		}
		r, err := scan(t, whole)
		if err != nil && !reflect.ValueOf(r).IsZero() {
			t.Fatalf("%q: %v, and still %+v", whole, err, r)
		}
		if err == nil {
			check(t, whole, r, int64(len(file)))
		}
		// The connection ends early: what has come is an error, or complete without the rest.
		if part := whole[:min(max(cut, 0), len(whole))]; part != whole {
			less, err2 := scan(t, part)
			if err2 != nil {
				return
			}
			check(t, part, less, int64(len(file)))
			if err == nil && !reflect.DeepEqual(less, r) {
				t.Fatalf("%q is %+v, but only %q of it is %+v", whole, r, part, less)
			}
		}
	})
}

// check reads an answer that was accepted in another way.
func check(t *testing.T, answer string, r scanner.Result, size int64) {
	t.Helper()
	reader := bufio.NewReader(strings.NewReader(answer))
	res, err := http.ReadResponse(reader, nil)
	for err == nil && res.StatusCode < 200 {
		res, err = http.ReadResponse(reader, nil)
	}
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("%q is accepted: %v", answer, err)
	}
	defer res.Body.Close() //nolint:errcheck // it is a text
	body, err := io.ReadAll(res.Body)
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(body, &fields) != nil {
		t.Fatalf("%q is accepted: %v", answer, err)
	}
	var verdict string
	var findings, gaps []any
	bytes, err := strconv.ParseInt(string(fields["bytes"]), 10, 64)
	if err != nil || bytes < 0 || bytes > size || json.Unmarshal(fields["verdict"], &verdict) != nil || verdict != r.Verdict {
		t.Fatalf("%q is accepted as %+v: %v", answer, r, err)
	}
	for name, v := range fields {
		switch name {
		case "verdict", "bytes":
		case "findings":
			err = json.Unmarshal(v, &findings)
		case "coverage_gaps":
			err = json.Unmarshal(v, &gaps)
		default:
			t.Fatalf("%q is accepted with %q", answer, name)
		}
		if err != nil {
			t.Fatalf("%q is accepted: %v", answer, err)
		}
	}
	if len(r.Findings) != min(len(findings), maxTexts) || len(r.Gaps) != min(len(gaps), maxTexts) {
		t.Fatalf("%q loses something: %+v", answer, r)
	}
	known := []string{scanner.Clean, scanner.Malicious, scanner.Suspicious, scanner.Unknown, scanner.Unsupported}
	switch {
	case !slices.Contains(known, verdict),
		verdict == scanner.Clean && (bytes != size || len(findings)+len(gaps) > 0),
		verdict != scanner.Malicious && bytes != size && len(gaps) == 0,
		(verdict == scanner.Malicious || verdict == scanner.Suspicious) != (len(findings) > 0),
		(verdict == scanner.Unknown || verdict == scanner.Unsupported) && len(gaps) == 0:
		t.Fatalf("%q is accepted as %+v", answer, r)
	}
	texts := slices.Clone(r.Gaps)
	for _, f := range r.Findings {
		texts = append(texts, f.Type, f.Name)
	}
	for _, s := range texts {
		if s == "" || utf8.RuneCountInString(s) > maxText || strings.ContainsFunc(s, func(c rune) bool { return !unicode.IsPrint(c) || c == utf8.RuneError }) {
			t.Fatalf("%q: %q is not fit to be shown", answer, s)
		}
	}
}

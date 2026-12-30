package httpscanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/packstation/packstation/internal/scanner"
)

func engine(t *testing.T, address string) *Engine {
	t.Helper()
	e, err := New("acme", address)
	if err != nil {
		t.Fatal(err)
	}
	e.checked = time.Now() // for the tests that are not about it
	return e
}

// raw is a scanner that does what serve says with each connection.
func raw(t *testing.T, serve func(c net.Conn, r *bufio.Reader)) *Engine {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); serve(c, bufio.NewReader(c)) }()
		}
	}()
	return engine(t, "http://"+l.Addr().String())
}

// request reads one, and at most so many bytes of its file.
func request(r *bufio.Reader, most int64) (head string, file []byte) {
	size := int64(0)
	for {
		line, err := r.ReadString('\n')
		head += line
		if n, ok := strings.CutPrefix(line, "Content-Length: "); ok {
			size, _ = strconv.ParseInt(strings.TrimSpace(n), 10, 64)
		}
		if err != nil || line == "\r\n" {
			break
		}
	}
	file, _ = io.ReadAll(io.LimitReader(r, min(size, most)))
	return head, file
}

const everything = 1 << 40

// says is a scanner that reads the whole file and then sends this.
func says(t *testing.T, answer string) *Engine {
	t.Helper()
	return raw(t, func(c net.Conn, r *bufio.Reader) { request(r, everything); _, _ = io.WriteString(c, answer) })
}

func ok(body string) string {
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

func scanText(t *testing.T, e *Engine, content string) (scanner.Result, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	return e.Scan(ctx, strings.NewReader(content), int64(len(content)))
}

// kind says what the worker does with an error.
func kind(err error) string {
	var broken *scanner.ConnectionError
	var in *scanner.InputError
	var slow *scanner.TimeError
	switch {
	case err == nil:
		return "none"
	case errors.As(err, &slow): // also around another one: the worker would not test the scanner again
		return "too slow"
	case errors.As(err, &in):
		return "input"
	case errors.As(err, &broken) && broken.Sent:
		return "stopped"
	case errors.As(err, &broken):
		return "give back"
	}
	return "failure"
}

func schema(t *testing.T, name string) *openapi3.Schema {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/scanner.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return doc.Components.Schemas[name].Value
}

func follows(t *testing.T, s *openapi3.Schema, body string) error {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatal(err)
	}
	return s.VisitJSON(v)
}

func TestNew(t *testing.T) {
	for address, want := range map[string]string{"http://scanner:8000": "scanner:8000", "http://scanner": "scanner:80", "http://10.0.0.5:1": "10.0.0.5:1", "http://[::1]:8000": "[::1]:8000", "http://[::1]": "[::1]:80"} {
		if e, err := New("acme", address); err != nil || e.address != want || e.Name() != "acme" {
			t.Errorf("%s: %+v, %v", address, e, err)
		}
	}
	for _, address := range []string{
		"", "scanner:8000", "https://scanner:8000", "HTTP://scanner:8000", "http://", "http://:8000", "http://scanner:8000/", "http://scanner:8000/v1", "http://a@scanner:8000",
		"http://a:b@scanner:8000", "http://scanner:8000?a=b", "http://scanner:8000?", "http://scanner:8000#a", "http://scanner:x", "http://scan ner:8000", "http://scanner:8000\r\nA: b", "tcp://scanner:8000",
	} {
		if _, err := New("acme", address); err == nil {
			t.Errorf("%q is an address", address)
		}
	}
}

func TestRequests(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1") // it is not used
	var head string
	var file []byte
	answer := ok(`{"engine_version":"1"}`)
	e := raw(t, func(c net.Conn, r *bufio.Reader) {
		head, file = request(r, everything)
		_, _ = io.WriteString(c, answer)
	})
	common := " HTTP/1.1\r\nHost: " + e.host + "\r\nUser-Agent: packstation\r\nConnection: close\r\n"
	if _, err := e.Version(t.Context()); err != nil || head != "GET /v1/version"+common+"\r\n" {
		t.Errorf("%v, %q", err, head)
	}
	for _, content := range []string{"", "a file", strings.Repeat("0123456789", 300_000)} {
		answer = ok(fmt.Sprintf(`{"verdict":"CLEAN","bytes":%d}`, len(content)))
		r, err := scanText(t, e, content)
		want := "POST /v1/scan" + common + "Content-Type: application/octet-stream\r\nContent-Length: " + strconv.Itoa(len(content)) + "\r\n\r\n"
		if err != nil || r.Verdict != scanner.Clean || head != want || string(file) != content {
			t.Errorf("%d bytes: %+v, %v, %q and %d bytes", len(content), r, err, head, len(file))
		}
	}
}

func TestVersion(t *testing.T) {
	described := schema(t, "Version")
	at := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	long := strings.Repeat("\u00e4", 101)
	for body, want := range map[string]scanner.Version{
		`{"engine_version":"4.2","signature_version":"7","signature_time":"2026-12-30T07:00:00+01:00"}`: {Engine: "4.2", Signatures: "7", SignatureTime: at},
		`{"engine_version":"4.2"}`: {Engine: "4.2"},
		`{"engine_version":"4.2","signature_version":null,"signature_time":null}`:  {Engine: "4.2"},
		`{"engine_version":"` + long + `","signature_version":"a\u0000\n\u202eb"}`: {Engine: long[:200], Signatures: "a???b"},
		`{"engine_version":"4.2","signature_time":"2000-01-01T00:00:00Z"}`:         {Engine: "4.2", SignatureTime: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)},
	} {
		v, err := says(t, ok(body)).Version(t.Context())
		if err != nil || v.Engine != want.Engine || v.Signatures != want.Signatures || !v.SignatureTime.Equal(want.SignatureTime) || v.SignatureTime.IsZero() != want.SignatureTime.IsZero() {
			t.Errorf("%s: %+v, %v", body, v, err)
		}
		if err := follows(t, described, body); err != nil && !strings.Contains(body, "null") && !strings.Contains(body, long) {
			t.Errorf("the contract does not allow %s: %v", body, err)
		}
	}
	for _, body := range []string{
		`{}`, `{"engine_version":""}`, `{"engine_version":null}`, `{"engine_version":4}`, `{"signature_version":"7"}`, `{"engine_version":"4","engine":"4"}`, `{"engine_version":"4","engine_version":"5"}`,
		`{"engine_version":"4","signature_time":"yesterday"}`, `{"engine_version":"4","signature_time":""}`, `{"engine_version":"4","signature_time":"1999-12-31T23:59:59Z"}`,
		`{"engine_version":"4","signature_time":"0001-01-01T00:00:00Z"}`, `{"engine_version":"4","signature_time":"` + time.Now().Add(25*time.Hour).UTC().Format(time.RFC3339) + `"}`,
	} {
		if v, err := says(t, ok(body)).Version(t.Context()); kind(err) != "failure" {
			t.Errorf("%s: %+v, %v", body, v, err)
		}
	}
	if _, err := says(t, "HTTP/1.1 503 Service Unavailable\r\n\r\nloading").Version(t.Context()); err == nil || !strings.Contains(err.Error(), "loading") {
		t.Errorf("while it loads: %v", err)
	}
}

// malware returns findings with these names.
func malware(names ...string) (all []scanner.Finding) {
	for _, n := range names {
		all = append(all, scanner.Finding{Type: scanner.Malware, Name: n})
	}
	return all
}

func TestResults(t *testing.T) { // the file has 6 bytes
	described := schema(t, "Result")
	many := `"` + strings.Repeat(`a","`, 100) + `b"`
	long := strings.Repeat("\u00e4", 201)
	hundred := strings.Split(strings.Repeat("a ", 100), " ")[:100]
	for body, want := range map[string]scanner.Result{
		`{"verdict":"CLEAN","bytes":6}`:                                                                                                             {Verdict: "CLEAN"},
		`{"verdict":"CLEAN","bytes":6,"findings":[],"coverage_gaps":[]}`:                                                                            {Verdict: "CLEAN"},
		`{"verdict":"CLEAN","bytes":6,"findings":null,"coverage_gaps":null}`:                                                                        {Verdict: "CLEAN"},
		` {"bytes":6,"verdict":"CLEAN"} ` + "\n":                                                                                                    {Verdict: "CLEAN"},
		`{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"malware","name":"A"},{"type":"malware","name":"B"}]}`:                                {Verdict: "MALICIOUS", Findings: malware("A", "B")},
		`{"verdict":"MALICIOUS","bytes":0,"findings":[{"type":"malware","name":"A"}]}`:                                                              {Verdict: "MALICIOUS", Findings: malware("A")},
		`{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"malware","name":"A"}],"coverage_gaps":["B"]}`:                                        {Verdict: "MALICIOUS", Findings: malware("A"), Gaps: []string{"B"}},
		`{"verdict":"SUSPICIOUS","bytes":6,"findings":[{"type":"malware","name":"A"}]}`:                                                             {Verdict: "SUSPICIOUS", Findings: malware("A")},
		`{"verdict":"SUSPICIOUS","bytes":2,"findings":[{"type":"malware","name":"A"}],"coverage_gaps":["B"]}`:                                       {Verdict: "SUSPICIOUS", Findings: malware("A"), Gaps: []string{"B"}},
		`{"verdict":"UNSUPPORTED","bytes":0,"coverage_gaps":["B"]}`:                                                                                 {Verdict: "UNSUPPORTED", Gaps: []string{"B"}},
		`{"verdict":"SUSPICIOUS","bytes":6,"findings":[{"type":"export-control","name":"A"},{"type":"malware","name":"B"}]}`:                        {Verdict: "SUSPICIOUS", Findings: []scanner.Finding{{Type: "export-control", Name: "A"}, {Type: "malware", Name: "B"}}},
		`{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"credential","name":"A"},{"type":"malware","name":"B"}]}`:                             {Verdict: "MALICIOUS", Findings: []scanner.Finding{{Type: "credential", Name: "A"}, {Type: "malware", Name: "B"}}},
		`{"verdict":"SUSPICIOUS","bytes":6,"findings":[{"type":"` + long + `","name":"A"}]}`:                                                        {Verdict: "SUSPICIOUS", Findings: []scanner.Finding{{Type: long[:100], Name: "A"}}},
		`{"verdict":"SUSPICIOUS","bytes":6,"findings":[{"type":"a\n\u202e<b>","name":"A"}]}`:                                                        {Verdict: "SUSPICIOUS", Findings: []scanner.Finding{{Type: "a??<b>", Name: "A"}}},
		`{"verdict":"UNKNOWN","bytes":0,"coverage_gaps":["B"]}`:                                                                                     {Verdict: "UNKNOWN", Gaps: []string{"B"}},
		`{"verdict":"MALICIOUS","bytes":6,"findings":[` + strings.Repeat(`{"type":"malware","name":"a"},`, 100) + `{"type":"malware","name":"b"}]}`: {Verdict: "MALICIOUS", Findings: malware(hundred...)},
		`{"verdict":"UNKNOWN","bytes":6,"coverage_gaps":[` + many + `]}`:                                                                            {Verdict: "UNKNOWN", Gaps: hundred},
		`{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"malware","name":"` + long + `"}]}`:                                                   {Verdict: "MALICIOUS", Findings: malware(long[:400])},
		`{"verdict":"UNKNOWN","bytes":6,"coverage_gaps":["` + long + `"]}`:                                                                          {Verdict: "UNKNOWN", Gaps: []string{long[:400]}},
		`{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"malware","name":"a\u0000\t\r\n\u001b[2J\u202e\u200bb\ufffd"}]}`:                      {Verdict: "MALICIOUS", Findings: malware("a?????[2J??b?")},
	} {
		if r, err := scanText(t, says(t, ok(body)), "a file"); err != nil || !reflect.DeepEqual(r, want) {
			t.Errorf("%.200s: %+v, %v", body, r, err)
		}
		if err := follows(t, described, body); err != nil && !strings.Contains(body, "null") {
			t.Errorf("the contract does not allow %.200s: %v", body, err)
		}
	}
	for _, body := range []string{
		``, `null`, `[]`, `{}`, `"CLEAN"`, `CLEAN`, `{"verdict":"CLEAN"}`, `{"verdict":"CLEAN","bytes":null}`, `{"verdict":"CLEAN","bytes":"6"}`, `{"verdict":"CLEAN","bytes":6.5}`, `{"bytes":6}`,
		`{"verdict":null,"bytes":6}`, `{"verdict":"","bytes":6}`, `{"verdict":"clean","bytes":6}`, `{"verdict":"CLEAN ","bytes":6}`, `{"verdict":"OK","bytes":6}`, `{"VERDICT":"CLEAN","Bytes":6}`,
		`{"verdict":"CLEAN","bytes":5}`, `{"verdict":"CLEAN","bytes":7}`, `{"verdict":"CLEAN","bytes":-1}`, `{"verdict":"MALICIOUS","bytes":7,"findings":[{"type":"malware","name":"A"}]}`, `{"verdict":"MALICIOUS","bytes":-1,"findings":[{"type":"malware","name":"A"}]}`,
		`{"verdict":"UNKNOWN","bytes":7,"coverage_gaps":["A"]}`, `{"verdict":"UNKNOWN","coverage_gaps":["A"]}`, `{"verdict":"MALICIOUS","findings":[{"type":"malware","name":"A"}]}`,
		`{"verdict":"CLEAN","bytes":6,"findings":[{"type":"malware","name":"A"}]}`, `{"verdict":"CLEAN","bytes":6,"coverage_gaps":["A"]}`, `{"verdict":"CLEAN","bytes":2,"coverage_gaps":["A"]}`, `{"verdict":"CLEAN","bytes":6,"coverage_gap":["A"]}`,
		`{"verdict":"CLEAN","bytes":6,"coverage_gaps":["A"],"Coverage_Gaps":[]}`, `{"verdict":"MALICIOUS","verdict":"CLEAN","bytes":6}`, `{"verdict":"CLEAN","bytes":6}{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"malware","name":"A"}]}`,
		`{"verdict":"CLEAN","bytes":6} x`, `{"verdict":"CLEAN","bytes":6`, `{"verdict":"MALICIOUS","bytes":6}`, `{"verdict":"MALICIOUS","bytes":6,"findings":[]}`, `{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"malware","name":""}]}`,
		`{"verdict":"MALICIOUS","bytes":6,"findings":"A"}`, `{"verdict":"MALICIOUS","bytes":6,"findings":[null]}`, `{"verdict":"MALICIOUS","bytes":6,"findings":[{"code":"A"}]}`, `{"verdict":"SUSPICIOUS","bytes":6}`,
		`{"verdict":"SUSPICIOUS","bytes":5,"findings":[{"type":"malware","name":"A"}]}`, `{"verdict":"SUSPICIOUS","bytes":6,"coverage_gaps":["A"]}`, `{"verdict":"UNKNOWN","bytes":6}`, `{"verdict":"UNKNOWN","bytes":6,"findings":[{"type":"malware","name":"A"}]}`,
		`{"verdict":"UNKNOWN","bytes":6,"coverage_gaps":["A",""]}`, `{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"malware","name":"` + "\xff" + `"}]}`,
		`{"verdict":"UNKNOWN","bytes":6,"findings":[{"type":"malware","name":"A"}],"coverage_gaps":["B"]}`, `{"verdict":"MALICIOUS","bytes":6,"findings":["A"]}`, `{"verdict":"MALICIOUS","bytes":6,"findings":[{"name":"A"}]}`,
		`{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"malware"}]}`, `{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"","name":"A"}]}`, `{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"Malware","name":"A"}]}`,
		`{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"sensitive","name":"B"}]}`, `{"verdict":"SUSPICIOUS","bytes":6,"findings":[{"type":"","name":"B"}]}`, `{"verdict":"SUSPICIOUS","bytes":6,"findings":[{"name":"B"}]}`,
		`{"verdict":"UNSUPPORTED","bytes":6}`, `{"verdict":"UNSUPPORTED","bytes":6,"findings":[{"type":"sensitive","name":"B"}],"coverage_gaps":["A"]}`, `{"verdict":"UNSUPPORTED","bytes":6,"coverage_gaps":[""]}`, `{"verdict":"unsupported","bytes":6,"coverage_gaps":["A"]}`,
		`{"verdict":"UNSUPPORTED","bytes":2}`, `{"verdict":"UNSUPPORTED","bytes":7,"coverage_gaps":["A"]}`,
		`{"verdict":"CLEAN","bytes":6,"findings":[{"type":"sensitive","name":"B"}]}`,
		`{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"malware","name":"A","severity":1}]}`, `{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"sensitive","type":"malware","name":"A"}]}`,
	} {
		if r, err := scanText(t, says(t, ok(body)), "a file"); kind(err) != "failure" {
			t.Errorf("%s: %+v, %v", body, r, err)
		}
	}
}

func TestAnswers(t *testing.T) {
	clean := `{"verdict":"CLEAN","bytes":6}`
	for name, tt := range map[string]struct{ answer, want string }{
		"HTTP/1.0 without a length":  {"HTTP/1.0 200 OK\r\n\r\n" + clean, "none"},
		"in pieces":                  {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1d\r\n" + clean + "\r\n0\r\n\r\n", "none"},
		"an interim answer first":    {"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: a\r\n\r\n" + ok(clean), "none"},
		"busy":                       {"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy", "give back"},
		"busy, cut":                  {"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 9\r\n\r\nbusy", "give back"},
		"its time limit":             {"HTTP/1.1 504 Gateway Timeout\r\n\r\nslow", "too slow"},
		"an error":                   {"HTTP/1.1 500 Internal Server Error\r\n\r\n" + clean, "failure"},
		"an error, cut":              {"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 9\r\n\r\n", "failure"},
		"another success":            {"HTTP/1.1 202 Accepted\r\n\r\n" + clean, "failure"},
		"no content":                 {"HTTP/1.1 204 No Content\r\n\r\n", "failure"},
		"a redirect":                 {"HTTP/1.1 307 Temporary Redirect\r\nLocation: /v1/scan\r\n\r\n" + clean, "failure"},
		"too large for a web server": {"HTTP/1.1 413 Payload Too Large\r\n\r\n", "failure"},
		"other protocol":             {"HTTP/1.1 101 Switching Protocols\r\nUpgrade: a\r\nConnection: Upgrade\r\n\r\n" + clean, "failure"},
		"no HTTP":                    {"stream: OK\r\n\r\n", "failure"},
		"only JSON":                  {clean, "failure"},
		"nothing":                    {"", "stopped"},
		"half of the header":         {"HTTP/1.1 200 OK\r\nContent-Length: 29\r\n", "stopped"},
		"half of the body":           {"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + clean, "stopped"},
		"half of the pieces":         {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1d\r\n" + clean + "\r\n", "stopped"},
		"compressed":                 {"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n\x1f\x8b\x08\x00", "failure"},
		"a long header":              {"HTTP/1.1 200 OK\r\nA: " + strings.Repeat("a", maxHeader) + "\r\n\r\n" + clean, "failure"},
		"many headers":               {"HTTP/1.1 200 OK\r\n" + strings.Repeat("A: a\r\n", maxHeader/6) + "\r\n" + clean, "failure"},
		"many interim answers":       {strings.Repeat("HTTP/1.1 100 Continue\r\n\r\n", maxHeader/25+1) + ok(clean), "failure"},
		"a long body":                {"HTTP/1.1 200 OK\r\n\r\n" + clean + strings.Repeat(" ", maxAnswer), "failure"},
		"a long body, with its size": {ok(clean + strings.Repeat(" ", maxAnswer)), "failure"},
		"the longest body":           {ok(clean + strings.Repeat(" ", maxAnswer-len(clean))), "none"},
		"tiny pieces":                {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + strings.Repeat("1\r\n \r\n", maxAnswer/2) + "1d\r\n" + clean + "\r\n0\r\n\r\n", "failure"},
	} {
		if r, err := scanText(t, says(t, tt.answer), "a file"); kind(err) != tt.want || err == nil && r.Verdict != scanner.Clean {
			t.Errorf("%s: %+v, %q, want %s", name, r, err, tt.want)
		}
	}
	_, err := scanText(t, says(t, "HTTP/1.1 500 No\r\n\r\ndisk\n\x1b[2Jfull"+strings.Repeat("a", 5000)), "a file")
	if err == nil || !strings.Contains(err.Error(), `status 500: "disk??[2Jfull`) || len(err.Error()) > 300 {
		t.Errorf("the error is %v", err)
	}
	if _, err := scanText(t, engine(t, "http://127.0.0.1:1"), "a file"); kind(err) != "give back" {
		t.Errorf("nobody is there: %v", err)
	}
}

func TestEndsInTheMiddle(t *testing.T) {
	const size = 50 << 20
	e := raw(t, func(_ net.Conn, r *bufio.Reader) { request(r, 1<<20) })
	if _, err := e.Scan(t.Context(), io.LimitReader(zeros{}, size), size); kind(err) != "give back" {
		t.Errorf("%v", err)
	}
}

// Most small servers close the connection after an answer, also if they have not read everything.
func TestEarlyAnswer(t *testing.T) {
	const size = 50 << 20
	answer := ""
	e := raw(t, func(c net.Conn, r *bufio.Reader) { request(r, 1<<20); _, _ = io.WriteString(c, answer) })
	for body, want := range map[string]string{
		ok(`{"verdict":"MALICIOUS","bytes":1048576,"findings":[{"type":"malware","name":"A"}]}`): "MALICIOUS, none",
		ok(`{"verdict":"UNKNOWN","bytes":1048576,"coverage_gaps":["Rest"]}`):                     "UNKNOWN, none",
		ok(`{"verdict":"CLEAN","bytes":1048576}`):                                                ", failure",
		ok(`{"verdict":"CLEAN","bytes":52428800}`):                                               ", failure", // it cannot have them
		"HTTP/1.1 413 Payload Too Large\r\n\r\n":                                                 ", failure",
	} {
		answer = body
		for i := range 20 {
			r, err := e.Scan(t.Context(), io.LimitReader(zeros{}, size), size)
			if got := r.Verdict + ", " + kind(err); got != want {
				t.Errorf("%s, try %d: %s (%v)", body, i, got, err)
				break
			}
		}
	}
}

func TestUnreadableFile(t *testing.T) {
	got := make(chan int, 1)
	e := raw(t, func(_ net.Conn, r *bufio.Reader) { _, file := request(r, everything); got <- len(file) })
	lost := errors.New("lost")
	for name, file := range map[string]io.Reader{"an error": io.MultiReader(strings.NewReader("a fil"), iotest.ErrReader(lost)), "too short": strings.NewReader("a fil")} {
		_, err := e.Scan(t.Context(), file, 6)
		if kind(err) != "input" || errors.Is(err, io.EOF) || name == "an error" && !errors.Is(err, lost) {
			t.Errorf("%s: %v", name, err)
		}
		if n := <-got; n != 5 {
			t.Errorf("%s: the scanner got %d bytes", name, n)
		}
	}
	// A longer one: the worker reads the rest itself, and finds that it is another file.
	file := strings.NewReader("a file, longer")
	if _, err := says(t, ok(`{"verdict":"CLEAN","bytes":6}`)).Scan(t.Context(), file, 6); err != nil || file.Len() != 8 {
		t.Errorf("%v, %d bytes left", err, file.Len())
	}
}

// late waits before it returns the end of the file together with its last bytes, as the body of an HTTP answer can.
type late struct {
	io.Reader
	wait chan struct{}
}

func (l late) Read(p []byte) (int, error) { <-l.wait; return l.Reader.Read(p) }

// The file is not the reason when the connection ends while its last bytes are written.
func TestClosedBeforeTheLastBytes(t *testing.T) {
	for answer, want := range map[string]string{"HTTP/1.1 503 Service Unavailable\r\n\r\n": "status 503", "": ""} {
		closed := make(chan struct{})
		e := raw(t, func(c net.Conn, r *bufio.Reader) {
			request(r, 0)
			_, _ = io.WriteString(c, answer)
			_ = c.(*net.TCPConn).SetLinger(0) // so that the next write fails for sure
			_ = c.Close()
			time.AfterFunc(50*time.Millisecond, func() { close(closed) })
		})
		_, err := e.Scan(t.Context(), late{iotest.DataErrReader(strings.NewReader("a file")), closed}, 6)
		if kind(err) != "give back" || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", answer, err)
		}
	}
}

// The scanner should stop when nobody waits for the result any more.
func TestTimeIsOver(t *testing.T) {
	over := errors.New("over")
	for name, answer := range map[string]string{"no answer": "", "half of the header": "HTTP/1.1 200 OK\r\nA", "no end": "HTTP/1.1 200 OK\r\n\r\n{"} {
		closed := make(chan struct{}, 1)
		ctx, end := context.WithCancelCause(t.Context())
		e := raw(t, func(c net.Conn, r *bufio.Reader) {
			request(r, everything)
			_, _ = io.WriteString(c, answer)
			time.AfterFunc(50*time.Millisecond, func() { end(over) })
			_, _ = r.ReadByte()
			closed <- struct{}{}
		})
		if _, err := e.Scan(ctx, strings.NewReader("a file"), 6); !errors.Is(err, over) || kind(err) != "failure" {
			t.Errorf("%s: %v", name, err)
		}
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the connection is still open", name)
		}
	}
}

// fake is a scanner without its own tests that answers with judge for each file.
func fake(t *testing.T, judge func(file []byte) string) *Engine {
	t.Helper()
	return fakeWithTests(t, func() string { return "HTTP/1.1 404 No\r\n\r\n" }, judge)
}

func fakeWithTests(t *testing.T, tests func() string, judge func(file []byte) string) *Engine {
	t.Helper()
	e := raw(t, func(c net.Conn, r *bufio.Reader) {
		head, file := request(r, everything)
		if strings.HasPrefix(head, "GET "+nowhere+" ") {
			_, _ = io.WriteString(c, "HTTP/1.1 404 Not Found\r\n\r\n")
			return
		}
		if strings.HasPrefix(head, "GET /v1/tests HTTP/1.1\r\n") {
			_, _ = io.WriteString(c, tests())
			return
		}
		_, _ = io.WriteString(c, judge(file))
	})
	e.checked = time.Time{}
	return e
}

// A later worker asks for something new. Only a 404 says that the scanner does not have it.
func TestUnknownAddress(t *testing.T) {
	for answer, want := range map[string]string{
		"HTTP/1.1 404 Not Found\r\n\r\n":             "test with a text", // which this scanner does not know either
		"HTTP/1.1 400 Bad Request\r\n\r\n":           "/v1/not-found: the status must be 404: scanner: status 400",
		"HTTP/1.1 405 Method Not Allowed\r\n\r\n":    "/v1/not-found: the status must be 404: scanner: status 405",
		"HTTP/1.1 500 Internal Server Error\r\n\r\n": "/v1/not-found: the status must be 404: scanner: status 500",
		"HTTP/1.1 503 Service Unavailable\r\n\r\n":   "/v1/not-found: the status must be 404: scanner: status 503",
		ok(`{"engine_version":"1"}`):                 "/v1/not-found: the status must be 404, but it is 200",
		ok("<html>"):                                 "/v1/not-found: the status must be 404",
		"":                                           "/v1/not-found: the status must be 404",
	} {
		e := says(t, answer)
		e.checked = time.Time{}
		if _, err := e.Check(t.Context()); err == nil || !strings.Contains(err.Error(), want) || !e.checked.IsZero() {
			t.Errorf("%q: %v, want %q", answer, err, want)
		}
	}
}

func result(verdict string, bytes int) string {
	texts := map[string]string{"MALICIOUS": `,"findings":[{"type":"malware","name":"A name"}]`, "SUSPICIOUS": `,"findings":[{"type":"malware","name":"A name"}]`, "UNKNOWN": `,"coverage_gaps":["A gap"]`, "UNSUPPORTED": `,"coverage_gaps":["A gap"]`}[verdict]
	return ok(fmt.Sprintf(`{"verdict":%q,"bytes":%d%s}`, verdict, bytes, texts))
}

// judge is right about all test files.
func judge(file []byte) string {
	switch {
	case bytes.Equal(file, testVirus()):
		return result("MALICIOUS", len(file))
	case bytes.Contains(file, []byte("PK\x03\x04")):
		return result("UNKNOWN", len(file))
	}
	return result("CLEAN", len(file))
}

func TestTheTest(t *testing.T) {
	defer func(n int64) { farSize = n }(farSize)
	farSize = 3 << 20
	zipped := func(file []byte) bool { return bytes.HasPrefix(file, []byte("PK\x03\x04")) }
	locked := func(file []byte) bool { return zipped(file) && file[6]&1 == 1 }
	instead := func(is func([]byte) bool, verdict string) func([]byte) string {
		return func(file []byte) string {
			if is(file) {
				return result(verdict, len(file))
			}
			return judge(file)
		}
	}
	virus := func(file []byte) bool { return bytes.Equal(file, testVirus()) }
	text := func(file []byte) bool { return bytes.HasPrefix(file, []byte("A text")) }
	empty := func(file []byte) bool { return len(file) == 0 }
	large := func(file []byte) bool { return len(file) > 1<<20 }
	for name, tt := range map[string]struct {
		judge       func([]byte) string
		check, test string // what the error has. Empty: there is none.
	}{
		"right":                        {judge, "", ""},
		"suspicious archives":          {instead(zipped, "SUSPICIOUS"), "", ""},
		"does not support empty files": {instead(empty, "UNSUPPORTED"), "", ""},
		"does not support archives":    {instead(func(f []byte) bool { return zipped(f) && !locked(f) }, "UNSUPPORTED"), "a ZIP file with the EICAR test file: the result must be MALICIOUS, SUSPICIOUS or UNKNOWN, but it is UNSUPPORTED, A gap", "a ZIP file"},
		"does not support encryption":  {instead(locked, "UNSUPPORTED"), "an encrypted ZIP file: the result must be UNKNOWN or SUSPICIOUS", "an encrypted"},
		"does not support large files": {instead(large, "UNSUPPORTED"), "", "a large file with the EICAR test file in a ZIP file at the end: the result must be MALICIOUS"},
		"calls everything malware":     {func(f []byte) string { return result("MALICIOUS", len(f)) }, "a text: the result must be CLEAN, but it is MALICIOUS, A name", "a text"},
		"calls everything clean":       {func(f []byte) string { return result("CLEAN", len(f)) }, "the EICAR test file: the result must be MALICIOUS, but it is CLEAN", "the EICAR test file"},
		"not sure about a text":        {instead(text, "UNKNOWN"), "a text: the result must be CLEAN, but it is UNKNOWN, A gap", "a text"},
		"not sure about EICAR":         {instead(virus, "SUSPICIOUS"), "the EICAR test file: the result must be MALICIOUS", "the EICAR test file"},
		"opens no archive":             {instead(func(f []byte) bool { return zipped(f) && !locked(f) }, "CLEAN"), "a ZIP file with the EICAR test file: the result must be MALICIOUS, SUSPICIOUS or UNKNOWN", "a ZIP file"},
		"finds EICAR only as it is":    {instead(func(f []byte) bool { return zipped(f) && !locked(f) && !bytes.Contains(f, testVirus()) }, "CLEAN"), "a ZIP file with the EICAR test file", "a ZIP file"},
		"calls encrypted files clean":  {instead(locked, "CLEAN"), "an encrypted ZIP file: the result must be UNKNOWN or SUSPICIOUS", "an encrypted"},
		"deletes encrypted files":      {instead(locked, "MALICIOUS"), "an encrypted ZIP file", "an encrypted"},
		"sees only the beginning":      {instead(large, "CLEAN"), "", "a large file with the EICAR test file in a ZIP file at the end: the result must be MALICIOUS, SUSPICIOUS or UNKNOWN"},
		"does not get the large file": {func(f []byte) string {
			return result(map[bool]string{true: "CLEAN", false: "x"}[large(f)], min(len(f), 1<<20))
		}, "test with a text", "test with a text"},
		"does not know empty files": {instead(empty, "UNKNOWN"), "", ""},
		"deletes empty files":       {instead(empty, "MALICIOUS"), "an empty file: the result must be anything but MALICIOUS", "an empty file"},
		"refuses empty files": {func(f []byte) string {
			if empty(f) {
				return "HTTP/1.1 422 No\r\n\r\n"
			}
			return judge(f)
		}, "an empty file: scanner: status 422", "an empty file"},
		"is busy": {func([]byte) string { return "HTTP/1.1 503 No\r\n\r\n" }, "status 503", "status 503"},
	} {
		for what, want := range map[string]string{"check": tt.check, "test": tt.test} {
			e := fake(t, tt.judge)
			run := map[string]func(context.Context) (scanner.Tested, error){"check": e.Check, "test": e.Test}[what]
			tested, err := run(t.Context())
			if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
				t.Errorf("%s, %s: %v", name, what, err)
			}
			if tested != (scanner.Tested{Malware: err == nil}) {
				t.Errorf("%s, %s: %+v", name, what, tested)
			}
			if checked := !e.checked.IsZero(); checked != (tt.check == "") {
				t.Errorf("%s, %s: checked is %v", name, what, checked)
			}
		}
	}
}

// own returns the answer with the own tests of a scanner: pairs of a content and its verdict.
func own(pairs ...string) string {
	type test struct {
		Name    string `json:"name"`
		Content []byte `json:"content"`
		Verdict string `json:"verdict"`
	}
	all := []test{}
	for pair := range slices.Chunk(pairs, 2) {
		all = append(all, test{"file " + strconv.Itoa(len(all)+1), []byte(pair[0]), pair[1]})
	}
	body, _ := json.Marshal(map[string]any{"tests": all})
	return ok(string(body))
}

// judgeSecrets looks for a word and not for malware.
func judgeSecrets(file []byte) string {
	switch {
	case bytes.Contains(file, []byte("PK\x03\x04")):
		return result("UNKNOWN", len(file))
	case bytes.Contains(file, []byte("SECRET")):
		return result("SUSPICIOUS", len(file))
	}
	return result("CLEAN", len(file))
}

// A scanner that passes must really scan, also with files that it has chosen itself.
func TestOwnTests(t *testing.T) {
	good := own("a SECRET", "SUSPICIOUS", "a text", "CLEAN")
	zipped := func(file []byte) bool { return bytes.HasPrefix(file, []byte("PK\x03\x04")) }
	locked := func(file []byte) bool { return zipped(file) && file[6]&1 == 1 }
	virus := func(file []byte) bool { return bytes.Equal(file, testVirus()) }
	instead := func(is func([]byte) bool, answer func(size int) string) func([]byte) string {
		return func(file []byte) string {
			if is(file) {
				return answer(len(file))
			}
			return judgeSecrets(file)
		}
	}
	says := func(verdict string) func(int) string { return func(size int) string { return result(verdict, size) } }
	all := func([]byte) bool { return true }
	for name, tt := range map[string]struct {
		tests   string
		judge   func([]byte) string
		malware bool
		want    string // what the error has. Empty: there is none.
	}{
		"right":               {good, judgeSecrets, false, ""},
		"finds malware too":   {good, instead(virus, says("MALICIOUS")), true, ""},
		"not sure about it":   {good, instead(virus, says("SUSPICIOUS")), false, ""},
		"an error for EICAR":  {good, instead(virus, func(int) string { return "HTTP/1.1 500 No\r\n\r\n" }), false, ""},
		"EICAR ends it":       {good, instead(virus, func(int) string { return "" }), false, ""},
		"its own malware":     {own("a SECRET", "MALICIOUS"), instead(func(f []byte) bool { return string(f) == "a SECRET" }, says("MALICIOUS")), false, ""},
		"twenty":              {own(slices.Repeat([]string{"SECRET", "SUSPICIOUS"}, 20)...), judgeSecrets, false, ""},
		"an empty one":        {own("a SECRET", "SUSPICIOUS", "", "CLEAN"), judgeSecrets, false, ""},
		"opens ZIP files":     {good, instead(func(f []byte) bool { return zipped(f) && !locked(f) }, says("SUSPICIOUS")), false, ""},
		"calls all clean":     {good, instead(all, says("CLEAN")), false, "must be"},
		"calls all malware":   {good, instead(all, says("MALICIOUS")), false, "must be"},
		"is not sure":         {good, instead(all, says("SUSPICIOUS")), false, "a text: the result must be CLEAN, but it is SUSPICIOUS, A name"},
		"misses its own file": {own("nothing", "SUSPICIOUS"), judgeSecrets, false, `test with its own file "file 1": the result must be SUSPICIOUS, but it is CLEAN`},
		"finds too much":      {own("a SECRET", "SUSPICIOUS", "a second SECRET", "CLEAN"), judgeSecrets, false, `its own file "file 2": the result must be CLEAN`},
		"another verdict":     {own("a SECRET", "MALICIOUS"), judgeSecrets, false, `its own file "file 1": the result must be MALICIOUS, but it is SUSPICIOUS`},
		"calls ZIP files clean": {own("a text", "CLEAN", "a SECRET", "SUSPICIOUS"), instead(func(f []byte) bool { return zipped(f) && !locked(f) }, says("CLEAN")), false,
			`a ZIP file with its own file "file 2": the result must be MALICIOUS, SUSPICIOUS or UNKNOWN, but it is CLEAN`},
		"does not support ZIP files": {good, instead(func(f []byte) bool { return zipped(f) && !locked(f) }, says("UNSUPPORTED")), false,
			`a ZIP file with its own file "file 1": the result must be MALICIOUS, SUSPICIOUS or UNKNOWN, but it is UNSUPPORTED`},
		"does not support encryption": {good, instead(locked, says("UNSUPPORTED")), false, "an encrypted ZIP file: the result must be UNKNOWN or SUSPICIOUS, but it is UNSUPPORTED"},
		"a format it does not check":  {own("a SECRET", "SUSPICIOUS", "GIF89a", "UNSUPPORTED"), instead(func(f []byte) bool { return string(f) == "GIF89a" }, says("UNSUPPORTED")), false, ""},
		"it checks that format":       {own("a SECRET", "SUSPICIOUS", "GIF89a", "UNSUPPORTED"), judgeSecrets, false, `its own file "file 2": the result must be UNSUPPORTED, but it is CLEAN`},
		"calls encrypted files clean": {good, instead(locked, says("CLEAN")), false, "an encrypted ZIP file: the result must be UNKNOWN or SUSPICIOUS"},
		"deletes empty files":         {good, instead(func(f []byte) bool { return len(f) == 0 }, says("MALICIOUS")), false, "an empty file"},
		// With EICAR alone, all of these would pass.
		"lost tests":        {"HTTP/1.1 500 No\r\n\r\n", judge, false, "its own tests: scanner: status 500"},
		"not allowed":       {"HTTP/1.1 405 No\r\n\r\n", judge, false, "its own tests: scanner: status 405"},
		"gone":              {"HTTP/1.1 410 No\r\n\r\n", judge, false, "its own tests: scanner: status 410"},
		"busy":              {"HTTP/1.1 503 No\r\n\r\n", judge, false, "its own tests: scanner: status 503"},
		"no answer":         {"", judge, false, "its own tests: "},
		"nothing in it":     {ok(`{}`), judge, false, "its own tests: there are 0"},
		"null":              {ok(`{"tests":null}`), judge, false, "its own tests: there are 0"},
		"no tests":          {own(), judge, false, "its own tests: there are 0"},
		"too many":          {own(slices.Repeat([]string{"SECRET", "SUSPICIOUS"}, 21)...), judgeSecrets, false, "its own tests: there are 21"},
		"only clean ones":   {own("a text", "CLEAN", "\x1f\x8b", "UNKNOWN", "GIF89a", "UNSUPPORTED"), judge, false, "its own tests: at least one file must be SUSPICIOUS or MALICIOUS"},
		"another verdict 2": {own("a SECRET", "SUSPICIOUS", "a text", "HARMLESS\n"), judgeSecrets, false, `its own tests: "file 2" has the verdict "HARMLESS?"`},
		"no verdict":        {ok(`{"tests":[{"name":"a","content":"YQ=="}]}`), judge, false, `its own tests: "a" has the verdict ""`},
		"no content":        {ok(`{"tests":[{"name":"a\u0007b","verdict":"SUSPICIOUS"}]}`), judge, false, `its own tests: "a?b" has no content`},
		"null as content":   {ok(`{"tests":[{"name":"a","content":null,"verdict":"SUSPICIOUS"}]}`), judge, false, `its own tests: "a" has no content`},
		"no base64":         {ok(`{"tests":[{"name":"a","content":"a SECRET","verdict":"SUSPICIOUS"}]}`), judge, false, "its own tests: scanner: the answer breaks the rules"},
		"no name":           {ok(`{"tests":[{"content":"YQ==","verdict":"SUSPICIOUS"}]}`), judge, false, "its own tests: number 1 has no name"},
		"another field":     {ok(`{"tests":[{"name":"a","content":"YQ==","verdict":"SUSPICIOUS","reason":"b"}]}`), judge, false, "its own tests: scanner: the answer breaks the rules"},
		"a very long name":  {ok(`{"tests":[{"name":"` + strings.Repeat("a", 101) + `","content":"YQ==","verdict":"SUSPICIOUS"}]}`), judgeSecrets, false, `"` + strings.Repeat("a", 100) + `"`},
		"more than 1 MiB":   {own("a SECRET"+strings.Repeat("a", 800<<10), "SUSPICIOUS"), judgeSecrets, false, "its own tests: scanner: the answer is too long"},
	} {
		// The contract says the same, except for what it says in words.
		words := []string{"only clean ones", "no base64", "more than 1 MiB"}
		if _, body, _ := strings.Cut(tt.tests, "\r\n\r\n"); body != "" && !slices.Contains(words, name) {
			if err := follows(t, schema(t, "Tests"), body); (err == nil) == strings.HasPrefix(tt.want, "its own tests: ") {
				t.Errorf("%s: the contract says %v", name, err)
			}
		}
		for what, run := range map[string]func(*Engine, context.Context) (scanner.Tested, error){"check": (*Engine).Check, "test": (*Engine).Test} {
			e := fakeWithTests(t, func() string { return tt.tests }, tt.judge)
			tested, err := run(e, t.Context())
			if (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), tt.want) {
				t.Errorf("%s, %s: %v", name, what, err)
			}
			if want := (scanner.Tested{Own: err == nil, Malware: tt.malware}); tested != want {
				t.Errorf("%s, %s: %+v, want %+v", name, what, tested, want)
			}
			if checked := !e.checked.IsZero(); checked != (err == nil) {
				t.Errorf("%s, %s: checked is %v", name, what, checked)
			}
		}
	}
}

// Its own files are always the same. So a scanner that remembers results could pass although its engine is dead.
func TestOwnTestsOfADeadEngine(t *testing.T) {
	dead, known := false, map[string]string{}
	e := fakeWithTests(t, func() string { return own("a SECRET", "SUSPICIOUS") }, func(file []byte) string {
		if known[string(file)] == "" {
			if dead {
				return result("CLEAN", len(file))
			}
			known[string(file)] = judgeSecrets(file)
		}
		return known[string(file)]
	})
	if _, err := e.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	texts := map[string]bool{}
	for range 100 {
		text := words()
		if texts[text] = true; len(strings.Fields(text)) != 8 || strings.Trim(text, "abcdefghijklmnopqrstuvwxyz \n") != "" {
			t.Errorf("the text is %q", text)
		}
	}
	if len(texts) != 100 {
		t.Errorf("%d different texts of 100", len(texts))
	}
	if dead = true; known["a SECRET"] == "" {
		t.Fatal("it remembers nothing")
	}
	if _, err := e.Check(t.Context()); err == nil {
		t.Error("it passes with a dead engine")
	}
}

// EICAR comes first and has a time limit of its own. After it, the scanner has to work.
func TestEICARBeforeOwnTests(t *testing.T) {
	defer func(d time.Duration) { shortTime = d }(shortTime)
	if shortTime != time.Minute {
		t.Errorf("it waits %v", shortTime)
	}
	shortTime = 200 * time.Millisecond
	for name, tt := range map[string]struct {
		stops bool // the scanner is gone afterwards
		want  string
	}{"it hangs": {false, ""}, "it stops": {true, "test with "}} {
		var files []string
		var mu sync.Mutex
		stopped := false
		e := raw(t, func(c net.Conn, r *bufio.Reader) {
			head, file := request(r, everything)
			if strings.HasPrefix(head, "GET "+nowhere+" ") {
				_, _ = io.WriteString(c, "HTTP/1.1 404 Not Found\r\n\r\n")
				return
			}
			if strings.HasPrefix(head, "GET") {
				_, _ = io.WriteString(c, own("a SECRET", "SUSPICIOUS"))
				return
			}
			mu.Lock()
			files = append(files, string(file))
			gone := stopped
			stopped = stopped || tt.stops
			mu.Unlock()
			switch {
			case gone:
			case bytes.Equal(file, testVirus()):
				if !tt.stops {
					_, _ = r.ReadByte() // until nobody waits any more
				}
			default:
				_, _ = io.WriteString(c, judgeSecrets(file))
			}
		})
		tested, err := e.Check(t.Context())
		if (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), tt.want) || tested.Malware {
			t.Errorf("%s: %+v, %v", name, tested, err)
		}
		mu.Lock()
		if len(files) == 0 || files[0] != string(testVirus()) {
			t.Errorf("%s: the first file is %.20q", name, files)
		}
		mu.Unlock()
	}
}

// A proxy says 504 for every file if the scanner behind it hangs. Then the files must not fail one after the other.
func TestTimeLimitNeedsACheck(t *testing.T) {
	hangs := false
	scans := 0
	e := fake(t, func(file []byte) string {
		scans++
		if hangs || string(file) == "a slow file" {
			return "HTTP/1.1 504 Gateway Timeout\r\n\r\n"
		}
		return judge(file)
	})
	for i, want := range []int{6, 7} { // the second one is less than a minute later
		if _, err := scanText(t, e, "a slow file"); kind(err) != "too slow" || scans != want {
			t.Errorf("%d: %v, %d scans", i, err, scans)
		}
	}
	e.checked, hangs = time.Now().Add(-time.Hour), true
	if _, err := scanText(t, e, "a slow file"); kind(err) != "give back" || !strings.Contains(err.Error(), "504") {
		t.Errorf("a scanner that hangs: %v", err)
	}
	if _, err := e.Version(t.Context()); kind(err) != "failure" {
		t.Errorf("its version: %v", err)
	}
}

// A scanner that breaks after its test must not delete files.
func TestMalwareNeedsACheck(t *testing.T) {
	broken := false
	scans := 0
	e := fake(t, func(file []byte) string {
		scans++
		if broken || string(file) == "malware" {
			return result("MALICIOUS", len(file))
		}
		return judge(file)
	})
	if r, err := scanText(t, e, "malware"); err != nil || r.Verdict != scanner.Malicious || scans != 6 {
		t.Errorf("the first: %+v, %v, %d scans", r, err, scans)
	}
	if r, err := scanText(t, e, "malware"); err != nil || r.Verdict != scanner.Malicious || scans != 7 {
		t.Errorf("less than a minute later: %+v, %v, %d scans", r, err, scans)
	}
	e.checked = time.Now().Add(-time.Hour)
	if r, err := scanText(t, e, "a text"); err != nil || r.Verdict != scanner.Clean || scans != 8 {
		t.Errorf("not for a clean file: %+v, %v, %d scans", r, err, scans)
	}
	broken = true
	if r, err := scanText(t, e, "a text"); kind(err) != "give back" || r.Verdict != "" || !strings.Contains(err.Error(), "A name") {
		t.Errorf("a scanner that calls everything malware: %+v, %v", r, err)
	}
}

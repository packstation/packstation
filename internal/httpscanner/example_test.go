package httpscanner

import (
	"archive/zip"
	"bufio"
	"bytes"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers/gorillamux"

	"github.com/packstation/packstation/internal/scanner"
)

// The ZIP files of the test have to be what they say, or a scanner is right to complain about them.
func TestTheFiles(t *testing.T) {
	for _, compressed := range []bool{true, false} {
		data, err := inZip(testVirus(), compressed)
		if err != nil {
			t.Fatal(err)
		}
		if found := bytes.Contains(data, testVirus()); found == compressed {
			t.Errorf("compressed %v: the test file is there as it is: %v", compressed, found)
		}
		if got := unzip(t, data); !bytes.Equal(got, testVirus()) {
			t.Errorf("compressed %v: it has %q", compressed, got)
		}
	}
	data, err := encrypted()
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) != 1 || z.File[0].Flags&1 == 0 {
		t.Errorf("the encrypted file: %v", err)
	}
}

func unzip(t *testing.T, data []byte) []byte {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := z.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // it was only read
	content, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// example starts the scanner in testdata and returns its address.
func example(t *testing.T) string {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skip("no python3 here")
	}
	cmd := exec.CommandContext(t.Context(), python, "testdata/scanner.py") //nolint:gosec // our own file
	cmd.Env = append(os.Environ(), "HOST=127.0.0.1", "PORT=0")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	port := regexp.MustCompile(`not a scanner.* Port (\d+)\n$`).FindStringSubmatch(line)
	if port == nil {
		t.Fatalf("it says %q, %v", line, err)
	}
	return "http://127.0.0.1:" + port[1]
}

func TestExample(t *testing.T) {
	address := example(t)
	e := engine(t, address)
	if v, err := e.Version(t.Context()); err != nil || v.Engine != "example" || !v.SignatureTime.IsZero() {
		t.Errorf("%+v, %v", v, err)
	}
	if tested, err := e.Test(t.Context()); err != nil || tested != (scanner.Tested{Malware: true}) {
		t.Errorf("%+v, %v", tested, err)
	}

	doc, err := openapi3.NewLoader().LoadFromFile("../../api/scanner.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc.Servers = nil
	router, err := gorillamux.NewRouter(doc)
	if err != nil {
		t.Fatal(err)
	}
	// check says whether a response is as in api/scanner.yaml.
	check := func(method, path, content string) (status int) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, address+path, strings.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close() //nolint:errcheck // it was only read
		route, params, err := router.FindRoute(req)
		if err != nil {
			t.Fatal(err)
		}
		if err := openapi3filter.ValidateResponse(t.Context(), &openapi3filter.ResponseValidationInput{
			RequestValidationInput: &openapi3filter.RequestValidationInput{Request: req, PathParams: params, Route: route},
			Status:                 res.StatusCode, Header: res.Header, Body: res.Body,
		}); err != nil {
			t.Errorf("%s with %.20q: %v", path, content, err)
		}
		return res.StatusCode
	}
	check(http.MethodGet, "/v1/version", "")

	virus := string(testVirus())
	locked, err := encrypted()
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct{ content, want string }{
		"empty":                      {"", scanner.Clean},
		"a text":                     {"hello\n", scanner.Clean},
		"EICAR":                      {virus, scanner.Malicious},
		"EICAR between two parts":    {strings.Repeat("a", 1<<20-30) + virus, scanner.Malicious},
		"encrypted":                  {string(locked), scanner.Unknown},
		"a ZIP between two parts":    {strings.Repeat("a", 1<<20-2) + string(locked), scanner.Unknown},
		"gzip":                       {"\x1f\x8b\x08\x00", scanner.Unknown},
		"the same, but not at first": {"a\x1f\x8b\x08\x00", scanner.Clean},
	} {
		r, err := e.Scan(t.Context(), strings.NewReader(tt.content), int64(len(tt.content)))
		if err != nil || r.Verdict != tt.want {
			t.Errorf("%s: %+v, %v, want %s", name, r, err, tt.want)
		}
		if tt.content != "" { // the client of Go would leave the length out
			if status := check(http.MethodPost, "/v1/scan", tt.content); status != http.StatusOK {
				t.Errorf("%s: status %d", name, status)
			}
		}
	}
}

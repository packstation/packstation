// Package e2e tests the container image together with everything that it needs. Run it with make e2e.
package e2e

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// scanTime includes the start of ClamAV and the test of its settings.
const scanTime = 3 * time.Minute

type api struct{ url, token string }

func connect(t *testing.T) api {
	t.Helper()
	a := api{os.Getenv("PACKSTATION_E2E_URL"), os.Getenv("PACKSTATION_E2E_TOKEN")}
	if a.url == "" {
		t.Skip("PACKSTATION_E2E_URL is not set")
	}
	return a
}

func (a api) call(t *testing.T, method, path, kind string, body []byte) map[string]any {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, a.url+"/api/v1"+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+a.token)
	r.Header.Set("Content-Type", kind)
	answer, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close() //nolint:errcheck // it was only read
	content, err := io.ReadAll(answer.Body)
	if err != nil || answer.StatusCode/100 != 2 {
		t.Fatalf("%s %s: %s, %s, %v", method, path, answer.Status, content, err)
	}
	var out map[string]any
	if err := json.Unmarshal(content, &out); err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return out
}

// zipped returns a ZIP file with one file. With the flag 1, it says that this is encrypted.
func zipped(t *testing.T, flags uint16, content string) string {
	t.Helper()
	var b strings.Builder
	z := zip.NewWriter(&b)
	w, err := z.CreateHeader(&zip.FileHeader{Name: "entry", Flags: flags})
	if err == nil {
		_, err = io.WriteString(w, content)
	}
	if err = errors.Join(err, z.Close()); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestScan(t *testing.T) {
	a := connect(t)
	// The EICAR test file, in two parts so that virus scanners leave this file alone.
	virus := `X5O!P%@AP[4\PZX54(P^)7CC)7}$` + `EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`
	for name, tt := range map[string]struct {
		content, state, verdict, finding, gap string
	}{
		"clean": {"nothing to see here", "PENDING_RELEASE", "CLEAN", "", ""},
		"large": {strings.Repeat("nothing to see here\n", 1<<20), "PENDING_RELEASE", "CLEAN", "", ""},
		"virus": {virus, "REJECTED", "MALICIOUS", "Eicar-Test-Signature", ""},
		// The settings and the rules for ClamAV reach it, so that it reports what it cannot read.
		"virus in a ZIP file": {zipped(t, 0, virus), "REJECTED", "MALICIOUS", "Eicar-Test-Signature", ""},
		"encrypted":           {zipped(t, 1, "nothing to see here"), "REJECTED", "UNKNOWN", "", "Heuristics.Encrypted.Zip"},
		"cannot be opened":    {"\x28\xb5\x2f\xfd nothing to see here", "REJECTED", "UNKNOWN", "", "NotScanned.Zstd"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id, _ := a.call(t, http.MethodPost, "/submissions", "application/json", []byte(`{"filename": "`+name+`.txt"}`))["id"].(string)
			a.call(t, http.MethodPut, "/submissions/"+id+"/content", "application/octet-stream", []byte(tt.content))
			s := map[string]any{}
			for end := time.Now().Add(scanTime); s["state"] != tt.state; time.Sleep(500 * time.Millisecond) {
				if s = a.call(t, http.MethodGet, "/submissions/"+id, "", nil); time.Now().After(end) {
					t.Fatalf("it is not %s: %v", tt.state, s)
				}
			}
			content, err := json.Marshal(a.call(t, http.MethodGet, "/submissions/"+id+"/inspections", "", nil))
			if err != nil {
				t.Fatal(err)
			}
			var list struct {
				Items []struct {
					Evidence struct {
						Verdict       string
						Findings      []struct{ Code string }
						Gaps          []string `json:"coverage_gaps"`
						EngineVersion string   `json:"engine_version"`
					}
				}
			}
			if err := json.Unmarshal(content, &list); err != nil || len(list.Items) != 1 {
				t.Fatalf("%s, %v", content, err)
			}
			i := list.Items[0].Evidence
			finding := ""
			if len(i.Findings) == 1 {
				finding = i.Findings[0].Code
			}
			if i.Verdict != tt.verdict || finding != tt.finding || i.EngineVersion == "" || (len(i.Gaps) > 0) != (tt.gap != "") || !strings.Contains(strings.Join(i.Gaps, " "), tt.gap) {
				t.Errorf("the scan says %s", content)
			}
		})
	}
}

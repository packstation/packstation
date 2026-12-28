// Package e2e tests the container image together with everything that it needs. Run it with make e2e.
package e2e

import (
	"bytes"
	"encoding/json"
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

func TestScan(t *testing.T) {
	a := connect(t)
	// The EICAR test file, in two parts so that virus scanners leave this file alone.
	virus := `X5O!P%@AP[4\PZX54(P^)7CC)7}$` + `EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`
	for name, tt := range map[string]struct {
		content, state, verdict, finding string
	}{
		"clean": {"nothing to see here", "PENDING_RELEASE", "CLEAN", ""},
		"large": {strings.Repeat("nothing to see here\n", 1<<20), "PENDING_RELEASE", "CLEAN", ""},
		"virus": {virus, "REJECTED", "MALICIOUS", "Eicar-Test-Signature"},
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
						EngineVersion string `json:"engine_version"`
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
			if i.Verdict != tt.verdict || finding != tt.finding || i.EngineVersion == "" {
				t.Errorf("the scan says %s", content)
			}
		})
	}
}

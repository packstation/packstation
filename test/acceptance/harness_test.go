// Package acceptance holds the rules Packstation must never break, tested through its public API only.
//
// A test skips while an operation it needs is not built. With PACKSTATION_ACCEPTANCE=all it fails instead.
// Change a test here only when the rule itself has changed.
package acceptance

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
)

const (
	apiAudience   = "packstation"
	adminGroup    = "acceptance-admins"
	clientID      = "acceptance-client"           // the application that asked for the tokens
	publicURL     = "https://packstation.example" // not where the instance runs: what depends on it must come from the configuration
	clientSecret  = "acceptance-secret"           // #nosec G101 -- only for the stand-in provider
	maxUpload     = 1 << 20
	maxOpen       = 20               // submissions of one user
	maxQuarantine = 4 * maxUpload    // bytes of one user
	patience      = 15 * time.Second // for work that runs in the background
)

// What the stand-in scanners report for a file that starts with this word. With two words and a slash, the first one is for
// acme and the second one for clamav.
const (
	verdictClean       = "CLEAN"
	verdictMalicious   = "MALICIOUS"
	verdictSuspicious  = "SUSPICIOUS"
	verdictUnknown     = "UNKNOWN"
	verdictUnsupported = "UNSUPPORTED"
	verdictNone        = "NONE"
)

var (
	baseURL  string
	idp      *provider
	contract *openapi3.T
	router   routers.Router
	admin    = person{sub: "admin", name: "Ada Admin", email: "ada@example.org", groups: []string{adminGroup}}
)

func TestMain(m *testing.M) { os.Exit(run(m)) }

func run(m *testing.M) int {
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "acceptance:", err)
		return 1
	}
	var err error
	if contract, err = openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml"); err != nil {
		return fail(err)
	}
	if router, err = gorillamux.NewRouter(contract); err != nil {
		return fail(err)
	}
	if idp, err = newProvider(); err != nil {
		return fail(err)
	}
	defer idp.server.Close()
	url, stop, err := launch(options{issuer: idp.server.URL, apiAudience: apiAudience, adminGroup: adminGroup, maxUpload: maxUpload, maxOpen: maxOpen, maxQuarantine: maxQuarantine, publicURL: publicURL, clientID: clientID, clientSecret: clientSecret})
	if err != nil {
		return fail(err)
	}
	defer stop()
	baseURL = url
	return m.Run()
}

type operation struct {
	id, method, path string // path has IDs that do not exist
	permissions      []string
	hasID, public    bool
	session          bool // only for a browser session, not for a token
}

var operations = sync.OnceValue(func() []operation {
	var ops []operation
	for path, item := range contract.Paths.Map() {
		for method, op := range item.Operations() {
			o := operation{id: op.OperationID, method: method, path: path, public: op.Security != nil && len(*op.Security) == 0}
			o.session = op.Security != nil && len(*op.Security) == 1 && len((*op.Security)[0]) == 1 && (*op.Security)[0]["session"] != nil
			if needs, _ := op.Extensions["x-permission"].(string); needs != "none" {
				o.permissions = strings.Split(needs, " or ")
			}
			for _, p := range slices.Concat(item.Parameters, op.Parameters) {
				if p.Value.In == "path" {
					o.hasID = true
					prefix, _, _ := strings.Cut(strings.TrimPrefix(p.Value.Schema.Value.Pattern, "^"), "[")
					o.path = strings.ReplaceAll(o.path, "{"+p.Value.Name+"}", prefix+"DoesNotExist")
				}
			}
			ops = append(ops, o)
		}
	}
	slices.SortFunc(ops, func(a, b operation) int { return strings.Compare(a.id, b.id) })
	return ops
})

var built sync.Map // operation ID to bool: the instance does not change during a run

// isBuilt tells an operation from a route that the instance does not have. Without a token, only the latter is missing.
func isBuilt(t *testing.T, o operation) bool {
	t.Helper()
	if known, ok := built.Load(o.id); ok {
		return known.(bool)
	}
	missing := func(token string) bool {
		r := send(t, token, o.method, o.path, nil)
		return r.status == http.StatusNotFound || r.status == http.StatusMethodNotAllowed
	}
	// Another operation can take the path for an ID. Then there is an answer, but nothing with this ID.
	is := !missing("") && (o.hasID || o.session || !missing(admin.token()))
	built.Store(o.id, is)
	return is
}

func notBuilt(t *testing.T, id string) {
	t.Helper()
	if os.Getenv("PACKSTATION_ACCEPTANCE") == "all" {
		t.Fatalf("%s is not built", id)
	}
	t.Skipf("%s is not built yet", id)
}

// client shows redirects instead of following them.
var client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type reply struct {
	status int
	header http.Header
	body   []byte
}

// send makes one request. body is nil, []byte for file content, string for YAML, or anything else for JSON.
func send(t *testing.T, token, method, path string, body any, headers ...string) reply {
	t.Helper()
	var in io.Reader
	contentType := ""
	switch b := body.(type) {
	case nil:
	case []byte:
		in, contentType = bytes.NewReader(b), "application/octet-stream"
	case string:
		in, contentType = strings.NewReader(b), "application/yaml"
	default:
		data, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		in, contentType = bytes.NewReader(data), "application/json"
	}
	// Not t.Context(): it has ended when a cleanup runs.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, in)
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for pair := range slices.Chunk(headers, 2) {
		req.Header.Set(pair[0], pair[1])
	}
	req.Host = req.Header.Get("Host") // empty: the address of the instance
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return reply{res.StatusCode, res.Header, data}
}

// call is send as a person, with a check that the answer is one the contract describes. It skips the test while the
// operation is not built.
func call(t *testing.T, p person, method, path string, body any, headers ...string) reply {
	t.Helper()
	if route, _, err := router.FindRoute(httptest.NewRequestWithContext(t.Context(), method, path, nil)); err == nil {
		for _, op := range operations() {
			if op.id == route.Operation.OperationID && !isBuilt(t, op) {
				notBuilt(t, op.id)
			}
		}
	}
	r := send(t, p.token(), method, path, body, headers...)
	r.checkContract(t, method, path)
	return r
}

func (r reply) checkContract(t *testing.T, method, path string) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, nil)
	route, params, err := router.FindRoute(req)
	if err != nil {
		return // not in the contract, so there is nothing to compare with
	}
	in := &openapi3filter.ResponseValidationInput{
		RequestValidationInput: &openapi3filter.RequestValidationInput{Request: req, PathParams: params, Route: route},
		Status:                 r.status, Header: r.header,
		Options: &openapi3filter.Options{IncludeResponseStatus: true},
	}
	in.SetBodyBytes(bytes.Clone(r.body))
	if err := openapi3filter.ValidateResponse(t.Context(), in); err != nil {
		t.Errorf("%s %s answered %d, not as the contract says: %v", method, path, r.status, err)
	}
}

// at returns the value at a path such as "evaluation.id", or nil.
func (r reply) at(path string) any {
	var v any
	if json.Unmarshal(r.body, &v) != nil {
		return nil
	}
	for key := range strings.SplitSeq(path, ".") {
		m, _ := v.(map[string]any)
		v = m[key]
	}
	return v
}

func (r reply) str(path string) string { s, _ := r.at(path).(string); return s }

func (r reply) items() []any { l, _ := r.at("items").([]any); return l }

// want ends the test unless the answer has this status and, if given, this error code.
func (r reply) want(t *testing.T, status int, code ...string) reply {
	t.Helper()
	if r.status != status || len(code) > 0 && r.str("code") != code[0] {
		t.Fatalf("got %d %.300s, want %d %v", r.status, r.body, status, code)
	}
	return r
}

type person struct {
	sub, name, email string
	groups           []string
}

func (p person) token() string { return idp.token(p.claims()) }

func (p person) claims() map[string]any {
	return map[string]any{
		"iss": idp.server.URL, "aud": apiAudience, "sub": p.sub, "name": p.name, "email": p.email, "groups": p.groups,
		"azp": clientID, "client_id": clientID, // providers differ in which one they use
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	}
}

func unique(prefix string) string { return prefix + "-" + strings.ToLower(rand.Text()[:10]) }

// newPerson returns someone who holds the roles through a group of their own for each role.
func newPerson(t *testing.T, roles ...string) person {
	t.Helper()
	sub := unique("person")
	p := person{sub: sub, name: "Name of " + sub, email: sub + "@example.org"}
	for _, role := range roles {
		group := unique(role)
		call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": role, "group": group}).want(t, http.StatusCreated)
		p.groups = append(p.groups, group)
	}
	return p
}

var customRoles = map[string]string{} // by permissions: there can only be 100, so the tests share them

// customRole returns a role with these permissions.
func customRole(t *testing.T, permissions ...string) string {
	t.Helper()
	key := strings.Join(permissions, " ")
	if customRoles[key] == "" {
		customRoles[key] = call(t, admin, "POST", "/api/v1/roles", map[string]any{"name": unique("role"), "permissions": permissions}).want(t, http.StatusCreated).str("id")
	}
	return customRoles[key]
}

// ownReleaser returns a role that allows what a releaser may do, also with own uploads. No default role allows that.
func ownReleaser(t *testing.T) string {
	t.Helper()
	return customRole(t, append(slices.Clone(roles["releaser"]), "submissions:release-own")...)
}

func (p person) id(t *testing.T) string {
	t.Helper()
	return call(t, p, "GET", "/api/v1/me", nil).want(t, http.StatusOK).str("id")
}

func content(verdict string) []byte { return []byte(verdict + " " + rand.Text()) }

// create registers a file without its bytes.
func create(t *testing.T, by person, filename string) string {
	t.Helper()
	return call(t, by, "POST", "/api/v1/submissions", map[string]any{"filename": filename}).want(t, http.StatusCreated).str("id")
}

// ask is upload with a requested audience, for policies that decide by it.
func ask(t *testing.T, by person, to map[string]any, data []byte) string {
	t.Helper()
	introduce(t, to)
	body := map[string]any{"filename": "report.pdf", "requested_audience": to}
	id := call(t, by, "POST", "/api/v1/submissions", body).want(t, http.StatusCreated).str("id")
	call(t, by, "PUT", "/api/v1/submissions/"+id+"/content", data).want(t, http.StatusOK)
	return id
}

// upload brings a file into quarantine.
func upload(t *testing.T, by person, data []byte) string {
	t.Helper()
	id := create(t, by, "report.pdf")
	call(t, by, "PUT", "/api/v1/submissions/"+id+"/content", data).want(t, http.StatusOK)
	return id
}

// eventually repeats a check until it holds.
func eventually(t *testing.T, what string, check func() bool) {
	t.Helper()
	for end := time.Now().Add(patience); !check(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within %s: %s", patience, what)
		}
	}
}

// reach waits until a submission is in the state and returns it.
func reach(t *testing.T, as person, id, state string) reply {
	t.Helper()
	if !slices.Contains([]string{"RECEIVING", "QUARANTINED", "CANCELLED"}, state) {
		need(t, "listInspections") // a scan has to end first
	}
	var r reply
	eventually(t, id+" is "+state, func() bool {
		r = call(t, as, "GET", "/api/v1/submissions/"+id, nil).want(t, http.StatusOK)
		return r.str("state") == state
	})
	return r
}

// member returns someone in the group.
func member(group string) person {
	sub := unique("member")
	return person{sub: sub, name: "Name of " + sub, groups: []string{group}}
}

// introduce signs in a member of each group: a release can only name groups that Packstation has seen.
func introduce(t *testing.T, to map[string]any) {
	t.Helper()
	groups, _ := to["groups"].([]string)
	for _, group := range groups {
		call(t, member(group), "GET", "/api/v1/me", nil).want(t, http.StatusOK)
	}
}

func audience(groups ...string) map[string]any { return map[string]any{"groups": groups} }

// release asks for the release of a submission, naming the evaluation that is current now. It gives a reason, because a new
// installation wants one for every approval. With the reason nil, it gives none.
func release(t *testing.T, by person, id string, to map[string]any, more ...any) reply {
	t.Helper()
	evaluation := call(t, by, "GET", "/api/v1/submissions/"+id, nil).want(t, http.StatusOK).str("evaluation.id")
	if evaluation == "" {
		evaluation = "evl_DoesNotExist"
	}
	introduce(t, to)
	body := map[string]any{"evaluation_id": evaluation, "audience": to, "reason": "Asked for by the team"}
	for pair := range slices.Chunk(more, 2) {
		if body[pair[0].(string)] = pair[1]; pair[1] == nil {
			delete(body, pair[0].(string))
		}
	}
	return call(t, by, "POST", "/api/v1/submissions/"+id+"/release", body)
}

// released uploads a clean file, releases it and returns the release ID.
func released(t *testing.T, uploader, releaser person, data []byte, to map[string]any, more ...any) string {
	t.Helper()
	id := upload(t, uploader, data)
	reach(t, releaser, id, "PENDING_RELEASE")
	release(t, releaser, id, to, more...).want(t, http.StatusAccepted)
	return reach(t, releaser, id, "RELEASED").str("release_id")
}

func download(t *testing.T, as person, id string) reply {
	t.Helper()
	return call(t, as, "GET", "/api/v1/releases/"+id+"/content", nil)
}

// setPolicy puts a policy in force for this test and restores the earlier one afterwards.
func setPolicy(t *testing.T, document string) {
	t.Helper()
	before := call(t, admin, "GET", "/api/v1/policy", nil).want(t, http.StatusOK)
	call(t, admin, "PUT", "/api/v1/policy?replaces="+before.str("version"), document).want(t, http.StatusOK)
	t.Cleanup(func() {
		now := send(t, admin.token(), "GET", "/api/v1/policy", nil) // a test can change the policy more than once
		r := send(t, admin.token(), "PUT", "/api/v1/policy?replaces="+now.str("version"), before.str("document"))
		if r.status != http.StatusOK {
			t.Errorf("restore the policy: %d %s", r.status, r.body)
		}
	})
}

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"golang.org/x/text/unicode/norm"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/local"
	"github.com/packstation/packstation/internal/signin"
)

const (
	maxTyped      = 255 // characters of a username or password at the sign-in
	maxCode       = 16
	maxSetupCode  = 64
	maxPublicBody = 8 << 10 // whoever sends it is not known yet, and all fields fit in

	// where a password belongs to
	localSource     = "local"
	directorySource = "default"
)

func localOff() error {
	return &problem{status: http.StatusNotFound, code: "not_found", message: "Local users are turned off."}
}

func (a *api) signInMethods(w http.ResponseWriter, r *http.Request) error {
	if err := checkQuery(r, nil); err != nil {
		return err
	}
	type provider struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	providers := []provider{}
	if a.Browsers != nil {
		for _, p := range a.Browsers.Providers {
			providers = append(providers, provider{p.id(), p.Name})
		}
	}
	type directory struct {
		provider
		Available bool `json:"available"`
	}
	directories := []directory{}
	if a.DirectoryUsers != nil {
		directories = append(directories, directory{provider{directorySource, a.DirectoryName}, a.DirectoryUsers() != nil})
	}
	write(w, http.StatusOK, map[string]any{"providers": providers, "directories": directories, "local": a.Local != nil})
	return nil
}

type typedField struct {
	name, value string
	longest     int
}

// typed returns the fields that are empty or too long. Some keyboards send an accent as a character of its own, so they
// are counted in the same form as in a new password.
func typed(fields ...typedField) (wrong []field) {
	for _, f := range fields {
		if n := utf8.RuneCountInString(norm.NFC.String(f.value)); n < 1 || n > f.longest {
			wrong = append(wrong, field{f.name, fmt.Sprintf("Use 1 to %d characters.", f.longest)})
		}
	}
	return wrong
}

// typedSignIn is what somebody has typed to sign in.
type typedSignIn struct {
	Source   *string `json:"source"`
	Username string  `json:"username"`
	Password string  `json:"password"`
	Code     string  `json:"code"`
}

// signInPassword signs somebody in with a password. Nothing of what was typed may get into the log: it can be a password in the
// wrong field. The request names the source, and a password is never tried at another one.
func (a *api) signInPassword(w http.ResponseWriter, r *http.Request) error {
	if a.Local == nil && a.DirectoryUsers == nil { // before the body is read
		return localOff()
	}
	var in typedSignIn
	if _, err := decodeUpTo(maxPublicBody, w, r, &in); err != nil {
		return err
	}
	fields := []typedField{{"username", in.Username, maxTyped}, {"password", in.Password, maxTyped}}
	switch source := in.Source; {
	case source == nil || *source == localSource:
		if a.Local == nil {
			return localOff()
		}
		if wrong := typed(append(fields, typedField{"code", in.Code, maxCode})...); wrong != nil {
			return invalid(wrong...)
		}
		return a.signInLocal(w, r, in)
	case *source != directorySource:
		return invalid(field{"source", "Use local or default."})
	case a.DirectoryUsers == nil:
		return noDirectory()
	case in.Code != "":
		return invalid(field{"code", "Only local users have a code."})
	}
	if wrong := typed(fields...); wrong != nil {
		return invalid(wrong...)
	}
	return a.signInDirectory(w, r, in)
}

// directoryUsers returns the sign-in for the LDAP directory.
func (a *api) directoryUsers(source audit.Source) (*signin.Users, error) {
	if a.DirectoryUsers == nil {
		return nil, noDirectory()
	}
	users := a.DirectoryUsers()
	if users == nil {
		a.Log.Error("the directory cannot be used, because it has not answered yet", "correlation_id", source.CorrelationID)
		return nil, unavailable()
	}
	return users, nil
}

func noDirectory() error {
	return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no LDAP directory."}
}

// signInDirectory signs a user of the LDAP directory in.
func (a *api) signInDirectory(w http.ResponseWriter, r *http.Request, in typedSignIn) error {
	source := audit.Source{CorrelationID: correlationID(r), IP: clientIP(r, a.Proxies)}
	users, err := a.directoryUsers(source)
	if err != nil {
		return err
	}
	got, err := users.SignIn(r.Context(), signin.Attempt{Username: in.Username, Password: in.Password, Known: cookieValue(r, knownInDirectory), Session: sessionID(r)}, source)
	var no *signin.RefusedError
	var wait *signin.WaitError
	switch {
	case errors.As(err, &no):
		more := []any{"source", "directory"}
		if no.UserID != "" {
			more = append(more, "user_id", no.UserID)
		}
		if no.Cause != nil {
			a.Log.Error("a password was not checked by the directory", append(more, "reason", no.Reason, "error", no.Cause, "correlation_id", source.CorrelationID)...)
		} else {
			a.refusedSignIn(source, no.Reason, more...)
		}
		if no.Wait > 0 {
			return tooManyAttempts(w, no.Wait)
		}
		return signInFailed()
	case errors.As(err, &wait):
		a.refusedSignIn(source, wait.Error())
		return tooManyAttempts(w, wait.Wait)
	case errors.Is(err, signin.ErrUnavailable):
		a.Log.Error("sign-in with the directory failed", "error", err, "correlation_id", source.CorrelationID)
		return unavailable()
	case err != nil:
		return err
	}
	http.SetCookie(w, cookie(sessionCookie, got.ID, a.Browsers.Sessions.Max))
	http.SetCookie(w, cookie(knownInDirectory, got.Known, knownTime))
	a.writeSession(w, http.StatusCreated, got.Session)
	return nil
}

func tooManyAttempts(w http.ResponseWriter, wait time.Duration) error {
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	return &problem{status: http.StatusTooManyRequests, code: "too_many_attempts", message: "There were too many attempts. Wait before you try again."}
}

func (a *api) signInLocal(w http.ResponseWriter, r *http.Request, in typedSignIn) error {
	source := audit.Source{CorrelationID: correlationID(r), IP: clientIP(r, a.Proxies)}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout) // who hangs up must not get around the record of a failure
	defer cancel()
	id, s, err := a.Local.SignIn(ctx, local.Attempt{Username: in.Username, Password: in.Password, Code: in.Code, Known: cookieValue(r, knownCookie), Session: sessionID(r)}, source)
	if no := (*local.RefusedError)(nil); errors.As(err, &no) {
		switch {
		case no.Broken:
			a.Log.Error("sign-in failed", "error", no, "user_id", no.UserID, "correlation_id", source.CorrelationID)
		case no.UserID == "":
			a.refusedSignIn(source, no.Reason)
		default:
			a.refusedSignIn(source, no.Reason, "user_id", no.UserID)
		}
		return signInFailed()
	}
	if err != nil {
		return a.localProblem(w, source, err)
	}
	http.SetCookie(w, cookie(sessionCookie, id, a.Browsers.Sessions.Max))
	http.SetCookie(w, cookie(knownCookie, a.Local.Known(in.Username), knownTime))
	a.writeSession(w, http.StatusCreated, s)
	return nil
}

func (a *api) localProblem(w http.ResponseWriter, source audit.Source, err error) error {
	if wait := (*local.WaitError)(nil); errors.As(err, &wait) {
		a.refusedSignIn(source, wait.Error())
		return tooManyAttempts(w, wait.Wait)
	}
	if no := (*local.InvalidError)(nil); errors.As(err, &no) {
		return invalid(field{no.Field, no.Message})
	}
	switch {
	case errors.Is(err, local.ErrBusy):
		a.Log.Warn("sign-in failed", "error", err, "correlation_id", source.CorrelationID)
		return unavailable()
	case errors.Is(err, local.ErrSetupCode):
		a.refusedSignIn(source, err.Error())
		return &problem{status: http.StatusBadRequest, code: "sign_in_failed", message: "This setup code is not valid. Check it, or ask an admin for a new one."}
	}
	return err
}

func (a *api) startSetup(w http.ResponseWriter, r *http.Request) error {
	if a.Local == nil {
		return localOff()
	}
	var in struct {
		SetupCode string `json:"setup_code"`
	}
	if _, err := decodeUpTo(maxPublicBody, w, r, &in); err != nil {
		return err
	}
	if wrong := typed(typedField{"setup_code", in.SetupCode, maxSetupCode}); wrong != nil {
		return invalid(wrong...)
	}
	setup, err := a.Local.StartSetup(r.Context(), in.SetupCode)
	if err != nil {
		return a.localProblem(w, audit.Source{CorrelationID: correlationID(r), IP: clientIP(r, a.Proxies)}, err)
	}
	write(w, http.StatusOK, setup)
	return nil
}

func (a *api) finishSetup(w http.ResponseWriter, r *http.Request) error {
	if a.Local == nil {
		return localOff()
	}
	var in struct {
		SetupCode string `json:"setup_code"`
		Password  string `json:"password"`
		Code      string `json:"code"`
	}
	if _, err := decodeUpTo(maxPublicBody, w, r, &in); err != nil {
		return err
	}
	if wrong := typed(typedField{"setup_code", in.SetupCode, maxSetupCode}, typedField{"code", in.Code, maxCode}); wrong != nil {
		return invalid(wrong...)
	}
	source := audit.Source{CorrelationID: correlationID(r), IP: clientIP(r, a.Proxies)}
	username, err := a.Local.FinishSetup(r.Context(), in.SetupCode, in.Password, in.Code, source)
	if err != nil {
		return a.localProblem(w, source, err)
	}
	http.SetCookie(w, cookie(knownCookie, a.Local.Known(username), knownTime))
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *api) listLocalUsers(w http.ResponseWriter, r *http.Request, _ caller) error {
	limit, after, err := paging[access.LocalUser](r)
	if err != nil {
		return err
	}
	users, err := access.ListLocalUsers(r.Context(), a.DB, after, limit+1)
	if err != nil {
		return err
	}
	writePage(w, users, limit, func(last access.LocalUser) access.LocalUser {
		return access.LocalUser{ID: last.ID, CreatedAt: last.CreatedAt}
	})
	return nil
}

func (a *api) readLocalUser(w http.ResponseWriter, r *http.Request, _ caller) error {
	user, err := access.ReadLocalUser(r.Context(), a.DB, r.PathValue("id"))
	if err != nil {
		return localUserProblem(err)
	}
	write(w, http.StatusOK, user)
	return nil
}

func checkName(s string) []field {
	if !visible(s, auth.MaxLength) {
		return []field{{"name", "Use 1 to 255 visible characters, without spaces at the start or end."}}
	}
	return nil
}

func checkEmail(s string) []field {
	if at := strings.LastIndexByte(s, '@'); !visible(s, auth.MaxLength) || at < 1 || at == len(s)-1 {
		return []field{{"email", "This is not an email address."}}
	}
	return nil
}

// noKey refuses an Idempotency-Key where the answer contains a secret.
func noKey(r *http.Request, secret string) error {
	if len(r.Header.Values("Idempotency-Key")) > 0 {
		return badRequest("This request does not take an Idempotency-Key, because the " + secret + " would have to be stored to send it again.")
	}
	return nil
}

func (a *api) createLocalUser(w http.ResponseWriter, r *http.Request, c caller) error {
	if a.Local == nil {
		return localOff()
	}
	if err := noKey(r, "setup code"); err != nil {
		return err
	}
	var in struct {
		Username   string  `json:"username"`
		Name       string  `json:"name"`
		Email      *string `json:"email"`
		SamePerson *string `json:"same_person"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	n := access.NewLocalUser{Username: in.Username, Name: in.Name}
	var wrong []field
	if !access.ValidUsername(in.Username) {
		wrong = append(wrong, field{"username", "Use 1 to 64 characters from a-z, 0-9, dot, underscore and hyphen, and start with a letter or digit."})
	}
	wrong = append(wrong, checkName(in.Name)...)
	if in.Email != nil {
		n.Email = *in.Email
		wrong = append(wrong, checkEmail(n.Email)...)
	}
	if in.SamePerson != nil {
		if n.SamePerson = *in.SamePerson; n.SamePerson == "" {
			wrong = append(wrong, field{"same_person", "There is no such user."})
		}
	}
	if len(wrong) > 0 {
		return invalid(wrong...)
	}
	var created struct {
		access.LocalUser
		SetupCode string `json:"setup_code"`
	}
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		created.LocalUser, created.SetupCode, err = access.AddLocalUser(r.Context(), tx, n, c.source)
		return err
	})
	if err != nil {
		return localUserProblem(err)
	}
	write(w, http.StatusCreated, created)
	return nil
}

// orNone reads a field that can be a text or null. It returns nil if the field is not there, and an empty text for null.
func orNone(name string, raw json.RawMessage) (*string, []field) {
	if raw == nil {
		return nil, nil
	}
	var value *string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, []field{{name, "This has the wrong type."}}
	}
	if value == nil {
		return new(string), nil
	}
	if *value == "" {
		return nil, []field{{name, "Use null for none."}}
	}
	return value, nil
}

func (a *api) updateLocalUser(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		Name       *string         `json:"name"`
		Email      json.RawMessage `json:"email"`
		SamePerson json.RawMessage `json:"same_person"`
		Blocked    *bool           `json:"blocked"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	change := access.LocalUserChange{Name: in.Name, Blocked: in.Blocked}
	var wrong, problem []field
	if in.Name != nil {
		wrong = append(wrong, checkName(*in.Name)...)
	}
	change.Email, problem = orNone("email", in.Email)
	if wrong = append(wrong, problem...); change.Email != nil && *change.Email != "" {
		wrong = append(wrong, checkEmail(*change.Email)...)
	}
	change.SamePerson, problem = orNone("same_person", in.SamePerson)
	if wrong = append(wrong, problem...); len(wrong) > 0 {
		return invalid(wrong...)
	}
	if change == (access.LocalUserChange{}) {
		return invalid(field{"name", "Change at least one of name, email, same_person and blocked."})
	}
	var user access.LocalUser
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		user, err = access.ChangeLocalUser(r.Context(), tx, r.PathValue("id"), change, c.source)
		return err
	})
	if err != nil {
		return localUserProblem(err)
	}
	write(w, http.StatusOK, user)
	return nil
}

func (a *api) createSetupCode(w http.ResponseWriter, r *http.Request, c caller) error {
	if a.Local == nil {
		return localOff()
	}
	if err := noKey(r, "setup code"); err != nil {
		return err
	}
	var created struct {
		SetupCode string     `json:"setup_code"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		var user access.LocalUser
		user, created.SetupCode, err = access.NewSetupCode(r.Context(), tx, r.PathValue("id"), c.source)
		created.ExpiresAt = user.SetupEnds
		return err
	})
	if err != nil {
		return localUserProblem(err)
	}
	write(w, http.StatusCreated, created)
	return nil
}

func localUserProblem(err error) error {
	switch {
	case errors.Is(err, access.ErrNoLocalUser):
		return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such local user."}
	case errors.Is(err, access.ErrUsernameTaken):
		return &problem{status: http.StatusConflict, code: "already_exists", message: "This username is taken, or was used before."}
	case errors.Is(err, access.ErrHostBlock):
		return hostBlock()
	case errors.Is(err, access.ErrOwnBlock):
		return invalid(field{"email", "This address belongs to a blocked account, so it would block your own."})
	case errors.Is(err, access.ErrUnknownUser):
		return invalid(field{"same_person", "There is no such user. A user must have used Packstation once."})
	case errors.Is(err, access.ErrNotOfProvider):
		return invalid(field{"same_person", "Choose a user of the identity provider."})
	}
	return err
}

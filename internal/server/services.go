package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/legible"
	"github.com/packstation/packstation/internal/network"
)

const (
	tokenDays    = 90
	maxTokenDays = 365
	maxNetworks  = 50
)

func (a *api) listServices(w http.ResponseWriter, r *http.Request, _ caller) error {
	limit, after, err := paging[access.ServiceAccount](r)
	if err != nil {
		return err
	}
	accounts, err := access.ListServices(r.Context(), a.DB, r.URL.Query().Get("responsible_user"), after, limit+1)
	if err != nil {
		return err
	}
	writePage(w, accounts, limit, func(last access.ServiceAccount) access.ServiceAccount {
		return access.ServiceAccount{ID: last.ID, CreatedAt: last.CreatedAt}
	})
	return nil
}

func (a *api) readService(w http.ResponseWriter, r *http.Request, _ caller) error {
	account, err := access.ReadService(r.Context(), a.DB, r.PathValue("id"))
	if err != nil {
		return serviceProblem(err)
	}
	write(w, http.StatusOK, account)
	return nil
}

// responsible is who is responsible for a service account, as a request names them.
type responsible struct {
	Groups []string `json:"groups"`
	Users  []string `json:"users"`
}

func (s *responsible) check() (access.Limit, []field) {
	var wrong []field
	if len(s.Groups) > access.MaxResponsible {
		wrong = append(wrong, field{"responsible.groups", fmt.Sprintf("Name at most %d.", access.MaxResponsible)})
	}
	if len(s.Users) > access.MaxResponsible {
		wrong = append(wrong, field{"responsible.users", fmt.Sprintf("Name at most %d.", access.MaxResponsible)})
	}
	for i, g := range s.Groups {
		if g == "" || utf8.RuneCountInString(g) > auth.MaxLength {
			wrong = append(wrong, field{fmt.Sprintf("responsible.groups[%d]", i), "A group name has 1 to 255 characters."})
		}
	}
	return access.Limit{Groups: s.Groups, Users: s.Users}, wrong
}

// visible reports whether a text for people has 1 to longest characters, all of them visible.
func visible(s string, longest int) bool {
	n := utf8.RuneCountInString(s)
	return n >= 1 && n <= longest && strings.TrimSpace(s) == s && legible.All(s)
}

func checkDescription(s *string) (string, []field) {
	if s == nil {
		return "", nil
	}
	if !visible(*s, auth.MaxLength) {
		return "", []field{{"description", "Use 1 to 255 visible characters, without spaces at the start or end."}}
	}
	return *s, nil
}

func (a *api) createService(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		Name        string       `json:"name"`
		Description *string      `json:"description"`
		Responsible *responsible `json:"responsible"`
	}
	body, err := decode(w, r, &in)
	if err != nil {
		return err
	}
	var wrong []field
	if !access.ValidServiceName(in.Name) {
		wrong = append(wrong, field{"name", "Use 1 to 64 characters from a-z, 0-9, dot, underscore and hyphen, and start with a letter or digit."})
	}
	description, problem := checkDescription(in.Description)
	wrong = append(wrong, problem...)
	var who access.Limit
	if in.Responsible != nil {
		who, problem = in.Responsible.check()
		wrong = append(wrong, problem...)
	}
	if len(who.Groups)+len(who.Users) == 0 {
		wrong = append(wrong, field{"responsible", "Name at least one group or user."})
	}
	if len(wrong) > 0 {
		return invalid(wrong...)
	}
	return a.once(w, r, c, body, http.StatusCreated, func(tx pgx.Tx) (any, error) {
		account, err := access.AddService(r.Context(), tx, in.Name, description, who, c.source)
		return account, serviceProblem(err)
	})
}

func (a *api) updateService(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		Description  json.RawMessage `json:"description"`
		Responsible  *responsible    `json:"responsible"`
		Disabled     *bool           `json:"disabled"`
		RevokeTokens bool            `json:"revoke_tokens"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	change := access.ServiceChange{Disabled: in.Disabled, RevokeTokens: in.RevokeTokens}
	var wrong []field
	if in.Description != nil {
		var value *string
		if err := json.Unmarshal(in.Description, &value); err != nil {
			return invalid(field{"description", "This has the wrong type."})
		}
		description, problem := checkDescription(value)
		change.Description, wrong = &description, problem
	}
	if in.Responsible != nil {
		who, problem := in.Responsible.check()
		change.Responsible, wrong = &who, append(wrong, problem...)
	}
	if len(wrong) > 0 {
		return invalid(wrong...)
	}
	if change == (access.ServiceChange{}) {
		return invalid(field{"description", "Change at least one of description, responsible and disabled, or set revoke_tokens to true."})
	}
	var account access.ServiceAccount
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		account, err = access.ChangeService(r.Context(), tx, r.PathValue("id"), change, c.source)
		return err
	})
	if err != nil {
		return serviceProblem(err)
	}
	write(w, http.StatusOK, account)
	return nil
}

func (a *api) readConfirmation(w http.ResponseWriter, r *http.Request, _ caller) error {
	var c access.Confirmation
	// One transaction, so that the version is that of what is shown.
	err := pgx.BeginTxFunc(r.Context(), a.DB, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		c, err = access.ReadConfirmation(r.Context(), tx, r.PathValue("id"))
		return err
	})
	if err != nil {
		return serviceProblem(err)
	}
	write(w, http.StatusOK, c)
	return nil
}

func (a *api) confirmService(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		Version string `json:"version"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	if in.Version == "" {
		return invalid(field{"version", "Send the version that the confirmation endpoint returned."})
	}
	var account access.ServiceAccount
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		account, err = access.Confirm(r.Context(), tx, r.PathValue("id"), in.Version, c.source)
		return err
	})
	if err != nil {
		return serviceProblem(err)
	}
	write(w, http.StatusOK, account)
	return nil
}

func (a *api) listTokens(w http.ResponseWriter, r *http.Request, _ caller) error {
	limit, after, err := paging[access.ServiceToken](r)
	if err != nil {
		return err
	}
	tokens, err := access.ListTokens(r.Context(), a.DB, r.PathValue("id"), after, limit+1)
	if err != nil {
		return serviceProblem(err)
	}
	writePage(w, tokens, limit, func(last access.ServiceToken) access.ServiceToken {
		return access.ServiceToken{ID: last.ID, CreatedAt: last.CreatedAt}
	})
	return nil
}

func (a *api) createToken(w http.ResponseWriter, r *http.Request, c caller) error {
	if err := noKey(r, "token"); err != nil {
		return err
	}
	var in struct {
		Name        string     `json:"name"`
		ExpiresAt   *time.Time `json:"expires_at"`
		Destination *string    `json:"destination"`
		Networks    *[]string  `json:"networks"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	now := time.Now()
	n := access.NewToken{Name: in.Name, ExpiresAt: now.AddDate(0, 0, tokenDays), Destination: access.Central}
	var wrong []field
	if !visible(in.Name, 64) {
		wrong = append(wrong, field{"name", "Use 1 to 64 visible characters, without spaces at the start or end."})
	}
	if in.ExpiresAt != nil {
		if no := checkEnd("expires_at", in.ExpiresAt); no != nil {
			wrong = append(wrong, no...)
		} else if in.ExpiresAt.After(now.AddDate(0, 0, maxTokenDays)) {
			wrong = append(wrong, field{"expires_at", fmt.Sprintf("A token is valid for at most %d days.", maxTokenDays)})
		}
		n.ExpiresAt = *in.ExpiresAt
	}
	if in.Destination != nil && *in.Destination != access.Central {
		wrong = append(wrong, field{"destination", noDestination})
	}
	if in.Networks != nil {
		var problem []field
		n.Networks, problem = readNetworks(*in.Networks)
		wrong = append(wrong, problem...)
	}
	if len(wrong) > 0 {
		return invalid(wrong...)
	}
	var created struct {
		access.ServiceToken
		Value string `json:"value"`
	}
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		created.ServiceToken, created.Value, err = access.AddToken(r.Context(), tx, r.PathValue("id"), n, c.source)
		return err
	})
	if err != nil {
		return serviceProblem(err)
	}
	write(w, http.StatusCreated, created)
	return nil
}

func readNetworks(names []string) (networks []netip.Prefix, wrong []field) {
	if len(names) < 1 || len(names) > maxNetworks {
		return nil, []field{{"networks", fmt.Sprintf("Name 1 to %d addresses or networks, or leave this out.", maxNetworks)}}
	}
	for i, name := range names {
		p, err := network.Parse(name)
		if err != nil {
			wrong = append(wrong, field{fmt.Sprintf("networks[%d]", i), "This is not an address or a network such as 10.0.0.0/8."})
		}
		networks = append(networks, p)
	}
	return networks, wrong
}

func (a *api) revokeToken(w http.ResponseWriter, r *http.Request, c caller) error {
	err := a.change(r, c, func(tx pgx.Tx) error {
		return access.RevokeToken(r.Context(), tx, r.PathValue("id"), r.PathValue("token"), c.source)
	})
	if err != nil {
		return serviceProblem(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func serviceProblem(err error) error {
	var previous *access.PreviousGroupsError
	name := "responsible"
	if who := (*access.LimitError)(nil); errors.As(err, &who) {
		name += "." + who.Field
	}
	switch {
	case errors.Is(err, access.ErrNoService):
		return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such service account."}
	case errors.Is(err, access.ErrOtherResponsible):
		return &problem{status: http.StatusConflict, code: "responsible_outdated", message: "The responsible users, groups or members have changed. Read them again before you confirm."}
	case errors.As(err, &previous):
		return &problem{status: http.StatusConflict, code: "previous_directory", message: "These groups belong to the previous directory: " + strings.Join(previous.Groups, ", ") + ". Replace or remove them before you confirm."}
	case errors.Is(err, access.ErrNoToken):
		return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such token."}
	case errors.Is(err, access.ErrServiceExists):
		return &problem{status: http.StatusConflict, code: "already_exists", message: "A service account with this name exists already."}
	case errors.Is(err, access.ErrTooManyTokens):
		return &problem{
			status: http.StatusConflict, code: "limit_reached", limit: &limit{"service_account_tokens", access.MaxTokens, access.MaxTokens},
			message: fmt.Sprintf("A service account can have %d valid tokens. Revoke one that is not used.", access.MaxTokens),
		}
	case errors.Is(err, access.ErrNobodyResponsible):
		return invalid(field{name, "Name at least one group or user."})
	case errors.Is(err, access.ErrServiceResponsible):
		return invalid(field{name, "A service account cannot be responsible for another one."})
	case errors.Is(err, access.ErrEveryoneResponsible):
		return invalid(field{name, "The group local:everyone cannot be responsible, because then no user could release the uploads."})
	case errors.Is(err, access.ErrUnknownUser):
		return invalid(field{name, "There is no such user. A user must have used Packstation once."})
	}
	return groupProblem(err, name)
}

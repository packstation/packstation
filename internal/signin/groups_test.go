package signin

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/directory"
)

func (p *place) add(name, displayName string) (g access.Group, runs int, err error) {
	p.Helper()
	err = p.AddGroup(p.Context(), name, displayName, operator, func(change func(pgx.Tx) (access.Group, error)) error {
		runs++
		return pgx.BeginFunc(p.Context(), p.db, func(tx pgx.Tx) (err error) { g, err = change(tx); return err })
	})
	return g, runs, err
}

func TestGroups(t *testing.T) {
	p := newPlace(t)
	p.dir.groups, p.dir.names = []string{"g1", "g2", "g3", "g4"}, map[string]string{"g1": "Lab one", "g2": "Lab two", "g3": "Lab three", "g4": " "}
	p.want("a sign-in with a group", "jane", right, "", "192.0.2.1", "ok") // g1
	if g, runs, err := p.add("ldap:g2", ""); err != nil || g.Name != "ldap:g2" || g.DisplayName == nil || *g.DisplayName != "Lab two" || runs != 1 {
		t.Errorf("added %+v, %d runs, %v", g, runs, err)
	}
	if g, _, err := p.add("ldap:g3", "Night shift"); err != nil || *g.DisplayName != "Night shift" {
		t.Errorf("added %+v, %v", g, err)
	}
	found, more, err := p.SearchGroups(t.Context(), "Lab")
	if got := fmt.Sprint(found, more, err); got != "[{ldap:g1 Lab one OU=Lab,DC=example false} {ldap:g2 Lab two OU=Lab,DC=example true} {ldap:g3 Lab three OU=Lab,DC=example true}] true <nil>" {
		t.Errorf("found %s", got)
	}
	if found, more, err := p.SearchGroups(t.Context(), "nothing"); found == nil || len(found) != 0 || more || err != nil {
		t.Errorf("found %v, %v, %v", found, more, err)
	}

	for name, want := range map[string]error{"ldap:g9": directory.ErrNotFound, "ldap:": directory.ErrNotFound, "ldap:g4": ErrDisplayName, "ldap:g2": access.ErrGroupExists} {
		if _, _, err := p.add(name, ""); !errors.Is(err, want) || errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, no := range []error{directory.ErrNoAnswer, directory.ErrAmbiguous} {
		p.dir.group = no
		if _, runs, err := p.add("ldap:g1", ""); !errors.Is(err, ErrUnavailable) || runs != 0 {
			t.Errorf("%v: %v", no, err)
		}
	}
	if found, _, err := p.SearchGroups(t.Context(), "Lab"); !errors.Is(err, ErrUnavailable) || found != nil {
		t.Errorf("no answer: %v, %v", found, err)
	}
}

// The database cannot store such a name, or nobody could see all of it. The ID is what counts, so an admin can add the group with
// another name.
func TestGroupWithANameThatCannotBeUsed(t *testing.T) {
	for _, name := range []string{"Lab\xff", "Lab\x00", "Lab\u3164"} {
		p := newPlace(t)
		p.dir.groups, p.dir.names = []string{"g1"}, map[string]string{"g1": name}
		p.want("a member signs in", "jane", right, "", "192.0.2.1", "ok")
		if found, _, err := p.SearchGroups(t.Context(), "Lab"); err != nil || len(found) != 1 || found[0].Name != "ldap:g1" {
			t.Errorf("%q: found %+v, %v", name, found, err)
		}
		if _, runs, err := p.add("ldap:g1", ""); !errors.Is(err, ErrDisplayName) || runs != 0 {
			t.Errorf("%q: %d runs, %v", name, runs, err)
		}
		if g, _, err := p.add("ldap:g1", "Lab"); err != nil || *g.DisplayName != "Lab" {
			t.Errorf("%q: added %+v, %v", name, g, err)
		}
		p.want("a member signs in again", "jane", right, "", "192.0.2.1", "ok")
	}
}

// init adds the first admin group before the first start, so the directory has no row yet.
func TestAddTheFirstGroup(t *testing.T) {
	p := newPlace(t)
	p.dir.groups, p.dir.names = []string{"g1"}, map[string]string{"g1": "Admins"}
	dbtest.AsOwner(t, p.db, "DELETE FROM sources")
	if g, runs, err := p.add("ldap:g1", ""); err != nil || g.Name != "ldap:g1" || runs != 1 {
		t.Errorf("added %+v, %d runs, %v", g, runs, err)
	}
	if len(p.dir.searched) != 1 {
		t.Errorf("searched %q", p.dir.searched)
	}
}

func TestAddAGroupAfterAnotherDirectory(t *testing.T) {
	replaced := func(t *testing.T) *place {
		p := newPlace(t)
		p.want("the first directory", "jane", right, "", "192.0.2.1", "ok")
		p.use("d2")
		p.start("d2", nil)
		p.dir.groups, p.dir.names = []string{"g2"}, map[string]string{"g2": "New"}
		return p
	}
	holder := "SELECT issuer FROM sources WHERE prefix = 'ldap:'"

	p := replaced(t)
	if _, runs, err := p.add("ldap:g2", ""); err != nil || runs != 1 || p.text(holder) != "d2" {
		t.Errorf("%d runs, %v, %s", runs, err, p.text(holder))
	}
	if want := []string{"g2", "g1"}; !slices.Equal(p.dir.searched, want) {
		t.Errorf("searched %q, want %q", p.dir.searched, want)
	}
	if g, _, err := p.add("ldap:g2", ""); !errors.Is(err, access.ErrGroupExists) {
		t.Errorf("again: %+v, %v", g, err)
	}

	p = replaced(t)
	if at := p.CopySince(); !at.IsZero() {
		t.Errorf("a copy since %v, before anything was searched", at)
	}
	p.dir.groups = append(p.dir.groups, "g1")
	if _, runs, err := p.add("ldap:g2", ""); !errors.Is(err, ErrCopy) || !errors.Is(err, ErrUnavailable) || runs != 0 || p.text(holder) != "d1" {
		t.Errorf("a copy: %d runs, %v, %s", runs, err, p.text(holder))
	}
	if at := p.CopySince(); time.Since(at) > time.Minute {
		t.Errorf("a copy since %v", at)
	}
	p.dir.groups = []string{"g2"}
	if _, _, err := p.add("ldap:g2", ""); err != nil || !p.CopySince().IsZero() {
		t.Errorf("without the group: %v, a copy since %v", err, p.CopySince())
	}

	// The change is one transaction: if the group cannot be added, the previous directory stays.
	p = replaced(t)
	dbtest.AsOwner(t, p.db, "INSERT INTO groups (name, id, seen) VALUES ('Staff', 'grp_staff', true)")
	if _, _, err := p.add("ldap:g2", "Staff"); !errors.Is(err, access.ErrDisplayNameTaken) || p.text(holder) != "d1" {
		t.Errorf("a name that is taken: %v, %s", err, p.text(holder))
	}

	p = replaced(t)
	late := sync.OnceFunc(func() {
		dbtest.AsOwner(t, p.db, "INSERT INTO groups (name, id, seen, directory) VALUES ('ldap:late', 'grp_late', true, 'd1')")
	})
	p.dir.searching = func() {
		if p.dir.searched[len(p.dir.searched)-1] == "g1" {
			late()
		}
	}
	if _, runs, err := p.add("ldap:g2", ""); err != nil || runs != 2 || !strings.Contains(strings.Join(p.dir.searched, " "), "late") {
		t.Errorf("a group is added during the search: %d runs, %v, searched %q", runs, err, p.dir.searched)
	}
}

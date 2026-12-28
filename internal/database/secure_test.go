package database_test

import (
	"strings"
	"testing"

	"github.com/packstation/packstation/internal/database"
)

func TestSecure(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	t.Setenv("PGHOST", "")
	const plain, unchecked, refused = "can be unencrypted", "is not checked", "add sslmode"
	for url, want := range map[string]string{ // "": nothing to say
		"postgres://u:p@db/x":                                      refused,
		"postgres://u:p@10.0.0.5:5432/x":                           refused,
		"host=db user=u password=p":                                refused,
		"postgres://u:p@localhost,db/x":                            refused,
		"postgres://u:sslmode=require@db/x":                        refused,
		"postgres://u:p@db/sslmode":                                refused,
		"postgres://sslmode:p@db/x?application_name=sslmode":       refused,
		"postgresql://u:p@db/x?application_name=a%26sslmode%3Dx":   refused,
		"host=db user=u password=sslmode=require":                  refused,
		"host=db user=u password='a sslmode=require'":              refused,
		"host=db user=u password='it\\' sslmode=require'":          refused,
		"host=db user=u password=a\\ sslmode=require":              refused,
		"host=db user=u dbname=sslmode":                            refused,
		"host=db user=u password='a b' sslmode = prefer":           plain,
		"postgresql://u:p@db/x?application_name=a&sslmode=disable": plain,
		"postgres://u:p@db/x?ssl=true":                             unchecked,
		"postgres://u:p@db/x?sslmode=disable":                      plain,
		"postgres://u:p@db/x?sslmode=allow":                        plain,
		"postgres://u:p@db/x?sslmode=prefer":                       plain,
		"host=db user=u sslmode=prefer":                            plain,
		"postgres://u:p@db/x?sslmode=require":                      unchecked,
		"postgres://u:p@db/x?sslmode=verify-ca":                    unchecked,
		"postgres://u:p@db/x?sslmode=verify-full":                  "",
		"postgres://u:p@localhost/x":                               "",
		"postgres://u:p@127.0.0.1:5432/x?sslmode=disable":          "",
		"postgres://u:p@[::1]/x":                                   "",
		"postgres://u@/x?host=/run/postgresql":                     "",
		"host=/run/postgresql user=u":                              "",
		"postgres://u:p@localhost.example.org/x":                   refused,
		"postgres://u:p@127.0.0.1.example.org/x":                   refused,
		"postgres://u:p@127.0.0.1,db/x?sslmode=disable":            plain,
		"postgres://u:p@db1,db2/x?sslmode=verify-full":             "",
	} {
		warning, err := database.Secure(url)
		got := warning
		if err != nil {
			got = err.Error()
		}
		if (err != nil) != (want == refused) || want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("%s: %q, %v", url, warning, err)
		}
	}
	t.Setenv("PGSSLMODE", "verify-full")
	if warning, err := database.Secure("postgres://u:p@db/x"); warning != "" || err != nil {
		t.Errorf("sslmode from the environment: %q, %v", warning, err)
	}
}

func TestNoPasswordInErrors(t *testing.T) {
	for _, url := range []string{
		"postgres://u:geheim@db:x/x", "postgres://u:geheim@db/x?sslmode=wrong", "postgres://u:geheim%zz@db/x", "host=db password=geheim sslmode=wrong",
		"postgres://u:geheim@db/x?sslmode=verify-full&sslrootcert=/none", "postgres://u:geheim@db/x", "postgres:/u:geheim@db/x", "host=db password='geheim",
	} {
		if _, err := database.Secure(url); err == nil || strings.Contains(err.Error(), "geheim") {
			t.Errorf("Secure(%q): %v", url, err)
		}
	}
	// Nothing listens there.
	if _, err := database.Open(t.Context(), "postgres://u:geheim@127.0.0.1:1/x"); err == nil || strings.Contains(err.Error(), "geheim") {
		t.Errorf("unreachable: %v", err)
	}
	if _, _, err := database.Migrate(t.Context(), "postgres://o:geheim@127.0.0.1:1/x", "postgres://u:geheim@127.0.0.1:1/x"); err == nil || strings.Contains(err.Error(), "geheim") {
		t.Errorf("unreachable for migrate: %v", err)
	}
}

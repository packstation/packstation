package database

import (
	"errors"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Secure reports how the connection to another host is protected. The warning says what is missing. Without an sslmode,
// PostgreSQL clients go on unencrypted if the server does not offer encryption, and nobody notices. So this is an error.
func Secure(connection string) (warning string, err error) {
	cfg, err := pgx.ParseConfig(connection)
	if err != nil {
		return "", err // without the password
	}
	// pgx has one entry for each way it may try.
	plain, unchecked, remote := false, false, !local(cfg.Host)
	add := func(host string, encrypted, checked bool) {
		if !local(host) {
			remote = true
			plain = plain || !encrypted
			unchecked = unchecked || !checked
		}
	}
	add(cfg.Host, cfg.TLSConfig != nil, cfg.TLSConfig != nil && !cfg.TLSConfig.InsecureSkipVerify)
	for _, f := range cfg.Fallbacks {
		add(f.Host, f.TLSConfig != nil, f.TLSConfig != nil && !f.TLSConfig.InsecureSkipVerify)
	}
	switch {
	case !remote:
		return "", nil
	case plain && !namesMode(connection) && os.Getenv("PGSSLMODE") == "":
		return "", errors.New("the database is on another host, so add sslmode to its URL: verify-full encrypts and checks the server, require only encrypts, disable does neither")
	case plain:
		return "the connection to the database can be unencrypted: use sslmode=verify-full", nil
	case unchecked:
		return "the name or the certificate of the database is not checked: use sslmode=verify-full", nil
	}
	return "", nil
}

// quoted is what can contain spaces in the form key=value: a value in quotes, or a character after a backslash.
var (
	quoted  = regexp.MustCompile(`(?s)'(\\.|[^'\\])*'|\\.`)
	modeKey = regexp.MustCompile(`(^|\s)sslmode\s*=`)
)

// namesMode reports whether the connection string has the parameter sslmode, as a URL or as key=value.
func namesMode(s string) bool {
	if strings.HasPrefix(s, "postgres://") || strings.HasPrefix(s, "postgresql://") {
		u, err := url.Parse(s)
		return err == nil && u.Query().Has("sslmode")
	}
	return modeKey.MatchString(quoted.ReplaceAllString(s, "x"))
}

// local reports whether nothing leaves this computer: a Unix socket or a loopback address.
func local(host string) bool {
	if strings.HasPrefix(host, "/") || strings.HasPrefix(host, "@") || strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// Package local signs in people who have no account at the identity provider: with a password and a code from an
// authenticator app.
package local

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/subtle"
	_ "embed" // for the list of common passwords
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// Shortest and longest password, in characters.
const (
	MinPassword = 12
	MaxPassword = 128
)

// Argon2id with the parameters that OWASP recommends. They are stored with each hash, so they can be raised later.
const (
	memory  = 19 * 1024 // KiB
	passes  = 2
	threads = 1
	keySize = 32
)

// common.txt.gz has passwords of at least 12 characters from two lists of SecLists, see common.LICENSE: those of the
// NCSC list, and the 10,000 most common ones of the xato list. It is compressed because many of them are insults.
//
//go:embed common.txt.gz
var commonList []byte

var common = sync.OnceValue(func() map[string]bool {
	all := map[string]bool{}
	z, err := gzip.NewReader(bytes.NewReader(commonList))
	if err != nil {
		panic(err)
	}
	lines := bufio.NewScanner(z)
	for lines.Scan() {
		all[lines.Text()] = true
	}
	if err := lines.Err(); err != nil {
		panic(err)
	}
	return all
})

// checkPassword says what is wrong with a new password, or nothing.
func checkPassword(password, username string) string {
	password = norm.NFC.String(password)
	n := utf8.RuneCountInString(password)
	lower := strings.ToLower(password)
	switch {
	case n < MinPassword || n > MaxPassword:
		return fmt.Sprintf("Use %d to %d characters.", MinPassword, MaxPassword)
	case common()[lower]:
		return "This password is too common."
	case len(username) >= 3 && strings.Contains(lower, username): // a shorter one is part of too many words
		return "The password must not contain the username."
	}
	return ""
}

// hashPassword returns what to store. The same characters can be encoded in several ways, so they are brought to one.
func hashPassword(password string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt) // it never fails
	key := argon2.IDKey([]byte(norm.NFC.String(password)), salt, passes, memory, threads, keySize)
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memory, passes, threads, b64.EncodeToString(salt), b64.EncodeToString(key))
}

func samePassword(password, stored string) (bool, error) {
	parts := strings.Split(stored, "$")
	var version int
	var m, t uint32
	var p uint8
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("the stored password is not readable")
	}
	_, err1 := fmt.Sscanf(parts[2], "v=%d", &version)
	_, err2 := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p)
	salt, err3 := base64.RawStdEncoding.DecodeString(parts[4])
	key, err4 := base64.RawStdEncoding.DecodeString(parts[5])
	if err := errors.Join(err1, err2, err3, err4); err != nil || version != argon2.Version || len(key) != keySize {
		return false, errors.New("the stored password is not readable")
	}
	return subtle.ConstantTimeCompare(argon2.IDKey([]byte(norm.NFC.String(password)), salt, t, m, p, keySize), key) == 1, nil
}

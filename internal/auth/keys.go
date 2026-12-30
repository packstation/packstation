package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/packstation/packstation/internal/legible"
	"github.com/packstation/packstation/internal/trust"
)

const maxProviderAnswer = 1 << 20

// errUnknownKey can also mean that the provider has a new key that was not fetched yet.
var errUnknownKey = errors.New("not signed with a key of the provider")

// keys are the public keys of the provider. They are fetched again when a token names one that is not there, but not
// for every such token: everybody can send one.
type keys struct {
	url      string
	http     *http.Client
	log      *slog.Logger
	interval time.Duration // between two fetches
	pause    time.Duration // after a failed one

	fetching sync.Mutex // held during a fetch; reading the keys does not wait for it

	mu   sync.RWMutex
	set  []jose.JSONWebKey
	next time.Time // no fetch before this
	err  error     // of the last fetch
}

// verify checks the signature and returns the payload.
func (k *keys) verify(ctx context.Context, raw string) ([]byte, error) {
	token, err := jose.ParseSignedCompact(raw, algorithms)
	if err != nil {
		return nil, err
	}
	if payload, ok := k.try(token); ok {
		return payload, nil
	}
	if err := k.fetch(ctx); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if payload, ok := k.try(token); ok {
		return payload, nil
	}
	if k.has(token.Signatures[0].Header.KeyID) {
		return nil, errors.New("the signature is wrong")
	}
	return nil, errUnknownKey
}

func (k *keys) has(id string) bool {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return id != "" && slices.ContainsFunc(k.set, func(key jose.JSONWebKey) bool { return key.KeyID == id })
}

func (k *keys) try(token *jose.JSONWebSignature) ([]byte, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	for _, key := range k.set {
		if id := token.Signatures[0].Header.KeyID; id != "" && id != key.KeyID {
			continue
		}
		if payload, err := token.Verify(&key); err == nil {
			return payload, true
		}
	}
	return nil, false
}

// fetch asks for the keys unless that happened a moment ago. The error is that of the last attempt.
func (k *keys) fetch(ctx context.Context) error {
	k.fetching.Lock() // whoever waits here uses the answer to the one before
	defer k.fetching.Unlock()
	k.mu.RLock()
	next, err := k.next, k.err
	k.mu.RUnlock()
	if time.Now().Before(next) {
		return err
	}
	set, err := k.read(context.WithoutCancel(ctx)) // others wait for it too
	if err != nil {
		err = trust.Advise(brief{err})
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.err, k.next = err, time.Now().Add(k.pause)
	if err == nil {
		k.set, k.next = set, time.Now().Add(k.interval)
	} else {
		k.log.Warn("cannot fetch the keys of the identity provider", "error", err, "keys_kept", len(k.set))
	}
	return err
}

func (k *keys) read(ctx context.Context) ([]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return nil, err
	}
	res, err := k.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", k.url, res.Status)
	}
	var answer struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxProviderAnswer)).Decode(&answer); err != nil {
		return nil, fmt.Errorf("%s: %w", k.url, err)
	}
	var set []jose.JSONWebKey
	for i, raw := range answer.Keys {
		var key jose.JSONWebKey
		err := json.Unmarshal(raw, &key)
		switch {
		case err != nil: // one that this version does not know must not make the others useless
			k.log.Warn("skipped a key of the identity provider", "position", i, "error", brief{err})
		case key.Use == "enc": // not for signatures
		case !key.IsPublic() || !key.Valid():
			k.log.Warn("skipped a key of the identity provider", "position", i, "key_id", legible.Start(key.KeyID, maxAnswer), "error", "not a valid public key")
		default:
			set = append(set, key)
		}
	}
	if len(set) == 0 { // a mistake at the provider: with the old keys, users can go on
		return nil, fmt.Errorf("%s has no key that can be used", k.url)
	}
	return set, nil
}

package directory

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/packstation/packstation/internal/trust"
)

const (
	connections = 4           // at the same time, for each of the three uses
	maxAge      = time.Minute // of a connection. Then a server that is back is used again, and no firewall has forgotten it.
	maxPacket   = 1 << 20     // bytes, for one entry or one answer
	storeTime   = 5 * time.Second
	forEver     = 100 * 365 * 24 * time.Hour
)

// Variables for the tests.
var (
	connectTimeout = 5 * time.Second // for each server. Callers have 15 seconds, so the third one is still asked if two are down.
	answerTimeout  = 10 * time.Second
)

var (
	errNoPassword = fmt.Errorf("%w: nothing was sent", ErrSearchAccount)
	errLeftOut    = errors.New("it has refused the search account")
	errChanged    = errors.New("the password of the search account was changed in the meantime")
)

// The library allows 2 GB, and somebody on the line can send a packet before StartTLS.
func init() { ber.MaxPacketLengthBytes = maxPacket }

type server struct {
	address, name string
	startTLS      bool
	failed        atomic.Int64 // when it could not be reached, in seconds
}

// conn is a connection that is checked and encrypted. One goroutine uses it at a time.
type conn struct {
	*ldap.Conn
	raw        net.Conn
	born       time.Time
	generation int
	broken     bool
}

// noAnswer returns an ErrNoAnswer with the reason, without text from the server.
func noAnswer(err error) error {
	var e *ldap.Error
	switch {
	case errors.Is(err, ErrNoAnswer):
		return err
	case errors.As(err, &e) && e.ResultCode < ldap.ErrorNetwork:
		return fmt.Errorf("%w: it says %q", ErrNoAnswer, ldap.LDAPResultCodeMap[e.ResultCode])
	}
	return fmt.Errorf("%w: %w", ErrNoAnswer, trust.Advise(err))
}

// connect returns a connection to the first server that can be reached and belongs to this directory. The search account is
// signed in. No password of a user has been sent yet, so the next server can be tried. Servers that could not be used in the last minute come last.
func (d *Directory) connect(ctx context.Context) (*conn, error) {
	servers := slices.Clone(d.servers)
	recently := func(s *server) int {
		if time.Since(time.Unix(s.failed.Load(), 0)) < maxAge {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(servers, func(a, b *server) int { return recently(a) - recently(b) })
	d.mu.Lock()
	password := d.password
	d.mu.Unlock()
	if password == "" {
		return nil, errNoPassword
	}
	var failed []error
	for _, s := range servers {
		if err := d.mayNotSend(s); errors.Is(err, errLeftOut) {
			failed = append(failed, fmt.Errorf("%s: %w", s.address, err))
			continue
		} else if err != nil {
			return nil, err
		}
		c, err := d.dial(ctx, s)
		if err == nil {
			if err = d.check(ctx, c, s); err == nil {
				s.failed.Store(0)
				return c, nil
			}
			c.close()
			var wait *waitError
			if errors.Is(err, errNoPassword) || errors.As(err, &wait) && !wait.sent { // There was a refusal before.
				return nil, err
			}
			if ctx.Err() == nil {
				d.Log.LogAttrs(ctx, slog.LevelError, "LDAP server not used", slog.String("server", s.address), slog.Any("error", err))
			}
			if errors.Is(err, ErrSearchAccount) {
				return nil, fmt.Errorf("%s: %w", s.address, err)
			}
		}
		if ctx.Err() != nil {
			return nil, noAnswer(ctx.Err())
		}
		s.failed.Store(time.Now().Unix())
		failed = append(failed, fmt.Errorf("%s: %w", s.address, err))
	}
	return nil, noAnswer(errors.Join(failed...))
}

// check signs in the search account and compares the ID of the top entry. A server of another directory can have the same
// names with other passwords, and one name can have several servers behind it. So each connection is checked by itself.
func (d *Directory) check(ctx context.Context, c *conn, s *server) error {
	defer context.AfterFunc(ctx, c.cut)()
	if err := d.signIn(ctx, c, s); err != nil {
		return err
	}
	top, err := d.top(c)
	if err != nil {
		return err
	}
	id, err := d.topID(top)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ID == "" {
		d.ID = id
	}
	if id != d.ID {
		return &OtherError{Address: s.address, ID: id}
	}
	return nil
}

// dial connects to a server. If the name server gave no answer, it tries once more: a single lost answer uses up the whole time.
func (d *Directory) dial(ctx context.Context, s *server) (*conn, error) {
	c, err := d.dialOnce(ctx, s)
	if lookup := (*net.DNSError)(nil); errors.As(err, &lookup) && lookup.IsTimeout {
		return d.dialOnce(ctx, s)
	}
	return c, err
}

func (d *Directory) dialOnce(ctx context.Context, s *server) (*conn, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	raw, err := new(net.Dialer).DialContext(ctx, "tcp", s.address)
	if err != nil {
		return nil, err
	}
	defer context.AfterFunc(ctx, func() { _ = raw.Close() })()
	c := &conn{raw: raw, born: time.Now()}
	if s.startTLS {
		c.Conn = ldap.NewConn(raw, false)
		c.Start()
		if err = c.StartTLS(d.tls(s.name)); err == nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			c.close()
			return nil, err
		}
		return c, nil
	}
	encrypted := tls.Client(raw, d.tls(s.name))
	if err := encrypted.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	c.Conn = ldap.NewConn(encrypted, true)
	c.Start()
	return c, nil
}

// cut ends the connection at once, also in the middle of a request.
func (c *conn) cut() { _ = c.raw.Close() }

func (c *conn) close() {
	c.cut()
	_ = c.Close()
}

func (c *conn) bind(name, password string) (*ldap.SimpleBindResult, error) {
	_ = c.raw.SetDeadline(time.Now().Add(answerTimeout))
	r, err := c.SimpleBind(&ldap.SimpleBindRequest{Username: name, Password: password, Controls: []ldap.Control{ldap.NewControlBeheraPasswordPolicy()}})
	_ = c.raw.SetDeadline(time.Time{})
	return r, err
}

// search returns the entries. References to other servers are left out, and with them the password that would follow. With an
// error, the entries are not complete.
func (c *conn) search(base string, scope int, filter string, limit int, attributes ...string) ([]*ldap.Entry, error) {
	_ = c.raw.SetDeadline(time.Now().Add(answerTimeout))
	r, err := c.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, limit, int(answerTimeout/time.Second), false, filter, attributes, nil))
	_ = c.raw.SetDeadline(time.Time{})
	if err != nil && !ldap.IsErrorAnyOf(err, ldap.LDAPResultNoSuchObject, ldap.LDAPResultSizeLimitExceeded) {
		c.broken = true
	}
	if r == nil {
		return nil, err
	}
	return r.Entries, err
}

type pool struct {
	slots chan struct{}
	mu    sync.Mutex
	idle  []*conn
}

func newPool() *pool { return &pool{slots: make(chan struct{}, connections)} }

func (p *pool) clear() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.idle {
		c.close()
	}
	p.idle = nil
}

func (p *pool) take(generation int) *conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.idle) > 0 {
		c := p.idle[len(p.idle)-1]
		p.idle = p.idle[:len(p.idle)-1]
		if c.generation == generation && time.Since(c.born) < maxAge && !c.IsClosing() {
			return c
		}
		c.close()
	}
	return nil
}

// with runs f on a connection of the search account. If an old connection turns out to be dead, f runs again on a new one.
func (d *Directory) with(ctx context.Context, p *pool, f func(*conn) error) error {
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	case <-ctx.Done():
		return noAnswer(ctx.Err())
	}
	d.mu.Lock()
	generation := d.generation
	d.mu.Unlock()
	c := p.take(generation)
	if c != nil {
		err := c.run(ctx, p, f)
		if !c.broken || ctx.Err() != nil {
			return err
		}
	}
	c, err := d.connect(ctx)
	if err != nil {
		return err
	}
	return c.run(ctx, p, f)
}

func (c *conn) run(ctx context.Context, p *pool, f func(*conn) error) error {
	stop := context.AfterFunc(ctx, c.cut)
	err := f(c)
	if !stop() || c.broken {
		c.broken = true
		c.close()
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.idle = append(p.idle, c)
	return err
}

// signIn signs in the search account, one at a time: with a wrong password, several at once would lock the account.
func (d *Directory) signIn(ctx context.Context, c *conn, s *server) error {
	select {
	case d.binding <- struct{}{}:
		defer func() { <-d.binding }()
	case <-ctx.Done():
		return noAnswer(ctx.Err())
	}
	d.mu.Lock()
	password := d.password
	c.generation = d.generation
	r := d.refused[s]
	d.mu.Unlock()
	if password == "" {
		return errNoPassword
	}
	if r == nil || !r.until.IsZero() && !time.Now().Before(r.until) { // After the quiet time, another Packstation server may have tried it.
		var err error
		if r, err = d.remembered(ctx, s, password, c.generation); err != nil {
			return noAnswer(err)
		}
	}
	if err := d.mayNotSend(s); err != nil {
		return err
	} else if time.Now().Before(r.until) { // mayNotSend knows only the newest password
		return noAnswer(errChanged)
	}
	_, err := c.bind(d.SearchDN, password)
	d.mu.Lock()
	changed := d.generation != c.generation
	if err == nil && !changed {
		d.accepted = true
	}
	d.mu.Unlock()
	switch {
	case ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials):
		return d.refuse(ctx, s, password, c.generation) // also if there is another one now: the old one can come back with a restart
	case changed:
		return noAnswer(errChanged)
	case err != nil:
		return noAnswer(err)
	}
	if r.stored {
		if err := d.Refusals.Accepted(ctx, s.address, d.SearchDN); err != nil {
			d.Log.LogAttrs(ctx, slog.LevelWarn, "LDAP server accepts the search account again, but this cannot be stored", slog.String("server", s.address), slog.Any("error", err))
			return nil
		}
		r.stored = false // only signIn uses it, and there is one at a time
	}
	return nil
}

// remembered asks whether a server has refused this password before.
func (d *Directory) remembered(ctx context.Context, s *server, password string, generation int) (*refusal, error) {
	r := &refusal{}
	if d.Refusals != nil {
		wait, stored, err := d.Refusals.Wait(ctx, s.address, d.SearchDN, password)
		if err != nil {
			return nil, err
		}
		r.stored = stored
		if wait > 0 {
			r.until = time.Now().Add(wait)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.generation == generation {
		d.refused[s] = r
	}
	return r, nil
}

// ReadRefusals reads the stored refusals again, because packstation retry-search-account forgets them while the server runs.
func (d *Directory) ReadRefusals(ctx context.Context) error {
	d.mu.Lock()
	password, generation := d.password, d.generation
	waiting := map[*server]*refusal{}
	for s, r := range d.refused {
		if r.stored && time.Now().Before(r.until) {
			waiting[s] = r
		}
	}
	d.mu.Unlock()
	for s, r := range waiting {
		wait, _, err := d.Refusals.Wait(ctx, s.address, d.SearchDN, password)
		if err != nil {
			return err
		}
		d.mu.Lock()
		if wait <= 0 && d.generation == generation && d.refused[s] == r {
			delete(d.refused, s)
		}
		d.mu.Unlock()
	}
	return nil
}

// refuse decides what follows when a server refuses the search account. If another one has accepted the same password, this
// one probably belongs to another directory, and only this one is left out. A second refusal says that the password was
// changed. Then no server gets it, also not after a restart. So it costs two attempts at most, whatever the number of servers.
func (d *Directory) refuse(ctx context.Context, s *server, password string, generation int) error {
	d.mu.Lock()
	others := 0
	for o, r := range d.refused {
		if o != s && time.Now().Before(r.until) {
			others++
		}
	}
	servers := []*server{s}
	if !d.accepted || others > 0 || len(d.servers) == 1 {
		servers = d.servers
	}
	d.mu.Unlock()

	wait, stored := forEver, d.Refusals != nil
	if stored {
		// The refusal has happened, also if nobody waits for the answer any more.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTime)
		defer cancel()
		var err error
		if wait, err = d.Refusals.Refused(ctx, addresses(servers), d.SearchDN, password); err != nil {
			wait, stored = forEver, false
			d.Log.LogAttrs(ctx, slog.LevelError, "The LDAP server has refused the password of the search account, and the database could not store this. Set the right password before you restart Packstation, or the wrong one is sent again.", slog.String("server", s.address), slog.Any("error", err))
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.generation != generation {
		return noAnswer(errChanged)
	}
	for _, s := range servers {
		d.refused[s] = &refusal{until: time.Now().Add(wait), stored: stored}
	}
	if len(servers) < len(d.servers) {
		return errLeftOut
	}
	d.accepted = false
	return &waitError{next: d.next(), sent: true}
}

// next returns when the first server gets the password of the search account again. The caller holds mu.
func (d *Directory) next() (next time.Time) {
	for _, r := range d.refused {
		if next.IsZero() || r.until.Before(next) {
			next = r.until
		}
	}
	return next
}

// mayNotSend returns why a server does not get the password of the search account now, or nothing.
func (d *Directory) mayNotSend(to *server) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	waits := func(s *server) bool { r := d.refused[s]; return r != nil && time.Now().Before(r.until) }
	switch {
	case !waits(to):
		return nil
	case !slices.ContainsFunc(d.servers, func(s *server) bool { return !waits(s) }):
		return &waitError{next: d.next()}
	}
	return errLeftOut
}

// waitError means that all servers have refused the password of the search account, or count as if they had.
type waitError struct {
	next time.Time
	sent bool // just now, and not some time before
}

func (e *waitError) Error() string {
	if time.Until(e.next) > forEver/2 {
		return ErrSearchAccount.Error() + ". Packstation does not try this password again. Set another one, it is tried at once."
	}
	return ErrSearchAccount.Error() + ". The same password is tried again at " + e.next.UTC().Format("2006-01-02 15:04 UTC") + " or after packstation retry-search-account, and another one usually at once."
}

func (e *waitError) Unwrap() error { return ErrSearchAccount }

// NextTry returns when the directory gets the password of the search account again after an ErrSearchAccount. It is zero if
// only another password helps.
func NextTry(err error) time.Time {
	if e := (*waitError)(nil); errors.As(err, &e) && time.Until(e.next) <= forEver/2 {
		return e.next
	}
	return time.Time{}
}

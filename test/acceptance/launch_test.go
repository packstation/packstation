package acceptance

import (
	"context"
	"log/slog"
	"net/http/httptest"

	"github.com/podcd/packstation/internal/server"
)

// options is what a test instance has to be configured with.
type options struct {
	issuer      string // OIDC issuer, the only one to trust
	apiAudience string // audience of access tokens
	adminGroup  string // holds the admin role from the start, as after `packstation init`
	maxUpload   int64  // upload limit in bytes
}

// launch starts a main instance with the first policy of a new installation. This is the only file here to
// change while the server grows.
//
// The scanner is a stand-in named clamav. The first word of a file tells it what to report, see the verdict
// constants. It never finishes a file that starts with verdictNone, and goes on with other files meanwhile.
func launch(options) (url string, stop func(), err error) {
	srv := httptest.NewServer(server.Handler(func(context.Context) error { return nil }, slog.New(slog.DiscardHandler)))
	return srv.URL, srv.Close, nil
}

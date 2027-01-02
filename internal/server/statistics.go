package server

import (
	"cmp"
	"net/http"
	"slices"
	"time"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/workflow"
)

type waiting struct {
	Waiting int        `json:"waiting"`
	Since   *time.Time `json:"waiting_since"` // of the one that has waited longest
}

type statistics struct {
	At    time.Time `json:"at"`
	Scans struct {
		Running int `json:"running"`
		waiting
	} `json:"scans"`
	Decisions waiting `json:"decisions"`
	Transfers struct {
		Uploads   int `json:"uploads"`
		Downloads int `json:"downloads"`
	} `json:"transfers"`
	Workers []workerStatistics `json:"workers"`
	Storage struct {
		Quarantine storeStatistics `json:"quarantine"`
		Release    storeStatistics `json:"release"`
		Database   struct {
			Bytes int64 `json:"bytes"`
		} `json:"database"`
	} `json:"storage"`
	Certificates struct {
		Public *publicCertificate `json:"public"` // nil without HTTPS
		CA     *certificateEnd    `json:"ca"`     // nil without a port for workers
	} `json:"certificates"`
	Period struct {
		Name string `json:"name"`
		metrics.Period
	} `json:"period"`
}

// workerStatistics are some of the fields of a component.Component.
type workerStatistics struct {
	ID             string              `json:"id,omitempty"` // only for those who manage workers
	Name           string              `json:"name"`
	Scanners       []string            `json:"scanners"`
	State          string              `json:"state"`
	InContact      bool                `json:"in_contact"`
	TokenEnd       *time.Time          `json:"join_token_expires_at"`
	JoinedAt       *time.Time          `json:"joined_at"`
	UsedAt         *time.Time          `json:"last_used_at"`
	CertificateEnd *time.Time          `json:"certificate_expires_at"`
	Shown          []component.Scanner `json:"scanner_states"`
	RunningScans   int                 `json:"running_scans"`
	FailedScans    int                 `json:"failed_scans"`
}

type storeStatistics struct {
	Kind      string  `json:"kind"`
	Bucket    *string `json:"bucket"`
	Available bool    `json:"available"`
	Files     int64   `json:"files"`
	Bytes     int64   `json:"bytes"`
	Limit     *int64  `json:"limit_bytes"`
}

type certificateEnd struct {
	End *time.Time `json:"expires_at"` // nil if it is not known
}

type publicCertificate struct {
	Host string `json:"host"`
	certificateEnd
}

func (a *api) readStatistics(w http.ResponseWriter, r *http.Request, c caller) error {
	name := cmp.Or(r.URL.Query().Get("period"), "7d")
	starts, ok := metrics.Starts(name, time.Now(), a.Zone)
	if !ok {
		return badRequest("period must be 24h, 7d or 30d.")
	}
	now, err := a.Values.Current(r.Context())
	if err := cmp.Or(err, now.NotCounted); err != nil {
		return err
	}
	s := statistics{At: now.At, Workers: []workerStatistics{}}
	s.Period.Name = name
	if s.Period.Period, err = metrics.ReadPeriod(r.Context(), a.DB, starts); err != nil {
		return err
	}
	for _, v := range verdicts {
		s.Period.Results[v] += 0 // so that each one is there
	}
	for _, j := range now.Jobs {
		if j.Kind != "scan" {
			continue
		}
		s.Scans.Running += j.Running
		s.Scans.Waiting += j.Waiting
		if j.Oldest != nil && (s.Scans.Since == nil || j.Oldest.Before(*s.Scans.Since)) {
			s.Scans.Since = j.Oldest
		}
	}
	s.Decisions = waiting{now.Submissions[workflow.PendingRelease], now.OldestDecision}
	s.Transfers.Uploads, s.Transfers.Downloads = now.Uploads, now.Downloads
	for _, v := range now.Workers {
		shown := workerStatistics{
			Name: v.Name, Scanners: v.Scanners, State: v.State, InContact: v.InContact, TokenEnd: v.TokenEnd, JoinedAt: v.JoinedAt,
			UsedAt: v.UsedAt, CertificateEnd: v.CertificateEnd, Shown: v.Shown, RunningScans: v.RunningScans, FailedScans: v.FailedScans,
		}
		if c.Can(access.ComponentsManage) {
			shown.ID = v.ID
		}
		s.Workers = append(s.Workers, shown)
	}
	slices.SortFunc(s.Workers, func(a, b workerStatistics) int { return cmp.Compare(a.Name, b.Name) })
	s.Storage.Quarantine, s.Storage.Release = a.store(now, "quarantine"), a.store(now, "release")
	s.Storage.Quarantine.Limit = a.Submissions.Limit(s.Storage.Quarantine.Bytes)
	s.Storage.Database.Bytes = now.DatabaseBytes
	end := func(name string) certificateEnd {
		if t, ok := now.Certificates[name]; ok {
			return certificateEnd{&t}
		}
		return certificateEnd{}
	}
	if a.Values.PublicHost != "" {
		s.Certificates.Public = &publicCertificate{a.Values.PublicHost, end("public")}
	}
	if a.CA != nil {
		s.Certificates.CA = new(end("ca"))
	}
	write(w, http.StatusOK, s)
	return nil
}

func (a *api) store(now metrics.Current, name string) storeStatistics {
	s := storeStatistics{Kind: "directory", Available: now.Stores[name].Available, Files: now.Stores[name].Files, Bytes: now.Stores[name].Bytes}
	if bucket := a.Values.Buckets[name]; bucket != "" {
		s.Kind, s.Bucket = "s3", &bucket
	}
	return s
}

package ui

import (
	"cmp"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
)

const statisticsPath = "/statistics"

// statistics is what Packstation does now, and what it did in a period. It names no user and no file.
type statistics struct {
	Scans     backlog `json:"scans"`
	Decisions backlog `json:"decisions"`
	Transfers struct {
		Uploads   int `json:"uploads"`
		Downloads int `json:"downloads"`
	} `json:"transfers"`
	Workers []worker `json:"workers"` // the ID only for those who can manage workers
	Storage struct {
		Quarantine store `json:"quarantine"`
		Release    store `json:"release"`
		Database   store `json:"database"`
	} `json:"storage"`
	Certificates struct {
		Public *struct {
			Host string     `json:"host"`
			End  *time.Time `json:"expires_at"` // nil: it could not be read
		} `json:"public"`
		CA *struct {
			End time.Time `json:"expires_at"`
		} `json:"ca"`
	} `json:"certificates"`
	Period struct {
		Steps    []interval     `json:"steps"`
		Results  map[string]int `json:"results"`
		ByPolicy int            `json:"released_by_policy"`
		ByPerson int            `json:"released_by_person"`
		Rejected int            `json:"rejected"`
		Median   *float64       `json:"median_scan_seconds"`
	} `json:"period"`
}

type backlog struct {
	Running int        `json:"running"`
	Waiting int        `json:"waiting"`
	Since   *time.Time `json:"waiting_since"` // the oldest one
}

type store struct {
	Kind      string `json:"kind"` // s3 or directory
	Bucket    string `json:"bucket"`
	Available bool   `json:"available"`
	Files     int    `json:"files"`
	Bytes     int64  `json:"bytes"`
	Limit     *int64 `json:"limit_bytes"` // no upload is accepted from here on
}

// interval is an hour or a day.
type interval struct {
	Start      time.Time `json:"start"`
	Uploaded   int64     `json:"uploaded_bytes"`
	Downloaded int64     `json:"downloaded_bytes"`
	Scans      int64     `json:"scans"`
}

type tile struct {
	Name, Link string
	Count      int
	More       string
}

type storeRow struct {
	Name, Where, Files, Used string
	Condition                condition
	Full                     int // percent of the limit, -1 without one
}

// Tone says how near the limit is.
func (r storeRow) Tone() string {
	switch {
	case r.Full > 90:
		return "stop"
	case r.Full > 75:
		return "wait"
	}
	return ""
}

type certificateRow struct {
	Name, What, Link string
	Condition        condition
	Renewal          string
	End              *time.Time
	Left             string
}

// chart is one series of bars.
type chart struct {
	Name, Total, Top string // Top is the value at the upper line, empty if there is nothing to draw
	First, Last      string
	Bars             []bar
}

// bar is in units of the drawing, which is 100 wide and 100 high. Slot is the part of the width that belongs to it.
type bar struct {
	Says                       string
	Slot, Wide, X, Width, Y, H string
}

type valueRow struct{ At, Uploaded, Downloaded, Scans string }

type resultRow struct {
	Condition condition
	Count     int
}

type statisticsPage struct {
	Periods      []tab
	Slow         bool // the database needs too long for the period
	Shorter      bool // and there is a shorter one
	Now          []tile
	Workers      []workerRow
	Stores       []storeRow
	Certificates []certificateRow
	Charts       []chart
	Values       []valueRow
	Results      []resultRow
	ByPolicy     int
	ByPerson     int
	Rejected     int
	Median       string
}

type tab struct {
	ID, Name, Path string
	Current        bool
}

const usualPeriod = "7d"

func (u *ui) showStatistics(v *visit) error {
	chosen := cmp.Or(v.r.URL.Query().Get("period"), usualPeriod)
	var page statisticsPage
	for _, p := range []choice{{"24h", "24 hours"}, {usualPeriod, "7 days"}, {"30d", "30 days"}} {
		page.Periods = append(page.Periods, tab{p.ID, p.Name, statisticsPath + "?period=" + p.ID + "#period", p.ID == chosen})
	}
	var s statistics
	if err := v.call(http.MethodGet, "/api/v1/statistics?"+url.Values{"period": {chosen}}.Encode(), nil, &s); isRefusal(err, "unavailable") {
		page.Slow = true
		page.Shorter = chosen != page.Periods[0].ID
		return v.show(http.StatusServiceUnavailable, "statistics", "Statistics", page)
	} else if err != nil {
		return err
	}
	page.Now = u.tiles(v, s)
	for _, w := range s.Workers {
		page.Workers = append(page.Workers, u.workerRow(w))
	}
	page.Stores = []storeRow{s.Storage.Quarantine.row("Quarantine"), s.Storage.Release.row("Released files"), {
		Name: "Database", Where: "PostgreSQL", Condition: working, Used: amount(s.Storage.Database.Bytes), Full: -1,
	}}
	page.Certificates = u.certificates(s)
	u.addCharts(&page, s.Period.Steps, chosen == "24h")
	for _, verdict := range verdicts {
		row := resultRow{verdictOf(verdict), s.Period.Results[verdict]}
		if row.Count == 0 {
			row.Condition.Tone = "" // no alarm for nothing
		}
		page.Results = append(page.Results, row)
	}
	page.ByPolicy, page.ByPerson, page.Rejected = s.Period.ByPolicy, s.Period.ByPerson, s.Period.Rejected
	if m := s.Period.Median; m != nil {
		page.Median = took(time.Duration(*m * float64(time.Second)))
	}
	return v.show(http.StatusOK, "statistics", "Statistics", page)
}

func (u *ui) tiles(v *visit, s statistics) []tile {
	longest := func(q backlog) string {
		if q.Since == nil {
			return ""
		}
		return "Longest " + took(u.Now().Sub(*q.Since))
	}
	release := tile{Name: "Waiting for release", Count: s.Decisions.Waiting, More: longest(s.Decisions)}
	if v.me.has("submissions:read") {
		release.Link = "/queue"
	}
	transfers := tile{Name: "Transfers", Count: s.Transfers.Uploads + s.Transfers.Downloads}
	if transfers.Count > 0 {
		transfers.More = plural(s.Transfers.Uploads, "upload") + ", " + plural(s.Transfers.Downloads, "download")
	}
	return []tile{{Name: "Scanning", Count: s.Scans.Running}, {Name: "Waiting for scan", Count: s.Scans.Waiting, More: longest(s.Scans)}, release, transfers}
}

var working = condition{"tick", "ok", "Working"}

func (s store) row(name string) storeRow {
	r := storeRow{Name: name, Where: "Directory", Condition: working, Files: strconv.Itoa(s.Files), Used: amount(s.Bytes), Full: -1}
	if s.Kind == "s3" {
		r.Where = "S3, " + visible(s.Bucket)
	}
	if s.Limit != nil {
		r.Used += " of " + amount(*s.Limit)
		r.Full = 100
		if s.Bytes < *s.Limit {
			r.Full = int(100 * float64(s.Bytes) / float64(*s.Limit))
		}
	}
	switch {
	case !s.Available:
		r.Condition = condition{"alert", "stop", "Unavailable"}
	case r.Full == 100:
		r.Condition = condition{"alert", "stop", "Full"}
	}
	return r
}

// The CA is replaced by hand, which takes time to prepare.
const lateCA = 90 * 24 * time.Hour

// renewal is how long before its end a worker renews its certificate.
const renewal = 10 * 24 * time.Hour

// certificates lists them, the first to end on top.
func (u *ui) certificates(s statistics) (rows []certificateRow) {
	add := func(r certificateRow, end *time.Time, late time.Duration, soon string) {
		r.End = end
		switch {
		case end == nil:
			r.Condition = condition{"minus", "", "Unavailable"}
		case !u.Now().Before(*end):
			r.Condition, r.Renewal = condition{"alert", "stop", "Expired"}, ""
		case end.Sub(u.Now()) < late:
			r.Condition, r.Renewal = condition{"warn", "wait", soon}, ""
		default:
			r.Condition = condition{"tick", "ok", "Valid"}
		}
		if end != nil {
			r.Left = endsIn(end.Sub(u.Now()))
		}
		rows = append(rows, r)
	}
	if c := s.Certificates.Public; c != nil {
		add(certificateRow{Name: visible(c.Host), What: "Public certificate"}, c.End, renewed, "Expires soon")
	}
	if c := s.Certificates.CA; c != nil {
		add(certificateRow{Name: "Internal CA", What: "For workers"}, &c.End, lateCA, "Expires soon")
	}
	for _, w := range s.Workers {
		if w.CertificateEnd == nil {
			continue
		}
		r := certificateRow{Name: visible(w.Name), What: "Worker", Link: w.Link(), Renewal: "Renewal is due"}
		if at := w.CertificateEnd.Add(-renewal); at.After(u.Now()) {
			r.Renewal = "Renewal on " + u.day(at)
		}
		add(r, w.CertificateEnd, renewed, "Not renewed")
	}
	slices.SortStableFunc(rows, func(a, b certificateRow) int {
		switch {
		case a.End == nil && b.End == nil:
			return 0
		case a.End == nil:
			return 1
		case b.End == nil:
			return -1
		}
		return a.End.Compare(*b.End)
	})
	return rows
}

// endsIn says when a certificate ends, empty if it has.
func endsIn(d time.Duration) string {
	switch days := int(d.Hours() / 24); {
	case d <= 0:
		return ""
	case days == 0:
		return "In less than 1 day"
	case days > 2*365:
		return "In " + strconv.Itoa(days/365) + " years"
	default:
		return "In " + plural(days, "day")
	}
}

func (u *ui) addCharts(page *statisticsPage, steps []interval, hours bool) {
	if len(steps) == 0 {
		return
	}
	names, short := make([]string, len(steps)), make([]string, len(steps))
	for i, s := range steps {
		start := s.Start.In(u.Zone)
		if short[i] = start.Format("2 Jan"); hours {
			names[i], short[i] = short[i]+", "+start.Format("15:04"), start.Format("15:04")
		} else {
			names[i] = short[i]
		}
	}
	draw := func(name string, of func(interval) int64, write func(int64) string) {
		values := make([]int64, len(steps))
		var sum int64
		for i, s := range steps {
			values[i] = of(s)
			sum += values[i]
		}
		c := chart{Name: name, Total: write(sum), First: short[0], Last: short[len(short)-1]}
		top := roundUp(slices.Max(values))
		if top > 0 {
			c.Top = write(top)
		}
		slot := 100 / float64(len(steps))
		width := min(slot*0.7, 4)
		number := func(f float64) string { return strconv.FormatFloat(f, 'f', 2, 64) }
		for i, n := range values {
			height := 0.0
			if n > 0 {
				height = max(100*float64(n)/float64(top), 1) // or a small value looks like none
			}
			c.Bars = append(c.Bars, bar{Says: names[i] + ": " + write(n), Slot: number(float64(i) * slot), Wide: number(slot),
				X: number(float64(i)*slot + (slot-width)/2), Width: number(width), Y: number(100 - height), H: number(height)})
		}
		page.Charts = append(page.Charts, c)
	}
	whole := func(n int64) string { return strconv.FormatInt(n, 10) }
	draw("Uploaded", func(s interval) int64 { return s.Uploaded }, amount)
	draw("Downloaded", func(s interval) int64 { return s.Downloaded }, amount)
	draw("Scans", func(s interval) int64 { return s.Scans }, whole)
	for i, s := range steps {
		page.Values = append(page.Values, valueRow{names[i], amount(s.Uploaded), amount(s.Downloaded), whole(s.Scans)})
	}
}

// roundUp returns the next number with few digits, such as 15, 200 or 4500.
func roundUp(n int64) int64 {
	if n < 10 {
		return n
	}
	half := math.Pow10(int(math.Log10(float64(n)))) / 2
	return int64(math.Ceil(float64(n)/half) * half)
}

// amount writes a number of bytes with three digits at most, for a sum or a scale. A file has its size, see size.
func amount(n int64) string {
	if n < 1000 {
		return plural(int(n), "byte")
	}
	f, units := float64(n)/1000, []string{"kB", "MB", "GB", "TB", "PB"}
	for f >= 999.5 && len(units) > 1 {
		f, units = f/1000, units[1:]
	}
	return strconv.FormatFloat(f, 'g', 3, 64) + " " + units[0]
}

package ui

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	onPage    = 50 // entries of a list
	shortList = 10 // entries that need no search
)

// listing is the search above a list and the buttons below it. A page embeds it.
type listing struct {
	Path            string // of the page
	Label           string // what the search looks at
	First, More     string // the texts of the buttons
	Search          string
	Find            bool   // the list is long enough for a search
	Least           int    // characters that a search needs, 0: any number
	ToFirst, ToMore string // the addresses of the buttons, empty: there is none
	Total           int    // entries without the search, known only after cut

	page   int
	cursor string // instead of page, if the API makes the pages
}

// list reads the search and the page from the address. what are the entries.
func (v *visit) list(path, label, what string) listing {
	q := v.r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	return listing{Path: path, Label: label, First: "First " + what, More: "More " + what, Search: strings.TrimSpace(q.Get("q")), page: max(page, 1), cursor: q.Get("cursor")}
}

func (l listing) query(page int, cursor string, more ...string) string {
	q := url.Values{}
	if l.Search != "" {
		q.Set("q", l.Search)
	}
	if page > 1 {
		q.Set("page", strconv.Itoa(page))
	}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	for pair := range slices.Chunk(more, 2) {
		q.Set(pair[0], pair[1])
	}
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}

// Here is the query of this page. The address of a form ends with it, to come back to the same page.
func (l listing) Here() string { return l.query(l.page, l.cursor) }

// Back is this page without a question on it.
func (l listing) Back() string { return l.Path + l.Here() }

// With is this page with a question on it.
func (l listing) With(name, value string) string {
	return l.Path + l.query(l.page, l.cursor, name, value)
}

// cut returns the items on this page: those with the search in one of their texts, and at most onPage of them.
func cut[T any](l *listing, items []T, texts func(T) []string) []T {
	l.Total = len(items)
	l.Find = l.Search != "" || l.Total > shortList
	if l.Search != "" {
		search := strings.ToLower(l.Search)
		items = slices.DeleteFunc(slices.Clone(items), func(item T) bool {
			return !slices.ContainsFunc(texts(item), func(s string) bool { return strings.Contains(strings.ToLower(s), search) })
		})
	}
	l.page = max(min(l.page, (len(items)+onPage-1)/onPage), 1) // the last page may be gone by now
	from := (l.page - 1) * onPage
	to := min(from+onPage, len(items))
	if l.page > 1 {
		l.ToFirst = l.Path + l.query(1, "")
	}
	if to < len(items) {
		l.ToMore = l.Path + l.query(l.page+1, "")
	}
	return items[from:to]
}

// TooShort is a search that the API refuses. The page then shows the whole list and says why.
func (l listing) TooShort() bool {
	return l.Search != "" && utf8.RuneCountInString(l.Search) < l.Least
}

// ask adds the page and the search to a request, for a list that the API searches. The API needs least characters.
func (l *listing) ask(q url.Values, name string, least int) url.Values {
	l.Least = least
	q.Set("limit", strconv.Itoa(onPage))
	if l.Search != "" && !l.TooShort() {
		q.Set(name, l.Search)
	}
	if l.cursor != "" {
		q.Set("cursor", l.cursor)
	}
	return q
}

// answered notes how many items came, and where the next ones start.
func (l *listing) answered(items int, next *string) {
	l.Find = l.Search != "" || l.cursor != "" || next != nil || items > shortList
	if l.cursor != "" {
		l.ToFirst = l.Path + l.query(1, "")
	}
	if next != nil {
		l.ToMore = l.Path + l.query(1, *next)
	}
}

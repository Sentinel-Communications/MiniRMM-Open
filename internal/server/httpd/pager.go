package httpd

import (
	"net/http"
	"net/url"
	"strconv"
)

// pager is one page of a long list. Lists of hosts are shown in pages, so
// that they stay quick to load however many hosts there are.
type pager struct {
	From, To, Total int
	Prev, Next      string // addresses; "" at the ends
	Here            string
}

// cut returns page n (from 1) of a list; link gives a page's address.
func cut[T any](list []T, n, size int, link func(n int) string) ([]T, pager) {
	n = max(1, min(n, (len(list)+size-1)/size))
	from := (n - 1) * size
	to := min(from+size, len(list))
	p := pager{From: from + 1, To: to, Total: len(list), Here: link(n)}
	if n > 1 {
		p.Prev = link(n - 1)
	}
	if to < len(list) {
		p.Next = link(n + 1)
	}
	return list[from:to], p
}

// pageOf is the part of a list that the request asks for (?page=2).
func pageOf[T any](r *http.Request, list []T, size int) ([]T, pager) {
	q := r.URL.Query()
	n, _ := strconv.Atoi(q.Get("page"))
	q.Del("flash")
	return cut(list, n, size, func(n int) string { return pageLink(r.URL.Path, q, n) })
}

func pageLink(path string, q url.Values, n int) string {
	q.Del("page")
	if n > 1 {
		q.Set("page", strconv.Itoa(n))
	}
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

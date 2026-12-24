// Package web holds the dashboard's templates and static files, embedded in
// the server binary.
package web

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"time"
)

//go:embed templates/*.html static/*
var files embed.FS

// UI renders pages.
type UI struct {
	pages  map[string]*template.Template
	static http.Handler
}

// New parses every page together with the shared layout.
func New() (*UI, error) {
	funcs := template.FuncMap{
		"ago":      Ago,
		"until":    Until,
		"kb":       KB,
		"pct":      Pct,
		"duration": Duration,
		"join":     strings.Join,
		"date":     func(t time.Time) string { return t.Local().Format("2006-01-02 15:04") },
		"isZero":   func(t time.Time) bool { return t.IsZero() },
		"inc":      func(i int) int { return i + 1 },
		// dict builds a map for passing several values to a template.
		"dict": func(kv ...any) map[string]any {
			m := map[string]any{}
			for i := 0; i+1 < len(kv); i += 2 {
				k, _ := kv[i].(string)
				m[k] = kv[i+1]
			}
			return m
		},
		"list": func(v ...string) []string { return v },
		"has":  func(l []string, v string) bool { return slices.Contains(l, v) },
		"div":  func(a, b int) int { return a / b },
		"bytes": func(n int64) string {
			switch {
			case n >= 1<<40:
				return fmt.Sprintf("%.1f TiB", float64(n)/(1<<40))
			case n >= 1<<30:
				return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
			case n >= 1<<20:
				return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
			case n >= 1<<10:
				return fmt.Sprintf("%.0f KiB", float64(n)/(1<<10))
			}
			return fmt.Sprintf("%d B", n)
		},
		"durationShort": func(d time.Duration) string {
			if d <= 0 {
				return "–"
			}
			return d.String()
		},
		// whole prints an optional number (nil: nothing).
		"whole": func(f *float64) string {
			if f == nil {
				return ""
			}
			return fmt.Sprintf("%.0f", *f)
		},
		// clip shortens a text to n characters.
		"clip": func(v string, n int) string {
			if r := []rune(v); len(r) > n {
				return string(r[:n]) + "…"
			}
			return v
		},
		"sub": func(a, b int64) int64 { return a - b },
		"add": func(a, b int) int { return a + b },
	}
	ui := &UI{pages: map[string]*template.Template{}}
	names, err := fs.Glob(files, "templates/*.html")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		base := strings.TrimSuffix(strings.TrimPrefix(n, "templates/"), ".html")
		if base == "layout" {
			continue
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(files, "templates/layout.html", n)
		if err != nil {
			return nil, fmt.Errorf("web: parse %s: %w", n, err)
		}
		ui.pages[base] = t
	}
	sub, _ := fs.Sub(files, "static")
	fsrv := http.StripPrefix("/static/", http.FileServer(http.FS(sub)))
	// Files only: no directory listings.
	ui.static = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		fsrv.ServeHTTP(w, r)
	})
	return ui, nil
}

// Static serves /static/*.
func (ui *UI) Static() http.Handler { return ui.static }

// Render executes a page with the layout ("layout.html"), or only the named
// block when block is not empty (for partial refreshes).
func (ui *UI) Render(w http.ResponseWriter, code int, page, block string, data any) {
	t, ok := ui.pages[page]
	if !ok {
		http.Error(w, "unknown page "+page, http.StatusInternalServerError)
		return
	}
	name := "layout.html"
	if block != "" {
		name = block
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, "template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = buf.WriteTo(w)
}

// Ago renders a past time as "42s ago", "5m ago", "3h ago", "2d ago".
func Ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return Duration(time.Since(t)) + " ago"
}

// Until renders a future time as "in 12d", or "expired 3d ago".
func Until(t time.Time) string {
	if t.IsZero() {
		return "–"
	}
	d := time.Until(t)
	if d < 0 {
		return "expired " + Duration(-d) + " ago"
	}
	return "in " + Duration(d)
}

// Duration renders a duration in its largest whole unit.
func Duration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

// KB renders a size given in KiB.
func KB(kb int64) string {
	f := float64(kb)
	for _, u := range []string{"KiB", "MiB", "GiB", "TiB"} {
		if f < 1024 || u == "TiB" {
			if f < 10 {
				return fmt.Sprintf("%.1f %s", f, u)
			}
			return fmt.Sprintf("%.0f %s", f, u)
		}
		f /= 1024
	}
	return ""
}

// Pct returns used/total as a whole percentage, given total and available.
func Pct(total, avail int64) int {
	if total <= 0 {
		return 0
	}
	return int((total - avail) * 100 / total)
}

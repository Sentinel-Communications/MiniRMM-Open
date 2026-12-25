package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// asset is a static file, with a compressed copy if that is smaller.
type asset struct {
	typ, tag string // tag: of its content
	body, gz []byte
}

var assetTypes = map[string]string{
	".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml",
	".png": "image/png", ".ico": "image/x-icon",
}

func loadAssets() (map[string]asset, error) {
	out := map[string]asset{}
	err := fs.WalkDir(files, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		a := asset{typ: assetTypes[path.Ext(p)]}
		if a.typ == "" {
			a.typ = "text/plain; charset=utf-8" // licenses and checksums
		}
		if a.body, err = fs.ReadFile(files, p); err != nil {
			return err
		}
		sum := sha256.Sum256(a.body)
		a.tag = hex.EncodeToString(sum[:8])
		var z bytes.Buffer
		w, _ := gzip.NewWriterLevel(&z, gzip.BestCompression)
		_, _ = w.Write(a.body)
		if err := w.Close(); err != nil {
			return err
		}
		if z.Len() < len(a.body)*9/10 {
			a.gz = z.Bytes()
		}
		out[strings.TrimPrefix(p, "static/")] = a
		return nil
	})
	return out, err
}

// staticURL is a static file's address. It changes with the file, so a
// browser keeps its copy for good and still gets the new one after an
// upgrade.
func (ui *UI) staticURL(name string) (string, error) {
	a, ok := ui.assets[name]
	if !ok {
		return "", fmt.Errorf("no static file %s", name)
	}
	return "/static/" + name + "?v=" + a.tag, nil
}

func (ui *UI) serveStatic(w http.ResponseWriter, r *http.Request) {
	a, ok := ui.assets[strings.TrimPrefix(r.URL.Path, "/static/")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", a.typ)
	h.Set("Vary", "Accept-Encoding")
	if r.URL.Query().Get("v") == a.tag {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "no-cache") // ask each time whether it changed
	}
	body, tag := a.body, a.tag
	if a.gz != nil && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		h.Set("Content-Encoding", "gzip")
		body, tag = a.gz, a.tag+"-gz"
	}
	h.Set("ETag", `"`+tag+`"`)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
}

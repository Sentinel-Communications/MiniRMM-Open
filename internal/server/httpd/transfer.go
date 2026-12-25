package httpd

import (
	"io"
	"net/http"
	"time"
)

// Big transfers. The listeners give every request and every answer 60
// seconds, too little for a binary over a slow line. These two limit the
// silence instead: a transfer goes on as long as data flows.
var ( // tests shorten them
	transferQuiet = time.Minute     // nothing moved for this long: over
	transferStep  = 5 * time.Second // how often the limit moves on
)

const transferMax = 2 * time.Hour // nobody holds a connection for longer

// deadline is a transfer's limit; more moves it on.
type deadline struct {
	rc     *http.ResponseController
	upload bool
	end    time.Time
	next   time.Time
}

func newDeadline(w http.ResponseWriter, upload bool) *deadline {
	d := &deadline{rc: http.NewResponseController(w), upload: upload, end: time.Now().Add(transferMax)}
	d.more()
	return d
}

func (d *deadline) more() {
	now := time.Now()
	if now.Before(d.next) {
		return
	}
	d.next = now.Add(transferStep)
	t := now.Add(transferQuiet + transferStep)
	if t.After(d.end) {
		t = d.end
	}
	if d.upload {
		_ = d.rc.SetReadDeadline(t)
	}
	_ = d.rc.SetWriteDeadline(t) // of an upload's answer too
}

// limitBody lets h read a big upload of at most n bytes.
func limitBody(n int64, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = uploadBody{http.MaxBytesReader(w, r.Body, n), newDeadline(w, true)}
		h.ServeHTTP(w, r)
	})
}

type uploadBody struct {
	io.ReadCloser
	d *deadline
}

func (b uploadBody) Read(p []byte) (int, error) {
	b.d.more()
	return b.ReadCloser.Read(p)
}

// downloadTo returns a writer for a big answer.
func downloadTo(w http.ResponseWriter) io.Writer { return downloadBody{w, newDeadline(w, false)} }

type downloadBody struct {
	w io.Writer
	d *deadline
}

func (b downloadBody) Write(p []byte) (int, error) {
	b.d.more()
	return b.w.Write(p)
}

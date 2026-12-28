package httpd

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/notify"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const (
	alertsPerPass = 500
	// combineOver: more alerts of one kind than this, due at once on one
	// channel, become one message. When the network between the server and
	// hundreds of hosts fails, nobody wants a message for each, and ntfy or
	// Discord would refuse most of them.
	combineOver = 10
	// After that many messages of one kind on a channel, the rest waits
	// for the end of the hour, or of 5 minutes if it has high priority.
	paceLong  = time.Hour
	paceShort = 5 * time.Minute
)

var ( // tests shorten them
	sendMax    = 40 * time.Second // one message
	sendBudget = 30 * time.Second // one channel's messages in one pass
)

// sending is an alert in a pass, until every channel has dealt with it.
type sending struct {
	a     *store.Alert
	left  int                  // channels still at it
	later map[string]time.Time // channels that didn't try, and when they will
	errs  []string
}

// pace is how much one channel has heard of one kind of alert lately. A
// security update reaches thousands of hosts within hours, each at another
// minute, and a bad line can come and go all night: after combineOver
// messages the rest waits and comes as one. Urgent alerts never wait.
type pace struct {
	from, until time.Time
	sent, held  int
	full        bool // many had to wait the last time: now they all do
	begun       bool // the pass it started with is over
}

// paceOf returns the current stretch of a channel and a kind, a new one if
// the last is over. Only one goroutine at a time sends on a channel.
func (s *Server) paceOf(id string, a *store.Alert, now time.Time) *pace {
	every := paceLong
	switch a.Priority {
	case notify.PriorityUrgent:
		return nil
	case notify.PriorityHigh:
		every = paceShort
	}
	s.paceMu.Lock()
	defer s.paceMu.Unlock()
	key := [2]string{id, a.Type}
	p := s.paces[key]
	if p == nil || !now.Before(p.until) {
		p = &pace{from: now, until: now.Add(every), full: p != nil && p.held > combineOver}
		s.paces[key] = p
	}
	return p
}

// sendDue sends the alerts that are due. The channels work side by side,
// and one that doesn't answer is left alone for the rest of the pass, so it
// holds up neither the other channels nor the next checks for long.
func (s *Server) sendDue(ctx context.Context, now time.Time) error {
	due, err := s.st.DueAlerts(ctx, now, alertsPerPass)
	if err != nil || len(due) == 0 {
		return err
	}
	sets, err := s.alertSets(ctx)
	if err != nil {
		return err
	}
	var mu sync.Mutex // guards every sending and its alert
	finish := func(d *sending) {
		a := d.a
		if len(d.errs) > 0 || len(d.later) == 0 {
			a.Attempts++
		}
		slices.Sort(d.errs)
		a.LastError = strings.Join(d.errs, "; ")
		var next time.Time // when a channel has something to do again
		failed := false
		for id, st := range a.Deliveries {
			at, later := d.later[id]
			if st == store.DeliveryPending && !later {
				if a.Attempts >= maxSendAttempts {
					st = store.DeliveryFailed
					a.Deliveries[id] = st
				} else {
					at = now.Add(time.Minute << (a.Attempts - 1)) // 1, 2, 4, 8 minutes
				}
			}
			if st == store.DeliveryPending && (next.IsZero() || at.Before(next)) {
				next = at
			}
			failed = failed || st == store.DeliveryFailed
		}
		switch {
		case !next.IsZero():
			a.DueAt = next
		case failed:
			a.State = store.AlertFailed
		default:
			a.State, a.SentAt = store.AlertSent, now
		}
		if a.LastError != "" {
			s.log.Warn("alert delivery", "alert", a.ID, "type", a.Type, "attempt", a.Attempts, "err", a.LastError)
		}
		if err := s.st.SaveDelivery(ctx, a); err != nil && ctx.Err() == nil {
			s.log.Error("saving an alert's delivery", "alert", a.ID, "err", err)
		}
	}
	// done records what one channel did for one alert: sent it, failed, or
	// left it for later.
	done := func(d *sending, id string, later time.Time, err error) {
		mu.Lock()
		defer mu.Unlock()
		d.left--
		switch {
		case !later.IsZero():
			if d.later == nil {
				d.later = map[string]time.Time{}
			}
			d.later[id] = later
		case err == nil:
			d.a.Deliveries[id] = store.DeliverySent
		default:
			d.errs = append(d.errs, err.Error())
			if errors.Is(err, errChannelGone) {
				d.a.Deliveries[id] = store.DeliveryFailed // no point in retrying
			}
		}
		if d.left == 0 {
			finish(d)
		}
	}

	// Whose settings a channel is in comes first: names repeat there.
	type place struct {
		c  *alertSettings
		id string
	}
	byChannel := map[place][]*sending{}
	for _, a := range due {
		quietEnd, quiet := sets.of(a.Tenant).quietUntil(now)
		if quiet && a.Priority != notify.PriorityUrgent && a.Type != alertTest {
			a.DueAt = quietEnd // held until quiet hours end
			if err := s.st.SaveDelivery(ctx, a); err != nil {
				return err
			}
			continue
		}
		d := &sending{a: a}
		for id, st := range a.Deliveries {
			if st == store.DeliveryPending {
				d.left++
				c, _ := sets.channel(a.Tenant, id)
				byChannel[place{c, id}] = append(byChannel[place{c, id}], d)
			}
		}
		if d.left == 0 { // can't be, but would come back in every pass
			finish(d)
		}
	}
	var wg sync.WaitGroup
	for at, list := range byChannel {
		wg.Go(func() {
			s.safely("alert channel", func() {
				s.sendOn(ctx, sets, at.c, at.id, list, now, func(d *sending, later time.Time, err error) { done(d, at.id, later, err) })
			})
		})
	}
	wg.Wait()
	if len(due) == alertsPerPass { // there are more
		s.kickAlerts()
	}
	return nil
}

var errChannelGone = errors.New("the channel was deleted")

// sendOn sends one channel's alerts, oldest first.
func (s *Server) sendOn(ctx context.Context, sets *alertSets, c *alertSettings, id string, list []*sending, now time.Time, done func(d *sending, later time.Time, err error)) {
	ch := c.channel(id)
	var snd notify.Sender
	var down error // no point in going on in this pass
	switch {
	case ch == nil:
		down = fmt.Errorf("%s: %w", id, errChannelGone)
	case !ch.Enabled:
		down = fmt.Errorf("%s is turned off", ch.Name)
	default:
		var err error
		if snd, err = s.sender(ch); err != nil {
			down = fmt.Errorf("%s: %w", ch.Name, err)
		}
	}
	// Programs get every alert; people get many of a kind in one message.
	kinds := map[string][]*sending{}
	if ch != nil && (ch.Webhook == nil || ch.Webhook.Format != notify.FormatJSON) {
		for _, d := range list {
			if d.a.Type != alertTest {
				kinds[d.a.Type] = append(kinds[d.a.Type], d)
			}
		}
	}
	handled := map[*sending]bool{}
	paces := map[string]*pace{}
	for typ, k := range kinds {
		p := s.paceOf(id, k[0].a, now)
		if p == nil || down != nil {
			continue
		}
		paces[typ] = p
		first := !p.begun
		p.begun = true
		if first || !p.full && p.sent < combineOver {
			continue
		}
		kinds[typ] = nil
		for _, d := range k {
			if d.a.CreatedAt.Unix() < p.from.Unix() { // has waited
				kinds[typ] = append(kinds[typ], d)
				continue
			}
			p.held++
			handled[d] = true
			done(d, p.until, nil)
		}
	}
	end := time.Now().Add(sendBudget)
	for _, d := range list {
		if handled[d] {
			continue
		}
		together, p := []*sending{d}, paces[d.a.Type]
		before := 0
		if p != nil {
			before = p.sent
		}
		if k := kinds[d.a.Type]; len(k) > 1 && before+len(k) > combineOver && !handled[k[0]] {
			together = k
		}
		var later time.Time
		err := down
		switch {
		case down != nil:
		case ctx.Err() != nil || time.Now().After(end):
			later = now // the next pass
			s.kickAlerts()
		default:
			if p != nil {
				p.sent++
			}
			sctx, cancel := context.WithTimeout(ctx, sendMax)
			err = snd.Send(sctx, s.messageFor(ctx, sets, c, together))
			cancel()
			if ctx.Err() != nil && err != nil {
				later = now // the server is stopping: not the channel's fault
			} else if notify.Down(err) {
				down = err
			}
		}
		for _, d := range together {
			handled[d] = true
			done(d, later, err)
		}
	}
}

// messageFor builds one message for one alert, or for many of a kind.
func (s *Server) messageFor(ctx context.Context, sets *alertSets, c *alertSettings, list []*sending) notify.Message {
	m := s.alertMessage(ctx, list[0].a)
	title := func(a *store.Alert, t string) string {
		if n := sets.label(c, a.Tenant); n != "" {
			return "[" + n + "] " + t
		}
		return t
	}
	m.Title, m.Tenant = title(list[0].a, m.Title), sets.label(c, list[0].a.Tenant)
	if len(list) == 1 {
		return m
	}
	const lines = 100
	var b strings.Builder
	first, last := list[0].a.CreatedAt, list[0].a.CreatedAt
	for _, d := range list {
		if d.a.CreatedAt.Before(first) {
			first = d.a.CreatedAt
		}
		if d.a.CreatedAt.After(last) {
			last = d.a.CreatedAt
		}
	}
	if last.Sub(first) < 2*time.Minute {
		fmt.Fprintf(&b, "%d alerts at once:\n", len(list))
	} else {
		fmt.Fprintf(&b, "%d alerts since %s:\n", len(list), first.In(c.location()).Format("15:04"))
	}
	for i, d := range list {
		// Room for the last line: ntfy and Discord take 3,900 bytes.
		line := title(d.a, d.a.Title)
		if i == lines || b.Len()+len(line) > 3700 {
			fmt.Fprintf(&b, "\n… and %d more, on the Alerts page", len(list)-i)
			break
		}
		b.WriteString("\n" + line)
	}
	m.Title = fmt.Sprintf("%s, and %d more", title(list[0].a, list[0].a.Title), len(list)-1)
	if slices.ContainsFunc(list, func(d *sending) bool { return d.a.Tenant != list[0].a.Tenant }) {
		m.Tenant = ""
	}
	m.Body, m.HTML = b.String(), ""
	m.URL = strings.TrimRight(s.dashboardURL(c), "/") + "/alerts"
	m.Count, m.AlertID, m.HostID, m.Host, m.Group = len(list), 0, "", "", ""
	return m
}

// kickAlerts wakes the alert worker.
func (s *Server) kickAlerts() {
	select {
	case s.alertKick <- struct{}{}:
	default:
	}
}

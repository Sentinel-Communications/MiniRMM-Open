//go:build linux

// Command loadtest measures how many agents a MiniRMM server can look after
// on this machine: real agent connections with made-up hosts behind them.
// It works on a server of its own in -dir, never on an installed one.
//
//	go build -o /tmp/loadtest ./internal/loadtest
//	loadtest -dir /var/tmp/load setup          # config, admin session, enrollment token
//	minirmm-server serve -config /var/tmp/load/server.yaml &
//	loadtest -dir /var/tmp/load -hosts 1000 enroll   # and the first scan and inventory
//	loadtest -dir /var/tmp/load history              # a month of graphs, while the server is stopped
//	loadtest -dir /var/tmp/load -hosts 1000 -pid PID -secs 330 run
//	loadtest -dir /var/tmp/load -pid PID pages /hosts /inventory
//
// Measure with a month of history: writing to a big database costs more.
// And for longer than 5 minutes, or the check-ins that are written every 5
// minutes are missing.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	agentcfg "github.com/sentinel-communications/minirmm-open/internal/agent/config"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/config"
	"github.com/sentinel-communications/minirmm-open/internal/server/pki"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const (
	adminAddr = "127.0.0.1:28443"
	agentAddr = "127.0.0.1:28444"
	interval  = 60 * time.Second // between check-ins
)

var (
	dir    = flag.String("dir", "", "folder of the test server")
	hosts  = flag.Int("hosts", 100, "how many hosts")
	secs   = flag.Int("secs", 60, "how long to run")
	pid    = flag.Int("pid", 0, "the test server's process, to measure it")
	signal = flag.Bool("signal", false, "agents also wait for console requests, as with consoles on")
	speed  = flag.Float64("speed", 1, "check in this many times as often")
	quiet  = slog.New(slog.NewTextHandler(io.Discard, nil))
)

// saved is what setup leaves for the other commands.
type saved struct{ Token, Session, CA string }

func main() {
	log.SetFlags(0)
	flag.Parse()
	if *dir == "" {
		log.Fatal("-dir is needed")
	}
	var err error
	switch flag.Arg(0) {
	case "setup":
		err = setup()
	case "enroll":
		err = enroll()
	case "history":
		err = history()
	case "run":
		err = run()
	case "pages":
		err = pages(flag.Args()[1:])
	default:
		err = errors.New("setup, enroll, history, run or pages?")
	}
	if err != nil {
		log.Fatal(err)
	}
}

func setup() error {
	if l, _ := os.ReadDir(*dir); len(l) > 0 {
		return fmt.Errorf("%s is not empty", *dir)
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	text := fmt.Sprintf("data_dir: %s\nadmin_listen: %q\nagent_listen: %q\nhostname: loadtest\nips: [127.0.0.1]\nca_permitted_nets: [127.0.0.0/8]\n", *dir, adminAddr, agentAddr)
	file := filepath.Join(*dir, "server.yaml")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		return err
	}
	cfg, err := config.Load(file)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(*dir, "minirmm.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	ca, _, err := pki.LoadOrCreate(filepath.Join(*dir, "pki"), pki.Options{PermittedDNS: cfg.CAPermittedDNS, PermittedNets: cfg.PermittedNets()})
	if err != nil {
		return err
	}
	ctx := store.AsServer(context.Background())
	if err := st.CreateUser(ctx, "admin", "!"); err != nil {
		return err
	}
	u, err := st.GetUser(ctx, "admin")
	if err != nil {
		return err
	}
	var s saved
	if s.Session, _, err = st.CreateSession(ctx, u.ID, "127.0.0.1", 30*24*time.Hour, true); err != nil {
		return err
	}
	if s.Token, _, err = st.CreateEnrollToken(ctx, "loadtest", 0, 1_000_000, 30*24*time.Hour, "loadtest"); err != nil {
		return err
	}
	s.CA = ca.RootFingerprint()
	b, _ := json.Marshal(s)
	return os.WriteFile(filepath.Join(*dir, "loadtest.json"), b, 0o600)
}

func load() (s saved, err error) {
	b, err := os.ReadFile(filepath.Join(*dir, "loadtest.json"))
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	return s, err
}

func agent(s saved, i int) (*client.Client, error) {
	cfg := agentcfg.Defaults()
	cfg.Server, cfg.CAFingerprint = agentAddr, s.CA
	cfg.StateDir = filepath.Join(*dir, "agents", strconv.Itoa(i))
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	return client.New(&cfg, quiet)
}

// facts are what host i says about itself, a little different every time.
func facts(i int) api.Facts {
	r := func(lo, hi int64) int64 { return lo + rand.Int64N(hi-lo) }
	return api.Facts{
		Hostname: fmt.Sprintf("host%05d", i), OSID: "debian", OSVersion: "13", OSPretty: "Debian GNU/Linux 13 (trixie)",
		Kernel: "6.12.57+deb13-amd64", Arch: "amd64", Virt: "kvm", Role: api.RoleGuest, MachineID: fmt.Sprintf("%032x", i),
		SMBIOSUUID: fmt.Sprintf("%08x-0000-4000-8000-000000000000", i),
		IPs:        []string{fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255), "fd00::1234:5678:9abc:def0"},
		MACs:       []string{fmt.Sprintf("bc:24:11:%02x:%02x:%02x", i>>16&255, i>>8&255, i&255)},
		UptimeSec:  r(1e5, 1e6), Load1: rand.Float64(), Load5: rand.Float64(), Load15: rand.Float64(),
		MemTotalKB: 4e6, MemAvailKB: r(2e6, 3e6), DiskTotalKB: 3e7, DiskAvailKB: r(1.9e7, 2e7), AgentVersion: "0.21.0", AgentTime: time.Now(),
		Console: "root", ConsoleMode: api.ConsoleAuto, ScriptsMode: api.ScriptsAuto, CPUs: 4, ServicesKnown: true,
		Disks: []api.DiskUse{{Mount: "/", FS: "ext4", TotalKB: 3e7, AvailKB: r(1.9e7, 2e7)}, {Mount: "/boot", FS: "ext4", TotalKB: 1e6, AvailKB: 7e5}, {Mount: "/srv", FS: "xfs", TotalKB: 1e8, AvailKB: r(5e7, 6e7)}},
	}
}

// inventory: 600 packages, most of them the same everywhere.
func inventory(i int) *api.Inventory {
	inv := &api.Inventory{CollectedAt: time.Now(), Manager: "dpkg", Sources: true,
		Hardware: api.Hardware{Vendor: "QEMU", Model: "Standard PC (Q35 + ICH9, 2009)", CPU: "x86-64-v3", Cores: 4, MemoryKB: 4e6}}
	for k := range 600 {
		v := fmt.Sprintf("%d.%d-%d", k%7, k, 1+(i%3)*(k%5/4))
		inv.Software = append(inv.Software, api.Software{Name: fmt.Sprintf("package-name-%d", k), Version: v, Source: fmt.Sprintf("source-%d", k/2), SourceVersion: v})
	}
	if i%4 == 0 {
		inv.Docker = true
		for k := range 6 {
			inv.Containers = append(inv.Containers, api.Container{Name: fmt.Sprintf("app%d", k), Image: fmt.Sprintf("docker.io/library/image%d:latest", k), State: "running",
				Project: fmt.Sprintf("project%d", k/2), Digests: []string{"sha256:" + strings.Repeat("0", 64)}, CanUpdate: true})
		}
	}
	return inv
}

func scan(i int) *api.ScanReport {
	r := &api.ScanReport{Manager: "apt", ScannedAt: time.Now(), SecurityKnown: true}
	for k := range 12 {
		r.Packages = append(r.Packages, api.PackageUpdate{Name: fmt.Sprintf("package-name-%d", k*(1+i%5)), Arch: "amd64", Action: "upgrade", Current: "1.0-1", Available: "1.0-2", Repo: "Debian:13/stable", Security: k < 3})
	}
	return r
}

// each runs f for every host, some at a time.
func each(n int, f func(i int) error) error {
	var wg sync.WaitGroup
	var failed atomic.Pointer[error]
	next := make(chan int)
	for range 8 {
		wg.Go(func() {
			for i := range next {
				if err := f(i); err != nil {
					err = fmt.Errorf("host %d: %w", i, err)
					failed.CompareAndSwap(nil, &err)
				}
			}
		})
	}
	for i := 0; i < n && failed.Load() == nil; i++ {
		next <- i
	}
	close(next)
	wg.Wait()
	if p := failed.Load(); p != nil {
		return *p
	}
	return nil
}

func enroll() error {
	s, err := load()
	if err != nil {
		return err
	}
	ctx := store.AsServer(context.Background())
	clients := make([]*client.Client, *hosts)
	step := func(name string, f func(i int, c *client.Client) error) error {
		m := measure()
		began := time.Now()
		var n atomic.Int32
		err := each(*hosts, func(i int) error {
			if clients[i] == nil {
				return nil
			}
			n.Add(1)
			return f(i, clients[i])
		})
		if n.Load() > 0 {
			d := time.Since(began)
			log.Printf("%-12s %6d in %6.1fs  %s", name, n.Load(), d.Seconds(), m.since(int(n.Load())))
		}
		return err
	}
	for i := range clients {
		c, err := agent(s, i)
		if err != nil {
			return err
		}
		if c.Identity() == nil {
			clients[i] = c
		}
	}
	if err := step("enroll", func(i int, c *client.Client) error { _, err := c.Enroll(ctx, s.Token, facts(i)); return err }); err != nil {
		return err
	}
	if err := step("check in", func(i int, c *client.Client) error { _, err := c.Checkin(ctx, facts(i)); return err }); err != nil {
		return err
	}
	if err := step("scan", func(i int, c *client.Client) error { return c.SendScan(ctx, scan(i)) }); err != nil {
		return err
	}
	return step("inventory", func(i int, c *client.Client) error { return c.SendInventory(ctx, inventory(i)) })
}

// history gives every host that has none yet a month of graphs, which are
// most of a server's database.
func history() error {
	st, err := store.Open(filepath.Join(*dir, "minirmm.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	agents, err := st.ListAgents(store.AsServer(context.Background()))
	if err != nil {
		return err
	}
	for _, a := range agents {
		if _, err := st.DB().Exec(`WITH RECURSIVE k(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM k WHERE n < 359),
			steps(step, count) AS (VALUES (900, 103), (7200, 359))
			INSERT INTO agent_metrics (agent_id, step, at, metric, n, total, peak)
			SELECT ?1, step, unixepoch() / step * step - n * step, m.value, step / 60, step / 60 * 40.0, 60.0
			FROM steps, k, json_each('["disk:/","disk:/boot","disk:/srv","load","mem"]') m
			WHERE n <= count AND NOT EXISTS (SELECT 1 FROM agent_metrics WHERE agent_id = ?1 AND step = 7200 AND at < unixepoch() - 86400)
			ORDER BY step, 3, 4`, a.ID); err != nil {
			return err
		}
	}
	return nil
}

// run plays all hosts: a check-in a minute each, spread evenly, a scan every
// 6 hours and an inventory a day.
func run() error {
	s, err := load()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(store.AsServer(context.Background()))
	defer cancel()
	var mu sync.Mutex
	took := map[string][]time.Duration{}
	errs := map[string]int{}
	var on atomic.Bool
	call := func(name string, f func() error) {
		began := time.Now()
		err := f()
		if !on.Load() || ctx.Err() != nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			errs[name+": "+err.Error()]++
			return
		}
		took[name] = append(took[name], time.Since(began))
	}
	every := time.Duration(float64(interval) / *speed)
	for i := range *hosts {
		c, err := agent(s, i)
		if err != nil {
			return err
		}
		first := every * time.Duration(i) / time.Duration(*hosts)
		go func() {
			time.Sleep(first)
			t := time.NewTicker(every)
			defer t.Stop()
			for n := 0; ctx.Err() == nil; n++ {
				call("check-in", func() error { _, err := c.Checkin(ctx, facts(i)); return err })
				if n == 0 && *signal {
					go func() {
						for ctx.Err() == nil {
							if _, err := c.Signal(ctx); err != nil && ctx.Err() == nil {
								call("signal", func() error { return err })
								time.Sleep(time.Second)
							}
						}
					}()
				}
				if rand.IntN(360) == 0 {
					call("scan", func() error { return c.SendScan(ctx, scan(i)) })
				}
				if rand.IntN(1440) == 0 {
					call("inventory", func() error { return c.SendInventory(ctx, inventory(i)) })
				}
				select {
				case <-ctx.Done():
				case <-t.C:
				}
			}
		}()
	}
	start := measure()
	time.Sleep(every + 5*time.Second) // all connected
	if *signal {
		time.Sleep(every) // the second check-in needs a second connection
	}
	log.Printf("%d hosts connected   %s", *hosts, start.since(0))
	on.Store(true)
	m := measure()
	time.Sleep(time.Duration(*secs) * time.Second)
	on.Store(false)
	res := m.since(0)
	cancel()
	mu.Lock()
	defer mu.Unlock()
	log.Printf("%d hosts, %ds        %s", *hosts, *secs, res)
	for name, l := range took {
		slices.Sort(l)
		at := func(p float64) string { return l[int(p*float64(len(l)-1))].Round(100 * time.Microsecond).String() }
		log.Printf("  %-10s %6d  median %8s  99%% %8s  longest %8s", name, len(l), at(.5), at(.99), at(1))
	}
	for e, n := range errs {
		log.Printf("  %d x %s", n, e)
	}
	return nil
}

// pages opens dashboard pages, each a few times.
func pages(paths []string) error {
	s, err := load()
	if err != nil {
		return err
	}
	hc := &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // a test server on this machine
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, p := range paths {
		var best time.Duration
		var size, code int
		m := measure()
		const times = 3
		for range times {
			req, err := http.NewRequest(http.MethodGet, "https://"+adminAddr+p, nil)
			if err != nil {
				return err
			}
			req.Header.Set("Cookie", "__Host-minirmm="+s.Session)
			began := time.Now()
			resp, err := hc.Do(req)
			if err != nil {
				return err
			}
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				return err
			}
			if d := time.Since(began); best == 0 || d < best {
				best = d
			}
			size, code = len(b), resp.StatusCode
		}
		log.Printf("%-34s %d  %7.0f ms  %7.0f KB  %s", p, code, best.Seconds()*1000, float64(size)/1024, m.since(times))
	}
	return nil
}

// usage is what the server has used so far.
type usage struct {
	at      time.Time
	cpu     float64 // seconds
	written float64 // MB, to the disk
}

func measure() usage {
	u := usage{at: time.Now()}
	if *pid == 0 {
		return u
	}
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", *pid))
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	if len(f) > 12 {
		user, _ := strconv.ParseFloat(f[11], 64)
		sys, _ := strconv.ParseFloat(f[12], 64)
		u.cpu = (user + sys) / 100
	}
	file := fmt.Sprintf("/proc/%d/io", *pid) // cancelled: deleted before it got to the disk
	u.written = (field(file, "write_bytes:") - field(file, "cancelled_write_bytes:")) / 1e6
	return u
}

// since says what the server used since u; per: for how many requests.
func (u usage) since(per int) string {
	if *pid == 0 {
		return ""
	}
	n := measure()
	d := n.at.Sub(u.at).Seconds()
	out := fmt.Sprintf("server: cpu %4.1f%%, memory %4.0f MB (most %4.0f), disk %6.2f MB/s", (n.cpu-u.cpu)*100/d,
		field(fmt.Sprintf("/proc/%d/status", *pid), "VmRSS:")/1000, field(fmt.Sprintf("/proc/%d/status", *pid), "VmHWM:")/1000, (n.written-u.written)/d)
	if per > 0 {
		out += fmt.Sprintf(", cpu each %.1f ms", (n.cpu-u.cpu)*1000/float64(per))
	}
	return out
}

func field(file, name string) float64 {
	b, _ := os.ReadFile(file)
	for l := range strings.Lines(string(b)) {
		if f := strings.Fields(l); len(f) > 1 && f[0] == name {
			v, _ := strconv.ParseFloat(f[1], 64)
			return v
		}
	}
	return 0
}

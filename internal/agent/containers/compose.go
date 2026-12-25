package containers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
)

// What Docker Compose writes on the containers it makes.
const (
	labelProject = "com.docker.compose.project"
	labelService = "com.docker.compose.service"
	labelDir     = "com.docker.compose.project.working_dir"
	labelFiles   = "com.docker.compose.project.config_files"
	labelEnv     = "com.docker.compose.project.environment_file"
)

var projectRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,100}$`)

// project is a Compose project as its containers describe it.
type project struct {
	name, dir  string
	files, env []string
	services   []string // with a running container
}

// projectOf reads a project's files from a container's labels, or says why
// it can't be updated from here.
func projectOf(l map[string]string) (*project, error) {
	p := &project{name: l[labelProject], dir: l[labelDir]}
	switch {
	case p.name == "":
		return nil, errors.New("not started with Docker Compose")
	case !projectRE.MatchString(p.name):
		return nil, errors.New("its Compose project has an unusual name")
	case !filepath.IsAbs(p.dir) || l[labelFiles] == "":
		return nil, errors.New("Compose doesn't say where its files are")
	}
	for _, f := range strings.Split(l[labelFiles], ",") {
		if err := plainFile(f); err != nil {
			return nil, err
		}
		p.files = append(p.files, f)
	}
	if e := l[labelEnv]; e != "" {
		for _, f := range strings.Split(e, ",") {
			if err := plainFile(f); err != nil {
				return nil, err
			}
			p.env = append(p.env, f)
		}
	}
	if len(p.env) == 0 {
		// Compose reads .env by itself.
		if f := filepath.Join(p.dir, ".env"); exists(f) {
			if err := plainFile(f); err != nil {
				return nil, err
			}
		}
	}
	return p, nil
}

func exists(f string) bool {
	_, err := os.Lstat(f)
	return !errors.Is(err, os.ErrNotExist)
}

// plainFile: the update runs as root, so a file any account may write to is
// refused, and so is one in a folder where any account may replace it.
func plainFile(f string) error {
	fi, err := os.Stat(f)
	switch {
	case !filepath.IsAbs(f) || err != nil || !fi.Mode().IsRegular():
		return fmt.Errorf("its file %s isn't on this host (made by a tool such as Portainer?)", cut(f, 120))
	case fi.Mode().Perm()&0o002 != 0:
		return fmt.Errorf("any account may write to its file %s", cut(f, 120))
	}
	real, err := filepath.EvalSymlinks(f)
	if err != nil {
		return fmt.Errorf("its file %s can't be read", cut(f, 120))
	}
	for _, p := range []string{filepath.Clean(f), real} {
		for d := filepath.Dir(p); ; d = filepath.Dir(d) {
			fi, err := os.Stat(d)
			if err != nil {
				return fmt.Errorf("its folder %s can't be read", cut(d, 120))
			}
			// Sticky folders such as /tmp: others can't replace the file.
			if fi.Mode().Perm()&0o002 != 0 && fi.Mode()&os.ModeSticky == 0 {
				return fmt.Errorf("any account may write to its folder %s", cut(d, 120))
			}
			if d == filepath.Dir(d) {
				break
			}
		}
	}
	return nil
}

// checkRefs checks the files that Compose files pull in: include, extends
// and env_file. Paths with variables, and remote ones, can't be followed.
func checkRefs(files []string, projectDir string) error {
	type item struct{ file, dir string }
	var todo []item
	for _, f := range files {
		todo = append(todo, item{f, projectDir})
	}
	seen := map[string]bool{}
	for len(todo) > 0 {
		it := todo[0]
		todo = todo[1:]
		if seen[it.file] {
			continue
		}
		if len(seen) == 100 {
			return errors.New("its Compose files include too many others")
		}
		seen[it.file] = true
		if fi, err := os.Stat(it.file); err != nil || fi.Size() > 4<<20 {
			return fmt.Errorf("its file %s can't be read", cut(it.file, 120))
		}
		b, err := os.ReadFile(it.file)
		if err != nil {
			return fmt.Errorf("its file %s can't be read", cut(it.file, 120))
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return fmt.Errorf("its file %s isn't valid YAML", cut(it.file, 120))
		}
		if len(doc.Content) == 0 {
			continue
		}
		// ref checks one path; compose: it is a Compose file itself.
		ref := func(n *yaml.Node, compose bool) error {
			if n = plain(n); n == nil || n.Kind != yaml.ScalarNode || n.Value == "" || strings.Contains(n.Value, "$") || strings.Contains(n.Value, "://") || strings.HasPrefix(n.Value, "git@") {
				return nil
			}
			f := n.Value
			if !filepath.IsAbs(f) {
				f = filepath.Join(it.dir, f)
			}
			if !exists(f) {
				return nil // Compose says so itself, unless it is optional
			}
			if err := plainFile(f); err != nil {
				return err
			}
			if compose {
				todo = append(todo, item{f, filepath.Dir(f)})
			}
			return nil
		}
		root := doc.Content[0]
		for _, inc := range each(get(root, "include")) {
			paths, env := []*yaml.Node{inc}, []*yaml.Node(nil)
			if inc.Kind == yaml.MappingNode {
				paths, env = each(get(inc, "path")), each(get(inc, "env_file"))
			}
			for _, n := range paths {
				if err := ref(n, true); err != nil {
					return err
				}
			}
			for _, n := range env {
				if err := ref(n, false); err != nil {
					return err
				}
			}
		}
		services := plain(get(root, "services"))
		if services == nil || services.Kind != yaml.MappingNode {
			continue
		}
		for i := 1; i < len(services.Content); i += 2 {
			svc := services.Content[i]
			if err := ref(get(get(svc, "extends"), "file"), true); err != nil {
				return err
			}
			for _, n := range each(get(svc, "env_file")) {
				if n.Kind == yaml.MappingNode {
					n = get(n, "path")
				}
				if err := ref(n, false); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// plain follows a YAML alias.
func plain(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

// get returns a key's value, or nil.
func get(n *yaml.Node, key string) *yaml.Node { return getDeep(n, key, 5) }

// getDeep follows merges (<<) a few levels: they can be circular.
func getDeep(n *yaml.Node, key string, levels int) *yaml.Node {
	n = plain(n)
	if n == nil || n.Kind != yaml.MappingNode || levels == 0 {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return plain(n.Content[i+1])
		}
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Tag == "!!merge" {
			for _, m := range each(n.Content[i+1]) {
				if v := getDeep(m, key, levels-1); v != nil {
					return v
				}
			}
		}
	}
	return nil
}

// each returns a list's items, or the single value.
func each(n *yaml.Node) []*yaml.Node {
	n = plain(n)
	if n == nil {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		return []*yaml.Node{n}
	}
	out := make([]*yaml.Node, len(n.Content))
	for i, c := range n.Content {
		out[i] = plain(c)
	}
	return out
}

func (p *project) args(cmd ...string) []string {
	a := []string{"compose", "--project-name", p.name, "--project-directory", p.dir}
	for _, f := range p.files {
		a = append(a, "--file", f)
	}
	for _, f := range p.env {
		a = append(a, "--env-file", f)
	}
	return append(a, cmd...)
}

// Run runs docker with its output to w (tests replace it).
var Run = func(ctx context.Context, w io.Writer, dir string, args ...string) error {
	c := command.New(ctx, "docker", args...)
	c.Stdin, c.Stdout, c.Stderr = strings.NewReader(""), w, w
	c.Dir, c.Env = dir, dockerEnv
	return command.OK(c.Run())
}

// RunToEnd is Run for a command that replaces containers: cut off
// half-way, it leaves a service stopped.
var RunToEnd = func(ctx context.Context, w io.Writer, dir string, args ...string) error {
	c := exec.Command("docker", args...)
	c.Dir, c.Env = dir, dockerEnv
	_, code, err := command.Finish(ctx, c, w)
	if err == nil && code != 0 {
		err = fmt.Errorf("exit status %d", code)
	}
	return err
}

// The variables an admin's shell may have had are not here: Update refuses
// when Compose misses one.
var dockerEnv = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C.UTF-8",
	"COMPOSE_ANSI=never", "COMPOSE_PROGRESS=plain", "COMPOSE_MENU=false"}

// Settle is how long the containers get to stay up after an update.
var Settle = 45 * time.Second

// Update pulls the images of a Compose project's running services and
// recreates the containers whose image changed. Services that don't run are
// left alone. Nothing changes unless every image could be pulled. The old
// images stay.
func Update(ctx context.Context, name string, out io.Writer) error {
	if !projectRE.MatchString(name) {
		return errors.New("refused: not a Compose project name")
	}
	// The project's place comes from this host's own containers, never
	// from the server.
	find := func() (*project, []found, error) {
		all, err := inspect(ctx)
		if err != nil {
			return nil, nil, err
		}
		var p *project
		var mine []found
		for _, c := range all {
			if c.labels[labelProject] != name {
				continue
			}
			x, err := projectOf(c.labels)
			if err != nil {
				return nil, nil, fmt.Errorf("refused: %w", err)
			}
			if p == nil {
				p = x
			} else if p.dir != x.dir || !slices.Equal(p.files, x.files) {
				return nil, nil, errors.New("refused: its containers were started from different Compose files; run docker compose up -d on the host once")
			}
			mine = append(mine, c)
			if s := c.labels[labelService]; c.state == "running" && s != "" && !strings.HasPrefix(s, "-") && !slices.Contains(p.services, s) {
				p.services = append(p.services, s)
			}
		}
		if p == nil {
			return nil, nil, fmt.Errorf("refused: there is no Compose project %s on this host", name)
		}
		slices.Sort(p.services)
		return p, mine, nil
	}
	p, before, err := find()
	if err != nil {
		return err
	}
	if len(p.services) == 0 {
		return errors.New("refused: none of its containers is running")
	}
	if err := checkRefs(p.files, p.dir); err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	fmt.Fprintf(out, "Project %s in %s\nRunning services: %s\n", p.name, p.dir, strings.Join(p.services, ", "))

	var check strings.Builder
	if err := Run(ctx, &check, p.dir, p.args("config", "--quiet")...); err != nil {
		return fmt.Errorf("Compose doesn't accept the project's files; nothing was changed: %w\n%s", err, cut(check.String(), 2000))
	}
	if strings.Contains(check.String(), "variable is not set") {
		return fmt.Errorf("refused: Compose misses a variable and would leave it blank. Put it in the project's .env file. Nothing was changed.\n%s", cut(check.String(), 2000))
	}
	fmt.Fprintf(out, "\nPulling images...\n")
	if err := Run(ctx, out, p.dir, p.args(append([]string{"pull", "--ignore-buildable"}, p.services...)...)...); err != nil {
		return fmt.Errorf("pulling failed; nothing was changed: %w", err)
	}
	fmt.Fprintf(out, "\nStarting what changed...\n")
	if err := RunToEnd(ctx, out, p.dir, p.args(append([]string{"up", "--detach"}, p.services...)...)...); err != nil {
		return fmt.Errorf("docker compose up failed; the project may be partly updated: %w", err)
	}
	fmt.Fprintf(out, "\nWatching the containers for %s...\n", Settle)
	was := map[string]found{}
	for _, c := range before {
		was[c.name] = c
	}
	started, err := inspect(ctx)
	if err != nil {
		return err
	}
	restarts := map[string]int{}
	for _, c := range started {
		restarts[c.id] = c.restarts
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(Settle):
	}
	_, after, err := find()
	if err != nil {
		return err
	}
	var bad []string
	up, changed := map[string]bool{}, 0
	for _, c := range after {
		s := c.labels[labelService]
		if !slices.Contains(p.services, s) {
			continue
		}
		if c.state == "running" {
			up[s] = true
		}
		if n, ok := restarts[c.id]; ok && c.restarts > n {
			bad = append(bad, s+" keeps restarting")
		}
		if o, ok := was[c.name]; ok && o.image != c.image {
			changed++
			fmt.Fprintf(out, "  %s: new image\n", c.name)
		}
	}
	for _, s := range p.services {
		if !up[s] {
			bad = append(bad, s+" isn't running")
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("updated, but %s. The old images are still on the host", strings.Join(bad, ", "))
	}
	if changed == 0 {
		fmt.Fprintf(out, "Every running container already had the newest image.\n")
	} else {
		fmt.Fprintf(out, "%d updated, all running. The old images are still on the host (docker image prune removes them).\n", changed)
	}
	return nil
}

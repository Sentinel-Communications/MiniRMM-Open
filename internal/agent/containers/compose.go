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
	return p, nil
}

// plainFile: the update runs as root, so a file any account may write to is
// refused.
func plainFile(f string) error {
	fi, err := os.Stat(f)
	switch {
	case !filepath.IsAbs(f) || err != nil || !fi.Mode().IsRegular():
		return fmt.Errorf("its file %s isn't on this host (made by a tool such as Portainer?)", cut(f, 120))
	case fi.Mode().Perm()&0o002 != 0:
		return fmt.Errorf("any account may write to its file %s", cut(f, 120))
	}
	return nil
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
	c := exec.CommandContext(ctx, "docker", args...)
	c.Dir, c.Stdin, c.Stdout, c.Stderr = dir, strings.NewReader(""), w, w
	// The variables an admin's shell may have had are not here: Update
	// refuses when Compose misses one.
	c.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C.UTF-8",
		"COMPOSE_ANSI=never", "COMPOSE_PROGRESS=plain", "COMPOSE_MENU=false"}
	return c.Run()
}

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
	if err := Run(ctx, out, p.dir, p.args(append([]string{"up", "--detach"}, p.services...)...)...); err != nil {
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

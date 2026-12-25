package pvenode

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// TaskPoll is how often a Proxmox task is polled.
var TaskPoll = 2 * time.Second

// createTask runs `pvesh create path args` for an action that starts a
// Proxmox task, and returns its UPID.
// Names that reach pvesh come from the server, which the agent does not
// fully trust: they must not be able to change the API path or be read as
// options.
var (
	// Proxmox snapshot names: a letter, then letters, digits, _ and -, at
	// most 40; MiniRMM's own start with "minirmm-".
	snapNameRE = regexp.MustCompile(`^minirmm-[A-Za-z0-9_-]{1,32}$`)
	// Proxmox node names are host names.
	nodeNameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// ValidSnapName reports whether name is a MiniRMM snapshot name.
func ValidSnapName(name string) bool { return snapNameRE.MatchString(name) }

// ValidNodeName reports whether name can be a Proxmox node name.
func ValidNodeName(name string) bool { return nodeNameRE.MatchString(name) }

func (e Env) createTask(ctx context.Context, path string, args ...string) (string, error) {
	var upid string
	if err := e.pvesh(ctx, &upid, "create", path, args...); err != nil {
		return "", err
	}
	if !strings.HasPrefix(upid, "UPID:") {
		return "", fmt.Errorf("pvesh create %s: no task ID in the reply", path)
	}
	return upid, nil
}

// upidNode is the node a task runs on (the second field of the UPID).
func upidNode(upid string) string {
	p := strings.Split(upid, ":")
	if len(p) < 2 {
		return ""
	}
	return p[1]
}

// WaitTask polls a task until it stops, and returns an error unless it
// ended OK (or with warnings only).
func (e Env) WaitTask(ctx context.Context, upid string, out io.Writer) error {
	node := upidNode(upid)
	for {
		var st struct {
			Status     string `json:"status"`
			ExitStatus string `json:"exitstatus"`
		}
		if err := e.pvesh(ctx, &st, "get", "/nodes/"+node+"/tasks/"+upid+"/status"); err != nil {
			return err
		}
		if st.Status == "stopped" {
			if st.ExitStatus == "OK" || strings.HasPrefix(st.ExitStatus, "WARNINGS") {
				return nil
			}
			e.taskLog(ctx, node, upid, out)
			return errors.New(st.ExitStatus)
		}
		if err := e.Sleep(ctx, TaskPoll); err != nil {
			return fmt.Errorf("task %s still running: %w", upid, err)
		}
	}
}

// taskLog copies the last lines of a failed task's log into the output.
func (e Env) taskLog(ctx context.Context, node, upid string, out io.Writer) {
	var lines []struct {
		T string `json:"t"`
	}
	if e.pvesh(ctx, &lines, "get", "/nodes/"+node+"/tasks/"+upid+"/log", "--limit", "500") != nil {
		return
	}
	if len(lines) > 15 {
		lines = lines[len(lines)-15:]
	}
	for _, l := range lines {
		fmt.Fprintf(out, "    | %s\n", l.T)
	}
}

// guestNode finds where a guest is now.
func (e Env) guestNode(ctx context.Context, vmid int) (node, typ, status string, err error) {
	var res []struct {
		VMID   num    `json:"vmid"`
		Node   string `json:"node"`
		Type   string `json:"type"`
		Status string `json:"status"`
	}
	if err := e.pvesh(ctx, &res, "get", "/cluster/resources", "--type", "vm"); err != nil {
		return "", "", "", err
	}
	for _, r := range res {
		if int(r.VMID) != vmid {
			continue
		}
		if r.Status != "running" && r.Status != "stopped" && (r.Type == "qemu" || r.Type == "lxc") {
			// The list says "unknown" while pvestatd has not reported (a
			// node that just booted, for example): ask for this guest.
			var st struct {
				Status string `json:"status"`
			}
			path := fmt.Sprintf("/nodes/%s/%s/%d/status/current", r.Node, r.Type, vmid)
			if err := e.pvesh(ctx, &st, "get", path); err != nil {
				return "", "", "", err
			}
			r.Status = st.Status
		}
		return r.Node, r.Type, r.Status, nil
	}
	return "", "", "", fmt.Errorf("guest %d is not in the cluster", vmid)
}

// RunningGuests lists the guests that run on this node now, and says
// whether the node is in a cluster. The node itself is asked: the cluster's
// resource list can be seconds old, or incomplete.
func (e Env) RunningGuests(ctx context.Context) (clustered bool, guests []string, err error) {
	var status []struct {
		Type  string `json:"type"`
		Name  string `json:"name"`
		Local num    `json:"local"`
	}
	if err := e.pvesh(ctx, &status, "get", "/cluster/status"); err != nil {
		return true, nil, err
	}
	node := ""
	for _, s := range status {
		clustered = clustered || s.Type == "cluster"
		if s.Type == "node" && s.Local == 1 {
			node = s.Name
		}
	}
	if _, err := e.ReadFile("/etc/pve/corosync.conf"); err == nil {
		clustered = true
	}
	if node == "" {
		h, err := e.Hostname()
		if err != nil {
			return true, nil, err
		}
		node, _, _ = strings.Cut(h, ".")
	}
	for _, t := range []struct{ typ, label string }{{"qemu", "VM"}, {"lxc", "CT"}} {
		var list []struct {
			VMID   num    `json:"vmid"`
			Name   string `json:"name"`
			Status string `json:"status"`
		}
		if err := e.pvesh(ctx, &list, "get", "/nodes/"+node+"/"+t.typ); err != nil {
			return clustered, nil, err
		}
		for _, g := range list {
			if g.Status == "stopped" {
				continue
			}
			s := fmt.Sprintf("%s %d", t.label, int(g.VMID))
			if g.Name != "" {
				s += " (" + g.Name + ")"
			}
			guests = append(guests, s)
		}
	}
	sort.Strings(guests)
	return clustered, guests, nil
}

// Move runs one evacuation or move-back step. A guest already where the
// step would put it is left alone, so a step that is run again (after a
// server restart) does nothing twice.
func (e Env) Move(ctx context.Context, m api.PVEMove, out io.Writer) error {
	node, typ, status, err := e.guestNode(ctx, m.VMID)
	if err != nil {
		return err
	}
	if typ != "qemu" && typ != "lxc" {
		return fmt.Errorf("guest %d has unknown type %q", m.VMID, typ)
	}
	timeout := time.Duration(m.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Minute
	}
	mctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	base := fmt.Sprintf("/nodes/%s/%s/%d", node, typ, m.VMID)
	var upid string
	switch m.Action {
	case "migrate":
		if !ValidNodeName(m.Target) {
			return fmt.Errorf("refused: %q is not a node name", m.Target)
		}
		if node == m.Target {
			fmt.Fprintf(out, "%s %d is already on %s\n", typ, m.VMID, m.Target)
			return nil
		}
		args := []string{"--target", m.Target}
		if typ == "qemu" {
			if status == "running" {
				args = append(args, "--online", "1")
			}
			if m.WithLocalDisks {
				args = append(args, "--with-local-disks", "1")
			}
		} else if status == "running" {
			args = append(args, "--restart", "1", "--timeout", "180")
		}
		fmt.Fprintf(out, "migrating %s %d from %s to %s (%s)\n", typ, m.VMID, node, m.Target, strings.Join(args[2:], " "))
		upid, err = e.createTask(mctx, base+"/migrate", args...)
	case "shutdown":
		if status != "running" {
			fmt.Fprintf(out, "%s %d is already %s\n", typ, m.VMID, status)
			return nil
		}
		fmt.Fprintf(out, "shutting down %s %d on %s\n", typ, m.VMID, node)
		upid, err = e.createTask(mctx, base+"/status/shutdown", "--timeout", "180", "--forceStop", "1")
	case "start":
		if status == "running" {
			fmt.Fprintf(out, "%s %d is already running\n", typ, m.VMID)
			return nil
		}
		fmt.Fprintf(out, "starting %s %d on %s\n", typ, m.VMID, node)
		upid, err = e.createTask(mctx, base+"/status/start")
	default:
		return fmt.Errorf("unknown move action %q", m.Action)
	}
	if err != nil {
		return err
	}
	if err := e.WaitTask(mctx, upid, out); err != nil {
		return fmt.Errorf("%s of %s %d failed: %w", m.Action, typ, m.VMID, err)
	}
	fmt.Fprintf(out, "  done\n")
	return nil
}

// RunMoves runs the steps in order and stops at the first failure.
func (e Env) RunMoves(ctx context.Context, moves []api.PVEMove, out io.Writer) (done int, err error) {
	for _, m := range moves {
		if err := e.Move(ctx, m, out); err != nil {
			return done, err
		}
		done++
	}
	return done, nil
}

// Maintenance enters or leaves HA maintenance mode for the node. Entering
// waits until no HA guest is left on the node (the HA manager moves them).
func (e Env) Maintenance(ctx context.Context, node string, enable bool, out io.Writer) error {
	verb := "disable"
	if enable {
		verb = "enable"
	}
	fmt.Fprintf(out, "ha-manager crm-command node-maintenance %s %s\n", verb, node)
	o, errb, code, err := e.Run(ctx, "ha-manager", "crm-command", "node-maintenance", verb, node)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("ha-manager exited %d: %s", code, firstLine(string(errb)+string(o)))
	}
	if !enable {
		return nil
	}
	for {
		var ha []struct {
			SID string `json:"sid"`
		}
		if err := e.pvesh(ctx, &ha, "get", "/cluster/ha/resources"); err != nil {
			return err
		}
		var res []struct {
			VMID num    `json:"vmid"`
			Node string `json:"node"`
			Type string `json:"type"`
		}
		if err := e.pvesh(ctx, &res, "get", "/cluster/resources", "--type", "vm"); err != nil {
			return err
		}
		isHA := map[string]bool{}
		for _, h := range ha {
			isHA[h.SID] = true
		}
		var left []string
		for _, r := range res {
			sid := "vm:" + strconv.Itoa(int(r.VMID))
			if r.Type == "lxc" {
				sid = "ct:" + strconv.Itoa(int(r.VMID))
			}
			if r.Node == node && isHA[sid] {
				left = append(left, sid)
			}
		}
		if len(left) == 0 {
			fmt.Fprintf(out, "no HA guests left on %s\n", node)
			return nil
		}
		if err := e.Sleep(ctx, TaskPoll*3); err != nil {
			return fmt.Errorf("HA guests still on %s: %s", node, strings.Join(left, ", "))
		}
	}
}

// CephNoOut sets or unsets the noout flag.
func (e Env) CephNoOut(ctx context.Context, set bool, out io.Writer) error {
	verb := "unset"
	if set {
		verb = "set"
	}
	fmt.Fprintf(out, "ceph osd %s noout\n", verb)
	o, errb, code, err := e.Run(ctx, "ceph", "osd", verb, "noout")
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("ceph osd %s noout exited %d: %s", verb, code, firstLine(string(errb)+string(o)))
	}
	return nil
}

// Snapshot takes a snapshot of a guest on this node, without RAM state.
func (e Env) Snapshot(ctx context.Context, vmid int, name, desc string, out io.Writer) error {
	if !ValidSnapName(name) {
		return fmt.Errorf("refused: %q is not a MiniRMM snapshot name", name)
	}
	desc = strings.TrimLeft(strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, desc), "- ")
	if r := []rune(desc); len(r) > 200 {
		desc = string(r[:200])
	}
	node, typ, _, err := e.guestNode(ctx, vmid)
	if err != nil {
		return err
	}
	args := []string{"--snapname", name}
	if desc != "" {
		args = append(args, "--description", desc)
	}
	if typ == "qemu" {
		args = append(args, "--vmstate", "0")
	}
	fmt.Fprintf(out, "snapshot %s of %s %d on %s\n", name, typ, vmid, node)
	upid, err := e.createTask(ctx, fmt.Sprintf("/nodes/%s/%s/%d/snapshot", node, typ, vmid), args...)
	if err != nil {
		return err
	}
	return e.WaitTask(ctx, upid, out)
}

// DeleteSnapshot deletes one of MiniRMM's snapshots. One that is gone
// already, say deleted in Proxmox by hand, is no failure.
func (e Env) DeleteSnapshot(ctx context.Context, vmid int, name string, out io.Writer) error {
	if !ValidSnapName(name) {
		return fmt.Errorf("refused: %q is not a MiniRMM snapshot", name)
	}
	node, typ, _, err := e.guestNode(ctx, vmid)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "deleting snapshot %s of %s %d\n", name, typ, vmid)
	path := fmt.Sprintf("/nodes/%s/%s/%d/snapshot", node, typ, vmid)
	var upid string
	err = e.pvesh(ctx, &upid, "delete", path+"/"+name)
	if err == nil && strings.HasPrefix(upid, "UPID:") {
		err = e.WaitTask(ctx, upid, out)
	}
	if err == nil {
		return nil
	}
	var there []struct {
		Name string `json:"name"`
	}
	if e.pvesh(ctx, &there, "get", path) != nil || len(there) == 0 {
		return err // the list always has "current"
	}
	for _, s := range there {
		if s.Name == name {
			return err
		}
	}
	fmt.Fprintf(out, "it was gone already\n")
	return nil
}

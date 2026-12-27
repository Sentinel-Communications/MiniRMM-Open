package httpd

import (
	"slices"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// approvalChoice is a button for a decision on a host's updates.
type approvalChoice struct {
	Kind, Label, Class string
}

// approvalChoices are the decisions that would change something on a host.
// Once it is approved, more can be approved or the approval taken back, but
// not the same approved again: a button that stays looks as if it had done
// nothing.
func approvalChoices(status string, dec *store.Approval, p store.Policy, securityKnown bool, pkgs []store.Package) []approvalChoice {
	type key struct{ name, arch, action string }
	has := map[key]bool{}
	if status == "approved" {
		for _, t := range dec.Packages {
			has[key{t.Name, t.Arch, t.Action}] = true
		}
	}
	adds := func(kind string) bool {
		return slices.ContainsFunc(approvalPackages(kind, p, pkgs), func(t api.PackageUpdate) bool {
			return !has[key{t.Name, t.Arch, t.Action}]
		})
	}
	n := countApproval(p, pkgs)
	security := securityKnown && n.Security > 0 && adds(store.ApproveSecurity)
	var out []approvalChoice
	if adds(store.ApproveAll) {
		class := ""
		if security || status == "approved" {
			class = "ghost"
		}
		out = append(out, approvalChoice{store.ApproveAll, "Approve all", class})
	}
	if security {
		out = append(out, approvalChoice{store.ApproveSecurity, "Approve security", ""})
	}
	if n.Optional > 0 && adds(store.ApproveOptional) {
		out = append(out, approvalChoice{store.ApproveOptional, "Approve all + optional", "ghost"})
	}
	if status != "rejected" {
		out = append(out, approvalChoice{store.ApproveReject, "Reject", "bad"})
	}
	return out
}

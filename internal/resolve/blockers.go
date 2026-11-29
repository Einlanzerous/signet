package resolve

import (
	"fmt"
	"strings"

	"github.com/Einlanzerous/signet/internal/store"
)

// SIGNET_PAT is the one secret signet itself reads to talk to GitHub; deleting
// it would break every push, and nothing in the target tables says so.
const patProject, patName = "signet", "SIGNET_PAT"

// Reader is what the delete gate reads: secrets and targets. *store.Store and
// *store.Mutation both satisfy it. `signet delete` runs the gate twice — as a
// dry run through the Store, and again inside the transaction that deletes,
// through the Mutation — and it is this one function both times, so the
// preview cannot promise something the write then refuses, or the reverse.
type Reader interface {
	SecretLister
	ListTargets() ([]store.Target, error)
}

// DeleteBlockers lists everything that still delivers or reads sec, each worded
// with the fix. An empty list means nothing does and deletion would orphan no
// destination.
//
// The guard reads TARGETS, never a project name. A project that shares a name
// with a dead namesake can still own a secret with a live GitHub target (the
// imperium-loop shape), and a rule keyed on the project would have refused the
// orphan or allowed the live one.
//
// What counts as still delivering it:
//   - a gh-actions target on the secret itself;
//   - a file target in its project whose Keys hold it, or whose Retired list
//     does (the line is still in the file, awaiting a render);
//   - a rendered target in its project whose Keys hold it, or whose last push
//     delivered it (PushedKeys) — dropped from the set but still in the
//     destination until a sync lands;
//   - a derived secret composed from it;
//   - being signet/SIGNET_PAT.
func DeleteBlockers(r Reader, sec *store.Secret) ([]string, error) {
	var out []string
	ref := sec.Project + "/" + sec.Name

	if sec.Project == patProject && sec.Name == patName {
		out = append(out, ref+" is the credential signet itself uses to reach GitHub — every sync would fail without it")
	}

	targets, err := r.ListTargets()
	if err != nil {
		return nil, err
	}
	for _, t := range targets {
		switch t.Kind {
		case "gh-actions":
			if t.SecretID != sec.ID {
				continue
			}
			cfg, err := t.GHConfig()
			if err != nil {
				return nil, err
			}
			out = append(out, fmt.Sprintf("a GitHub target delivers it: %s (%s) — `signet target rm --secret %s --gh-repo %s`",
				cfg.Destination(), cfg.Scope(), ref, cfg.Repo))
		case "file":
			if t.Project != sec.Project {
				continue
			}
			cfg, err := t.FileConfig()
			if err != nil {
				return nil, err
			}
			switch {
			case cfg.Manages(sec.Name):
				out = append(out, fmt.Sprintf("file target %s manages it — `signet target rm-key --project %s --path %s --name %s`, then render",
					cfg.Path, sec.Project, cfg.Path, sec.Name))
			case cfg.Retires(sec.Name):
				out = append(out, fmt.Sprintf("file target %s still holds its retired line — `signet render --project %s` removes it",
					cfg.Path, sec.Project))
			}
		case "gh-render":
			if t.Project != sec.Project {
				continue
			}
			cfg, err := t.GHRenderConfig()
			if err != nil {
				return nil, err
			}
			pushed, err := t.PushedKeys()
			if err != nil {
				return nil, err
			}
			switch {
			case cfg.Manages(sec.Name):
				out = append(out, fmt.Sprintf("rendered target %s carries it — `signet target rm-key --project %s --gh-secret %s --name %s`",
					cfg.Destination(), sec.Project, cfg.SecretName, sec.Name))
			case containsKey(pushed, sec.Name):
				out = append(out, fmt.Sprintf("rendered target %s still holds it from the last push — deliver the shorter set: `signet sync --secret %s --allow-shrink`",
					cfg.Destination(), ref))
			}
		}
	}

	deps, err := Dependents(r, sec.Project, sec.Name)
	if err != nil {
		return nil, err
	}
	if len(deps) > 0 {
		names := make([]string, len(deps))
		for i, d := range deps {
			names[i] = d.Project + "/" + d.Name
		}
		out = append(out, fmt.Sprintf("derived secrets are composed from it: %s — `signet derive --clear` or delete them first", strings.Join(names, ", ")))
	}
	return out, nil
}

func containsKey(keys []string, k string) bool {
	for _, x := range keys {
		if x == k {
			return true
		}
	}
	return false
}

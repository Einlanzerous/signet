package sync

import (
	"errors"
	"io/fs"

	"github.com/Einlanzerous/signet/internal/envfile"
)

// KeyState is the drift state of one managed key inside a file target.
type KeyState struct {
	Key   string `json:"key"`
	State string `json:"state"` // ok | missing | changed
}

// RetiredState is where a retired key stands relative to the file.
//
// pending: still in the file with the vault's value; the next render removes it.
// differs: in the file with another value; render keeps it and fails.
// gone: not in the file; render only forgets it.
type RetiredState struct {
	Key   string `json:"key"`
	State string `json:"state"` // pending | differs | gone
}

// RetiredDiffers reports whether a render would refuse to remove a retired key.
func (d FileDrift) RetiredDiffers() bool {
	for _, r := range d.Retired {
		if r.State == "differs" {
			return true
		}
	}
	return false
}

// FileDrift is the drift report for one file target.
type FileDrift struct {
	Path        string `json:"path"`
	MissingFile bool   `json:"missing_file"`
	// Unreadable carries the parse failure when the file is present but is not a
	// readable env file. It is reported apart from ordinary drift because render
	// refuses such a file rather than rewriting it: describing it as keys that
	// have "changed" would promise a repair that will not happen.
	Unreadable string     `json:"unreadable,omitempty"`
	Keys       []KeyState `json:"keys,omitempty"`
	Unmanaged  []string   `json:"unmanaged,omitempty"` // keys present in the file signet doesn't manage
	// Retired reports each key queued for removal from the file (target rm-key).
	Retired []RetiredState `json:"retired,omitempty"`
}

// Clean reports whether the target matches the vault exactly.
func (d FileDrift) Clean() bool {
	if d.MissingFile || d.Unreadable != "" {
		return false
	}
	for _, k := range d.Keys {
		if k.State != "ok" {
			return false
		}
	}
	// A retired key still in the file is a pending change, not a match. "gone"
	// is bookkeeping only and leaves the file as it should be.
	for _, r := range d.Retired {
		if r.State != "gone" {
			return false
		}
	}
	return true
}

// CheckFile compares an on-disk env file against the wanted plaintext values
// (key → current vault value). The caller supplies decrypted values; this
// package never touches the vault key itself.
func CheckFile(path string, want map[string]string, managedKeys, retired []string) FileDrift {
	drift := FileDrift{Path: path}
	pairs, err := envfile.ParseFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			drift.MissingFile = true
			for _, k := range managedKeys {
				drift.Keys = append(drift.Keys, KeyState{Key: k, State: "missing"})
			}
			for _, k := range retired {
				drift.Retired = append(drift.Retired, RetiredState{Key: k, State: "gone"})
			}
			return drift
		}
		// Unparseable is its own state, not drift. Render will not rewrite a file
		// it cannot read, so listing every key as "changed" would describe a
		// situation render is about to decline to fix.
		drift.Unreadable = err.Error()
		return drift
	}
	got := envfile.Map(pairs)
	managed := map[string]bool{}
	for _, k := range managedKeys {
		managed[k] = true
		switch v, ok := got[k]; {
		case !ok:
			drift.Keys = append(drift.Keys, KeyState{Key: k, State: "missing"})
		case v != want[k]:
			drift.Keys = append(drift.Keys, KeyState{Key: k, State: "changed"})
		default:
			drift.Keys = append(drift.Keys, KeyState{Key: k, State: "ok"})
		}
	}
	for _, k := range retired {
		v, ok := got[k]
		wv, vaultHas := want[k]
		switch {
		case !ok:
			drift.Retired = append(drift.Retired, RetiredState{Key: k, State: "gone"})
		case vaultHas && v == wv:
			drift.Retired = append(drift.Retired, RetiredState{Key: k, State: "pending"})
		default:
			drift.Retired = append(drift.Retired, RetiredState{Key: k, State: "differs"})
		}
	}
	retiring := map[string]bool{}
	for _, k := range retired {
		retiring[k] = true
	}
	for _, p := range pairs {
		if !managed[p.Key] && !retiring[p.Key] {
			drift.Unmanaged = append(drift.Unmanaged, p.Key)
		}
	}
	return drift
}

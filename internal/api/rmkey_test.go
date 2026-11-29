package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Einlanzerous/signet/internal/store"
	syncpkg "github.com/Einlanzerous/signet/internal/sync"
)

// seedDroppedRenderKey builds a render target whose last push delivered TOKEN
// and OTHER, then drops TOKEN from its key set the way `target rm-key` does.
func seedDroppedRenderKey(t *testing.T, srv *Server, st *store.Store, key []byte) (*syncpkg.GHClient, *[]string) {
	t.Helper()
	sec := seedSecret(t, st, "csrv", "TOKEN", true)
	seedVersion(t, st, sec.ID, key, "t-value", store.Minted)
	other := seedSecret(t, st, "csrv", "OTHER", true)
	seedVersion(t, st, other.ID, key, "o-value", store.Minted)
	tgt := seedRenderTarget(t, st, "csrv", "o/r", "home-server", "PROD_ENV_FILE", []string{"TOKEN", "OTHER"})

	gh, delivered := envGHServer(t, "o/r", "home-server", "PROD_ENV_FILE")
	srv.gh = gh
	res, err := syncpkg.PushRender(context.Background(), st, key, gh, tgt,
		map[string]string{"TOKEN": "t-value", "OTHER": "o-value"}, syncpkg.RenderPushOptions{}, "test", store.RoleHuman)
	if err != nil || res.State != "in sync" {
		t.Fatalf("first push: %+v %v", res, err)
	}
	if _, err := st.Mutate(func(m *store.Mutation) (store.AuditRecord, error) {
		cur, err := m.FindGHRenderTarget("csrv", "o/r", "home-server", "PROD_ENV_FILE")
		if err != nil {
			return store.AuditRecord{}, err
		}
		_, _, err = m.RemoveRenderKeys(cur, []string{"TOKEN"})
		return fixtureRecord("target.rm-key", store.KindTargetConfig), err
	}); err != nil {
		t.Fatal(err)
	}
	return gh, delivered
}

// The API had its own copy of the selector. With the dropped key gone from the
// key set, selecting by Keys alone silently skipped the target, so the mirror's
// sync reported nothing about a destination that still held the key.
func TestSyncCommandSelectsARenderTargetByAKeyOnlyItsLastPushDelivered(t *testing.T) {
	srv, st, key, _ := testServer(t)
	_, delivered := seedDroppedRenderKey(t, srv, st, key)

	rec := postCmd(t, srv.Handler(), "/v1/commands/sync", `{"project":"csrv","name":"TOKEN"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync: %d — %s", rec.Code, rec.Body)
	}
	var body struct {
		Results []syncpkg.PushResult `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	var render *syncpkg.PushResult
	for i := range body.Results {
		if body.Results[i].Secret == "PROD_ENV_FILE" {
			render = &body.Results[i]
		}
	}
	if render == nil {
		t.Fatalf("the render target carrying the dropped key was not selected: %+v", body.Results)
	}
	// The API cannot waive a shrink, so the selected target refuses — loudly,
	// and without sending anything.
	if render.State == "in sync" || !strings.Contains(render.Err, "drops 1 key(s)") {
		t.Fatalf("render result = %+v", render)
	}
	if len(*delivered) != 1 {
		t.Fatalf("the refused push delivered something: %d deliveries", len(*delivered))
	}
}

func TestMirrorShowsAPendingShrinkOnTheRenderedTarget(t *testing.T) {
	srv, st, key, _ := testServer(t)
	seedDroppedRenderKey(t, srv, st, key)

	view := secretDetail(t, srv, "csrv", "OTHER")
	var render *TargetView
	for i := range view.Targets {
		if view.Targets[i].Kind == "gh-render" {
			render = &view.Targets[i]
		}
	}
	if render == nil || strings.Join(render.PendingDrop, ",") != "TOKEN" {
		t.Fatalf("the mirror hides the key the destination still holds: %+v", render)
	}
}

func TestMirrorShowsARetiredFileKeyAwaitingRemoval(t *testing.T) {
	srv, st, key, dir := testServer(t)
	for _, n := range []string{"KEEP", "GONE"} {
		sec := seedSecret(t, st, "csrv", n, false)
		seedVersion(t, st, sec.ID, key, n+"-value", store.Issued)
	}
	path := filepath.Join(dir, "f.env")
	if err := os.WriteFile(path, []byte("KEEP=KEEP-value\nGONE=GONE-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Mutate(func(m *store.Mutation) (store.AuditRecord, error) {
		tgt, _, err := m.UpsertFileTarget("csrv", path, []string{"KEEP", "GONE"}, "")
		if err != nil {
			return store.AuditRecord{}, err
		}
		_, _, err = m.RetireFileKeys(tgt, []string{"GONE"})
		return fixtureRecord("target.rm-key", store.KindTargetConfig), err
	}); err != nil {
		t.Fatal(err)
	}

	view := secretDetail(t, srv, "csrv", "GONE")
	if len(view.Targets) != 1 || view.Targets[0].Kind != "file" || view.Targets[0].State != "retiring" {
		t.Fatalf("a retired key whose line is still in the file is not reported: %+v", view.Targets)
	}

	// With the file's value changed, render would keep the line: said differently.
	if err := os.WriteFile(path, []byte("KEEP=KEEP-value\nGONE=hand-edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	view = secretDetail(t, srv, "csrv", "GONE")
	if view.Targets[0].State != "retired-differs" {
		t.Fatalf("state = %q", view.Targets[0].State)
	}
}

// The CLI's rotate fans out by key set only (renderCoverage); the mirror's rotate
// must agree. A rotation delivers a new value, and a target that no longer holds
// the key has nowhere to put it.
func TestRotateCommandLeavesARenderTargetThatDroppedTheKeyAlone(t *testing.T) {
	srv, st, key, _ := testServer(t)
	_, delivered := seedDroppedRenderKey(t, srv, st, key)

	rec := postCmd(t, srv.Handler(), "/v1/commands/rotate", `{"project":"csrv","name":"TOKEN"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate: %d — %s", rec.Code, rec.Body)
	}
	var body struct {
		FanOut []syncpkg.PushResult `json:"fan_out"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, r := range body.FanOut {
		if r.Secret == "PROD_ENV_FILE" {
			t.Fatalf("rotate pushed (and was refused by) a target that dropped the key: %+v", r)
		}
	}
	if len(*delivered) != 1 {
		t.Fatalf("deliveries = %d", len(*delivered))
	}
}

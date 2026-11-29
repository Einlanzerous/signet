package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"github.com/Einlanzerous/signet/internal/config"
	"github.com/Einlanzerous/signet/internal/store"
	syncpkg "github.com/Einlanzerous/signet/internal/sync"
	"github.com/Einlanzerous/signet/internal/vault"
)

// seedFileProject imports a three-key file, then hand-edits it the way a real
// one is: a comment, and a key signet has never heard of.
func seedFileProject(t *testing.T, st *store.Store, project string) string {
	t.Helper()
	path := seedProject(t, st, project, map[string]string{"ALPHA": "a", "BETA": "b", "GAMMA": "c"})
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	edited := string(b) + "\n# kept by hand\nHAND_ADDED=only-the-file-has-this\n"
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fileTargetCfg(t *testing.T, st *store.Store, project, path string) store.FileConfig {
	t.Helper()
	tgt, err := st.FindFileTarget(project, path)
	if err != nil || tgt == nil {
		t.Fatalf("no file target: %v %v", tgt, err)
	}
	cfg, err := tgt.FileConfig()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func rmKey(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var err error
	out := captureStdout(t, func() { err = runTargetRmKey(args) })
	return out, err
}

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// The sextant case: drop one key from a file target, and the next render takes
// exactly that line out — not the comment, not the key only the file has, not
// the mode.
func TestRmKeyThenRenderRemovesExactlyThatLineFromTheFile(t *testing.T) {
	st := newCLIVault(t)
	path := seedFileProject(t, st, "sxt")
	before := readFile(t, path)

	if _, err := rmKey(t, "--project", "sxt", "--path", path, "--name", "BETA"); err != nil {
		t.Fatal(err)
	}
	if readFile(t, path) != before {
		t.Fatal("rm-key edited the file itself; that is a side effect outside the transaction")
	}
	cfg := fileTargetCfg(t, st, "sxt", path)
	if strings.Join(cfg.Keys, ",") != "ALPHA,GAMMA" || strings.Join(cfg.Retired, ",") != "BETA" {
		t.Fatalf("keys=%v retired=%v", cfg.Keys, cfg.Retired)
	}

	out := captureStdout(t, func() {
		if err := runRender([]string{"--project", "sxt"}); err != nil {
			t.Fatal(err)
		}
	})
	after := readFile(t, path)
	want := strings.Replace(before, "BETA=b\n", "", 1)
	if after != want {
		t.Fatalf("render changed more than the one line.\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if !strings.Contains(out, "1 retired removed: BETA") {
		t.Fatalf("the render does not say what it removed:\n%s", out)
	}
	if got := modeOf(t, path); got != 0o600 {
		t.Fatalf("mode = %o", got)
	}
	if cfg := fileTargetCfg(t, st, "sxt", path); len(cfg.Retired) != 0 {
		t.Fatalf("Retired not cleared after the removal: %v", cfg.Retired)
	}

	// A second render has nothing left to do.
	captureStdout(t, func() {
		if err := runRender([]string{"--project", "sxt"}); err != nil {
			t.Fatal(err)
		}
	})
	if readFile(t, path) != after {
		t.Fatal("a second render changed the file")
	}
	// And a clean check, which is what the rollout gates on.
	out = captureStdout(t, func() {
		if err := runRender([]string{"--project", "sxt", "--check"}); err != nil {
			t.Fatalf("render --check after the removal: %v", err)
		}
	})
	if !strings.Contains(out, "in sync") {
		t.Fatalf("check is not clean:\n%s", out)
	}
}

// The value is the only copy once the line is gone from the file; the file may
// hold the only copy before it. render must not delete what the vault cannot
// restore.
func TestRenderKeepsARetiredKeyWhoseFileValueDiffersAndExitsNonZero(t *testing.T) {
	st := newCLIVault(t)
	path := seedFileProject(t, st, "sxt")
	if _, err := rmKey(t, "--project", "sxt", "--path", path, "--name", "BETA"); err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(readFile(t, path), "BETA=b", "BETA=changed-in-the-file", 1)
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}

	var err error
	out := captureStdout(t, func() { err = runRender([]string{"--project", "sxt"}) })
	if !errors.Is(err, errRetiredKept) {
		t.Fatalf("a kept retired key exited clean: %v", err)
	}
	if readFile(t, path) != edited {
		t.Fatalf("render deleted or rewrote a line whose value the vault does not hold:\n%s", readFile(t, path))
	}
	if cfg := fileTargetCfg(t, st, "sxt", path); strings.Join(cfg.Retired, ",") != "BETA" {
		t.Fatalf("the key left Retired although it is still in the file: %v", cfg.Retired)
	}
	if !strings.Contains(out, "NOT REMOVED: BETA") {
		t.Fatalf("the refusal is not reported:\n%s", out)
	}

	out = captureStdout(t, func() { err = runRender([]string{"--project", "sxt", "--check"}) })
	if !errors.Is(err, errRetiredKept) || !strings.Contains(out, "DIFFERENT value") {
		t.Fatalf("--check does not report it (err %v):\n%s", err, out)
	}
}

// Without a copy in the vault, render would delete the line and nothing could
// bring it back.
func TestRmKeyOnAFileTargetRefusesASecretTheVaultDoesNotHold(t *testing.T) {
	st := newCLIVault(t)
	path := seedFileProject(t, st, "sxt")
	if _, err := st.Mutate(func(m *store.Mutation) (store.AuditRecord, error) {
		_, _, err := m.UpsertFileTarget("sxt", path, []string{"GHOST"}, "")
		return store.AuditRecord{Actor: "t", Action: "x", EventKind: store.KindTargetConfig, ActorRole: store.RoleHuman}, err
	}); err != nil {
		t.Fatal(err)
	}
	_, err := rmKey(t, "--project", "sxt", "--path", path, "--name", "GHOST")
	if err == nil || !strings.Contains(err.Error(), "no secret sxt/GHOST") {
		t.Fatalf("err = %v", err)
	}
	if cfg := fileTargetCfg(t, st, "sxt", path); len(cfg.Retired) != 0 {
		t.Fatalf("a refused rm-key changed the target: %+v", cfg)
	}
}

func TestRmKeyUsageErrors(t *testing.T) {
	st := newCLIVault(t)
	path := seedFileProject(t, st, "sxt")

	if _, err := rmKey(t, "--secret", "sxt/BETA", "--gh-repo", "o/r"); err == nil || !strings.Contains(err.Error(), "target rm --secret") {
		t.Fatalf("rm-key --secret does not point at `target rm`: %v", err)
	}
	if _, err := rmKey(t, "--project", "sxt", "--path", path, "--name", "NOT_MANAGED"); err == nil || !strings.Contains(err.Error(), "does not manage NOT_MANAGED") {
		t.Fatalf("an unmanaged name: %v", err)
	}
	if _, err := rmKey(t, "--project", "sxt", "--path", path, "--name", "ALPHA,BETA,GAMMA"); err == nil || !strings.Contains(err.Error(), "target rm") {
		t.Fatalf("removing the last key: %v", err)
	}
	if _, err := rmKey(t, "--project", "sxt", "--name", "ALPHA"); err == nil {
		t.Fatal("neither --path nor --gh-secret was a usage error")
	}
	if _, err := rmKey(t, "--project", "sxt", "--path", path, "--gh-secret", "X", "--name", "ALPHA"); err == nil {
		t.Fatal("both --path and --gh-secret was not a usage error")
	}
	if cfg := fileTargetCfg(t, st, "sxt", path); len(cfg.Keys) != 3 {
		t.Fatalf("a refused rm-key narrowed the target: %+v", cfg)
	}
}

// One entry per dropped key, written with the change: the question the ledger
// has to answer is "where did K stop going", asked from K's side.
func TestRmKeyWritesOneLedgerEntryPerKeyFoundByAuditSecret(t *testing.T) {
	st := newCLIVault(t)
	path := seedFileProject(t, st, "sxt")
	if _, err := rmKey(t, "--project", "sxt", "--path", path, "--name", "BETA,GAMMA"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"BETA", "GAMMA"} {
		sec, err := st.GetSecret("sxt", n)
		if err != nil || sec == nil {
			t.Fatal(err)
		}
		entries, err := st.ListAudit(0, sec.ID)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, e := range entries {
			if e.Action == "target.rm-key" {
				found++
				if e.EventKind != store.KindTargetConfig || !strings.Contains(e.Details, "−"+n) {
					t.Fatalf("entry = %+v", e)
				}
				if strings.Contains(e.Details, "b") && strings.Contains(e.Details, "=b") {
					t.Fatalf("a value reached the ledger: %q", e.Details)
				}
			}
		}
		if found != 1 {
			t.Fatalf("audit --secret sxt/%s shows %d rm-key entries, want 1", n, found)
		}
	}
	if ok, _, _, err := st.VerifyAudit(); err != nil || !ok {
		t.Fatalf("chain: %v", err)
	}
}

// add-key and import both go through UpsertFileTarget; either puts a retired
// key back, and a render after it must keep the line.
func TestAddKeyAfterRmKeyPutsTheKeyBackAndRenderKeepsIt(t *testing.T) {
	st := newCLIVault(t)
	path := seedFileProject(t, st, "sxt")
	if _, err := rmKey(t, "--project", "sxt", "--path", path, "--name", "BETA"); err != nil {
		t.Fatal(err)
	}
	captureStdout(t, func() {
		if err := runTargetAddKey([]string{"--project", "sxt", "--path", path, "--name", "BETA"}); err != nil {
			t.Fatal(err)
		}
	})
	if cfg := fileTargetCfg(t, st, "sxt", path); len(cfg.Retired) != 0 || !cfg.Manages("BETA") {
		t.Fatalf("not un-retired: %+v", cfg)
	}
	before := readFile(t, path)
	captureStdout(t, func() {
		if err := runRender([]string{"--project", "sxt"}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(readFile(t, path), "BETA=b") || readFile(t, path) != before {
		t.Fatalf("render removed a key that was put back:\n%s", readFile(t, path))
	}
}

func TestImportAfterRmKeyPutsTheKeyBack(t *testing.T) {
	st := newCLIVault(t)
	path := seedFileProject(t, st, "sxt")
	if _, err := rmKey(t, "--project", "sxt", "--path", path, "--name", "BETA"); err != nil {
		t.Fatal(err)
	}
	captureStdout(t, func() {
		if err := runImport([]string{"--project", "sxt", path}); err != nil {
			t.Fatal(err)
		}
	})
	if cfg := fileTargetCfg(t, st, "sxt", path); len(cfg.Retired) != 0 || !cfg.Manages("BETA") {
		t.Fatalf("import did not un-retire: %+v", cfg)
	}
}

func TestStatusAndTargetListReportAPendingRetiredKey(t *testing.T) {
	st := newCLIVault(t)
	path := seedFileProject(t, st, "sxt")
	if _, err := rmKey(t, "--project", "sxt", "--path", path, "--name", "BETA"); err != nil {
		t.Fatal(err)
	}

	status := captureStdout(t, func() {
		if err := runStatus(nil); err != nil {
			t.Fatal(err)
		}
	})
	var betaRow string
	for _, l := range strings.Split(status, "\n") {
		if strings.Contains(l, " BETA ") {
			betaRow = l
		}
	}
	if !strings.Contains(betaRow, "retired (pending removal)") {
		t.Fatalf("status shows a retired key as undelivered, or not at all: %q", betaRow)
	}

	list := captureStdout(t, func() {
		if err := runTargetList([]string{"--secret", "sxt/BETA"}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(list, "retired (pending removal)") {
		t.Fatalf("target list --secret does not find the file target holding the retired key:\n%s", list)
	}

	check := captureStdout(t, func() {
		if err := runRender([]string{"--project", "sxt", "--check"}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(check, "the next render removes them: BETA") || strings.Contains(check, "unmanaged keys in file (kept on render, --prune deletes them): BETA") {
		t.Fatalf("check output:\n%s", check)
	}
	// The unmanaged key is still just that, and is not swept up by the removal.
	if !strings.Contains(check, "HAND_ADDED") {
		t.Fatalf("check lost the unmanaged key:\n%s", check)
	}
}

func TestTargetRmOfAFileTargetWithRetiredKeysSaysTheFileStillHoldsThem(t *testing.T) {
	st := newCLIVault(t)
	path := seedFileProject(t, st, "sxt")
	if _, err := rmKey(t, "--project", "sxt", "--path", path, "--name", "BETA"); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() {
		if err := runTargetRm([]string{"--project", "sxt", "--path", path}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "still holds 1 retired key(s)") || !strings.Contains(out, "BETA") {
		t.Fatalf("output:\n%s", out)
	}
}

// ---- rendered targets --------------------------------------------------------

func repoGHServer(t *testing.T, repo, secretName string) (*syncpkg.GHClient, *[]string) {
	t.Helper()
	pub, priv, _ := box.GenerateKey(rand.Reader)
	var delivered []string
	base := "/repos/" + repo + "/actions/secrets/"
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+base+"public-key", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(syncpkg.PublicKey{KeyID: "k", Key: base64.StdEncoding.EncodeToString(pub[:])})
	})
	mux.HandleFunc("PUT "+base+secretName, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			EncryptedValue string `json:"encrypted_value"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		raw, _ := base64.StdEncoding.DecodeString(body.EncryptedValue)
		opened, ok := box.OpenAnonymous(nil, raw, pub, priv)
		if !ok {
			t.Error("delivered value did not open")
		}
		delivered = append(delivered, string(opened))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET "+base+secretName, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := syncpkg.NewGHClient("tok")
	c.BaseURL = srv.URL
	return c, &delivered
}

// seedPushedRender gives csrv a rendered target and one delivered push of
// ALPHA+BETA, so that dropping a key afterwards is a shrink.
func seedPushedRender(t *testing.T, st *store.Store) (*syncpkg.GHClient, *[]string) {
	t.Helper()
	seedProject(t, st, "csrv", map[string]string{"ALPHA": "a", "BETA": "b"})
	captureStdout(t, func() {
		if err := runTargetAdd([]string{"--project", "csrv", "--render-as-secret", "--gh-repo", "o/r",
			"--gh-secret", "PROD_ENV_FILE", "--no-preflight"}); err != nil {
			t.Fatal(err)
		}
	})
	gh, delivered := repoGHServer(t, "o/r", "PROD_ENV_FILE")
	pushRender(t, st, gh, syncpkg.RenderPushOptions{}, "in sync")
	return gh, delivered
}

func pushRender(t *testing.T, st *store.Store, gh *syncpkg.GHClient, opts syncpkg.RenderPushOptions, wantState string) syncpkg.PushResult {
	t.Helper()
	key, err := vault.LoadKey(config.Load().MasterKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{cfg: config.Load(), st: st, key: key}
	want, _, err := a.projectValues("csrv")
	if err != nil {
		t.Fatal(err)
	}
	ts, err := st.RenderTargetsForProject("csrv")
	if err != nil || len(ts) != 1 {
		t.Fatalf("render targets: %v %v", ts, err)
	}
	res, err := syncpkg.PushRender(context.Background(), st, key, gh, &ts[0], want, opts, "test", store.RoleHuman)
	if err != nil {
		t.Fatal(err)
	}
	if res.State != wantState {
		t.Fatalf("push state = %q (%s), want %q", res.State, res.Err, wantState)
	}
	return res
}

func TestRmKeyOnARenderedTargetIsRefusedAsAShrinkUntilWaivedByName(t *testing.T) {
	st := newCLIVault(t)
	gh, delivered := seedPushedRender(t, st)

	out, err := rmKey(t, "--project", "csrv", "--gh-secret", "PROD_ENV_FILE", "--name", "BETA")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "signet sync --secret "+"csrv/BETA --allow-shrink") {
		t.Fatalf("rm-key does not print the exact waiver:\n%s", out)
	}
	_, cfg := renderTargetOf(t, st, "csrv")
	if strings.Join(cfg.Keys, ",") != "ALPHA" {
		t.Fatalf("keys = %v", cfg.Keys)
	}
	// The secret itself is untouched: rm-key is per-target.
	if sec, _ := st.GetSecret("csrv", "BETA"); sec == nil {
		t.Fatal("rm-key removed the secret")
	}

	// A plain push (what cron and every deploy do) is refused and sends nothing.
	res := pushRender(t, st, gh, syncpkg.RenderPushOptions{}, "error")
	if !strings.Contains(res.Err, "drops 1 key(s)") || len(*delivered) != 1 {
		t.Fatalf("shrink was not refused: %+v (%d deliveries)", res, len(*delivered))
	}

	// The waiver (sync, narrowed to csrv/BETA, with --allow-shrink) selects the target by the key it
	// is dropping, which Keys alone no longer holds.
	sec, _ := st.GetSecret("csrv", "BETA")
	sel, err := renderTargetsToSync(st, "csrv/BETA", []store.Secret{*sec})
	if err != nil || len(sel) != 1 {
		t.Fatalf("the waiver cannot name the target: %v %v", sel, err)
	}
	pushRender(t, st, gh, syncpkg.RenderPushOptions{AllowShrink: true}, "in sync")
	if len(*delivered) != 2 {
		t.Fatalf("the waived push did not deliver: %d", len(*delivered))
	}
	// Once delivered, the destination no longer holds BETA, so nothing selects it.
	sel, _ = renderTargetsToSync(st, "csrv/BETA", []store.Secret{*sec})
	if len(sel) != 0 {
		t.Fatalf("a delivered shrink still selects the target: %v", sel)
	}
}

func TestPendingShrinkIsVisibleInCheckStatusAndList(t *testing.T) {
	st := newCLIVault(t)
	seedPushedRender(t, st)
	if _, err := rmKey(t, "--project", "csrv", "--gh-secret", "PROD_ENV_FILE", "--name", "BETA"); err != nil {
		t.Fatal(err)
	}
	want := "the next sync drops 1 key(s) the destination still holds: BETA"

	check := captureStdout(t, func() {
		if err := runRender([]string{"--project", "csrv", "--check"}); err != nil {
			t.Fatal(err)
		}
	})
	list := captureStdout(t, func() {
		if err := runTargetList([]string{"--project", "csrv"}); err != nil {
			t.Fatal(err)
		}
	})
	status := captureStdout(t, func() {
		if err := runStatus(nil); err != nil {
			t.Fatal(err)
		}
	})
	for name, out := range map[string]string{"render --check": check, "target list": list, "status": status} {
		if !strings.Contains(out, want) || !strings.Contains(out, "--allow-shrink") {
			t.Errorf("%s does not report the pending shrink:\n%s", name, out)
		}
	}
	// `render` says the same, and does not send the operator at a sync that refuses.
	if out := captureStdout(t, func() { runRender([]string{"--project", "csrv"}) }); !strings.Contains(out, "refused as a shrink") {
		t.Errorf("render's note:\n%s", out)
	}
}

func TestRunWideAllowShrinkIsStillRefusedWithSeveralRenderedTargets(t *testing.T) {
	st := newCLIVault(t)
	seedPushedRender(t, st)
	captureStdout(t, func() {
		if err := runTargetAdd([]string{"--project", "csrv", "--render-as-secret", "--gh-repo", "o/r",
			"--gh-secret", "SECOND_ENV_FILE", "--no-preflight"}); err != nil {
			t.Fatal(err)
		}
	})
	if ts, _ := st.RenderTargetsForProject("csrv"); len(ts) != 2 {
		t.Fatalf("setup: %d rendered targets, want 2", len(ts))
	}
	err := runSync([]string{"--allow-shrink"})
	if err == nil || !strings.Contains(err.Error(), "--allow-shrink would disarm the shrink guard for all 2") {
		t.Fatalf("err = %v", err)
	}
}

func TestRmKeyOnARenderedTargetAcceptsAStaleKeyWithNoSecret(t *testing.T) {
	st := newCLIVault(t)
	seedPushedRender(t, st)
	if _, err := st.Mutate(func(m *store.Mutation) (store.AuditRecord, error) {
		tgt, err := m.FindGHRenderTarget("csrv", "o/r", "", "PROD_ENV_FILE")
		if err != nil {
			return store.AuditRecord{}, err
		}
		if _, _, err := m.AddRenderKeys(tgt, []string{"STALE"}); err != nil {
			return store.AuditRecord{}, err
		}
		return store.AuditRecord{Actor: "t", Action: "x", EventKind: store.KindTargetConfig, ActorRole: store.RoleHuman}, nil
	}); err != nil {
		t.Fatal(err)
	}
	out, err := rmKey(t, "--project", "csrv", "--gh-secret", "PROD_ENV_FILE", "--name", "STALE")
	if err != nil {
		t.Fatalf("a stale key must be droppable: %v", err)
	}
	if strings.Contains(out, "--secret "+"csrv/STALE") {
		t.Fatalf("the waiver names a secret that does not exist:\n%s", out)
	}
}

// rm-key is per target, so a second rendered target can still carry the key. The
// waiver it prints names the key, and that selects both targets; only one of
// them shrinks, and a waiver is about the guard on the targets that shrink.
func TestTheWaiverRmKeyPrintsIsNotRefusedBecauseAnotherRenderStillCarriesTheKey(t *testing.T) {
	st := newCLIVault(t)
	seedPushedRender(t, st)
	captureStdout(t, func() {
		if err := runTargetAdd([]string{"--project", "csrv", "--render-as-secret", "--gh-repo", "o/r",
			"--gh-secret", "SECOND_ENV_FILE", "--no-preflight"}); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := rmKey(t, "--project", "csrv", "--gh-secret", "PROD_ENV_FILE", "--name", "BETA"); err != nil {
		t.Fatal(err)
	}
	sec, _ := st.GetSecret("csrv", "BETA")
	selected, err := renderTargetsToSync(st, "csrv/BETA", []store.Secret{*sec})
	if err != nil || len(selected) != 2 {
		t.Fatalf("setup: the key should select both rendered targets, got %d (%v)", len(selected), err)
	}

	// Only PROD_ENV_FILE has a delivered BETA to lose; SECOND_ENV_FILE never pushed.
	if err := checkShrinkWaiver(true, "csrv/BETA", selected); err != nil {
		t.Fatalf("the command rm-key prints is refused: %v", err)
	}
	// The run-wide form is still refused with several targets.
	if err := checkShrinkWaiver(true, "", selected); err == nil || !strings.Contains(err.Error(), "--secret") {
		t.Fatalf("an unfiltered --allow-shrink with two targets was accepted: %v", err)
	}

	// The decommission shape: BETA retired from BOTH renders. The command rm-key
	// prints selects both shrinking targets, and each drops exactly the named key,
	// so it must work.
	if err := runSet([]string{"--project", "csrv", "--name", "CHARLIE", "--generate"}); err != nil {
		t.Fatal(err)
	}
	captureStdout(t, func() {
		if err := runTargetAddKey([]string{"--project", "csrv", "--gh-secret", "SECOND_ENV_FILE", "--name", "CHARLIE"}); err != nil {
			t.Fatal(err)
		}
	})
	for _, tgt := range selected {
		pushed := []string{"ALPHA", "BETA"}
		if cfg, _ := tgt.GHRenderConfig(); cfg.SecretName == "SECOND_ENV_FILE" {
			pushed = append(pushed, "CHARLIE")
		}
		if err := st.UpdateTargetPush(tgt.ID, "in sync", "", &store.PushProvenance{Digest: "d", Keys: pushed}, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rmKey(t, "--project", "csrv", "--gh-secret", "SECOND_ENV_FILE", "--name", "BETA"); err != nil {
		t.Fatal(err)
	}
	selected, _ = renderTargetsToSync(st, "csrv/BETA", []store.Secret{*sec})
	if len(selected) != 2 {
		t.Fatalf("setup: %d selected", len(selected))
	}
	if err := checkShrinkWaiver(true, "csrv/BETA", selected); err != nil {
		t.Fatalf("the printed waiver is refused when the key is dropped from both renders: %v", err)
	}
	// ...and refuses the case it exists for: a target that would also lose a key
	// the operator did not name.
	if _, err := rmKey(t, "--project", "csrv", "--gh-secret", "SECOND_ENV_FILE", "--name", "CHARLIE"); err != nil {
		t.Fatal(err)
	}
	selected, _ = renderTargetsToSync(st, "csrv/BETA", []store.Secret{*sec})
	err = checkShrinkWaiver(true, "csrv/BETA", selected)
	if err == nil || !strings.Contains(err.Error(), "SECOND_ENV_FILE") || !strings.Contains(err.Error(), "CHARLIE") {
		t.Fatalf("a waiver that would also drop an unnamed key was accepted, or does not say which: %v", err)
	}
}

// A failed waived push leaves its error as the only account of why the
// destination is behind. The pending-shrink note must not replace it.
func TestPendingShrinkNoteKeepsTheLastPushError(t *testing.T) {
	st := newCLIVault(t)
	seedPushedRender(t, st)
	if _, err := rmKey(t, "--project", "csrv", "--gh-secret", "PROD_ENV_FILE", "--name", "BETA"); err != nil {
		t.Fatal(err)
	}
	tgt, _ := renderTargetOf(t, st, "csrv")
	if err := st.UpdateTargetPush(tgt.ID, "error", "403 resource not accessible by the token", nil, "2026-01-02T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() {
		if err := runTargetList([]string{"--project", "csrv"}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "the next sync drops 1 key(s)") || !strings.Contains(out, "403 resource not accessible by the token") {
		t.Fatalf("the note hides either the shrink or the error:\n%s", out)
	}
}

func TestPendingShrinkNoteKeepsARefusalThatIsNotTheShrink(t *testing.T) {
	st := newCLIVault(t)
	seedPushedRender(t, st)
	if _, err := rmKey(t, "--project", "csrv", "--gh-secret", "PROD_ENV_FILE", "--name", "BETA"); err != nil {
		t.Fatal(err)
	}
	tgt, _ := renderTargetOf(t, st, "csrv")
	if err := st.UpdateTargetPush(tgt.ID, store.TargetRefused, "the csrv render has no value for ALPHA", nil, "2026-01-02T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() {
		if err := runTargetList([]string{"--project", "csrv"}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "no value for ALPHA") {
		t.Fatalf("a non-shrink refusal was dropped:\n%s", out)
	}
}

func TestPendingShrinkNoteDoesNotRepeatTheShrinkRefusal(t *testing.T) {
	st := newCLIVault(t)
	seedPushedRender(t, st)
	if _, err := rmKey(t, "--project", "csrv", "--gh-secret", "PROD_ENV_FILE", "--name", "BETA"); err != nil {
		t.Fatal(err)
	}
	tgt, _ := renderTargetOf(t, st, "csrv")
	refusal := (&syncpkg.ShrinkError{Dropped: []string{"BETA"}}).Error()
	if err := st.UpdateTargetPush(tgt.ID, store.TargetRefused, refusal, nil, "2026-01-02T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() {
		if err := runTargetList([]string{"--project", "csrv"}); err != nil {
			t.Fatal(err)
		}
	})
	if strings.Contains(out, "was declined") {
		t.Fatalf("the shrink is stated twice:\n%s", out)
	}
}

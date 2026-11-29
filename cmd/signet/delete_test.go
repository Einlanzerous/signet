package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/Einlanzerous/signet/internal/store"
)

func doDelete(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var err error
	out := captureStdout(t, func() { err = runDelete(args) })
	return out, err
}

func secretOf(t *testing.T, st *store.Store, project, name string) *store.Secret {
	t.Helper()
	sec, err := st.GetSecret(project, name)
	if err != nil {
		t.Fatal(err)
	}
	return sec
}

func detachFile(t *testing.T, project, path string) {
	t.Helper()
	captureStdout(t, func() {
		if err := runTargetRm([]string{"--project", project, "--path", path}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestDeleteWithYesErasesTheSecretAndLeavesOneEntryWithNoValue(t *testing.T) {
	st := newCLIVault(t)
	path := seedProject(t, st, "p", map[string]string{"KEEP": "k", "DOOMED": "plaintext-that-must-not-leak"})
	detachFile(t, "p", path)
	sec := secretOf(t, st, "p", "DOOMED")
	before, _ := st.CountAudit()

	out, err := doDelete(t, "--secret", "p/DOOMED", "--yes")
	if err != nil {
		t.Fatal(err)
	}
	if secretOf(t, st, "p", "DOOMED") != nil {
		t.Fatal("the secret row survived")
	}
	if n, _ := st.VersionCount(sec.ID); n != 0 {
		t.Fatalf("%d versions survived", n)
	}
	if secretOf(t, st, "p", "KEEP") == nil {
		t.Fatal("delete took a neighbour with it")
	}
	after, _ := st.CountAudit()
	if after != before+1 {
		t.Fatalf("delete wrote %d ledger entries, want 1", after-before)
	}
	entries, _ := st.ListAudit(1, sec.ID)
	e := entries[0]
	if e.Action != "secret.delete" || e.EventKind != store.KindSecretDelete || e.SecretID != sec.ID {
		t.Fatalf("entry = %+v", e)
	}
	for _, want := range []string{"ref=p/DOOMED", "id=" + sec.ID, "versions=1", "last_vhash=", "provenance=issued"} {
		if !strings.Contains(e.Details, want) {
			t.Errorf("entry details %q lack %q", e.Details, want)
		}
	}
	if strings.Contains(e.Details+out, "plaintext-that-must-not-leak") {
		t.Fatal("the value reached the ledger or the terminal")
	}
	if ok, _, _, err := st.VerifyAudit(); err != nil || !ok {
		t.Fatalf("chain: %v", err)
	}
}

func TestDeleteWithoutYesChangesNothingAndListsTheBlockers(t *testing.T) {
	st := newCLIVault(t)
	seedProject(t, st, "p", map[string]string{"ALPHA": "a"})
	before, _ := st.CountAudit()

	out, err := doDelete(t, "--secret", "p/ALPHA")
	if !errors.Is(err, errDeleteBlocked) {
		t.Fatalf("a blocked dry run exited clean: %v", err)
	}
	if !strings.Contains(out, "dry run") || !strings.Contains(out, "file target") {
		t.Fatalf("output:\n%s", out)
	}
	if secretOf(t, st, "p", "ALPHA") == nil {
		t.Fatal("a dry run deleted the secret")
	}
	if after, _ := st.CountAudit(); after != before {
		t.Fatal("a dry run wrote a ledger entry")
	}

	// Unblocked: still nothing changes, and it says how to proceed.
	if _, err := doDelete(t, "--secret", "p/ALPHA", "--yes"); err == nil {
		t.Fatal("the --yes delete of a blocked secret succeeded")
	}
}

func TestDeleteRefusesNamingEachBlockerAndChangesNothing(t *testing.T) {
	st := newCLIVault(t)
	path := seedProject(t, st, "p", map[string]string{"LIVE": "a", "OTHER": "b"})
	captureStdout(t, func() {
		if err := runTargetAdd([]string{"--secret", "p/LIVE", "--gh-repo", "o/r", "--no-preflight"}); err != nil {
			t.Fatal(err)
		}
	})
	_, err := doDelete(t, "--secret", "p/LIVE", "--yes")
	if err == nil || !strings.Contains(err.Error(), "GitHub target") || !strings.Contains(err.Error(), "file target "+path) {
		t.Fatalf("err = %v", err)
	}
	if secretOf(t, st, "p", "LIVE") == nil {
		t.Fatal("a refused delete removed the secret")
	}
}

func TestDeleteByProjectIsAUsageError(t *testing.T) {
	newCLIVault(t)
	_, err := doDelete(t, "--project", "p")
	if err == nil || !strings.Contains(err.Error(), "per secret") {
		t.Fatalf("err = %v", err)
	}
	if _, err := doDelete(t); err == nil {
		t.Fatal("no --secret was accepted")
	}
}

// A project can share a name with a dead one while one of its secrets keeps a
// live GitHub target. The guard reads targets, so the live one is refused and
// the orphaned sibling is deletable — whatever the project is called.
func TestDeleteInTheImperiumLoopShapeRefusesTheLiveSecretAndFreesTheOrphan(t *testing.T) {
	st := newCLIVault(t)
	path := seedProject(t, st, "imperium-loop", map[string]string{"LIVE": "a", "ORPHAN": "b"})
	detachFile(t, "imperium-loop", path)
	captureStdout(t, func() {
		if err := runTargetAdd([]string{"--secret", "imperium-loop/LIVE", "--gh-repo", "o/r", "--no-preflight"}); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := doDelete(t, "--secret", "imperium-loop/LIVE", "--yes"); err == nil {
		t.Fatal("the live secret was deleted")
	}
	if _, err := doDelete(t, "--secret", "imperium-loop/ORPHAN", "--yes"); err != nil {
		t.Fatalf("the orphaned sibling could not be deleted: %v", err)
	}
	if secretOf(t, st, "imperium-loop", "LIVE") == nil || secretOf(t, st, "imperium-loop", "ORPHAN") != nil {
		t.Fatal("wrong secret removed")
	}
}

func TestSameSecretNameInTwoProjectsIsDeletedIndependently(t *testing.T) {
	st := newCLIVault(t)
	pa := seedProject(t, st, "a", map[string]string{"SHARED": "1"})
	pb := seedProject(t, st, "b", map[string]string{"SHARED": "2"})
	detachFile(t, "b", pb)
	_ = pa
	if _, err := doDelete(t, "--secret", "b/SHARED", "--yes"); err != nil {
		t.Fatal(err)
	}
	if secretOf(t, st, "a", "SHARED") == nil {
		t.Fatal("deleting b/SHARED took a/SHARED with it")
	}
}

func TestDeleteRefusesWhileADerivedSecretReadsIt(t *testing.T) {
	st := newCLIVault(t)
	path := seedProject(t, st, "p", map[string]string{"PW": "pw"})
	detachFile(t, "p", path)
	captureStdout(t, func() {
		if err := runDerive([]string{"--project", "p", "--name", "DSN", "--from", "u:{{PW}}@h"}); err != nil {
			t.Fatal(err)
		}
	})
	_, err := doDelete(t, "--secret", "p/PW", "--yes")
	if err == nil || !strings.Contains(err.Error(), "p/DSN") {
		t.Fatalf("err = %v", err)
	}
}

func TestDeleteRefusesTheCredentialSignetUsesForGitHub(t *testing.T) {
	st := newCLIVault(t)
	if err := runSet([]string{"--project", "signet", "--name", "SIGNET_PAT", "--generate"}); err != nil {
		t.Fatal(err)
	}
	_, err := doDelete(t, "--secret", "signet/SIGNET_PAT", "--yes")
	if err == nil || !strings.Contains(err.Error(), "GitHub") {
		t.Fatalf("err = %v", err)
	}
	if secretOf(t, st, "signet", "SIGNET_PAT") == nil {
		t.Fatal("deleted")
	}
}

func TestAuditOfADeletedSecretShowsItsDeleteEntriesInsteadOfAnError(t *testing.T) {
	st := newCLIVault(t)
	path := seedProject(t, st, "p", map[string]string{"GONE_SOON": "v1", "KEEP": "k"})
	detachFile(t, "p", path)
	first := secretOf(t, st, "p", "GONE_SOON")
	if _, err := doDelete(t, "--secret", "p/GONE_SOON", "--yes"); err != nil {
		t.Fatal(err)
	}
	// Recreated under a new id, and deleted again: both incarnations show.
	if err := runSet([]string{"--project", "p", "--name", "GONE_SOON", "--generate"}); err != nil {
		t.Fatal(err)
	}
	second := secretOf(t, st, "p", "GONE_SOON")
	if second.ID == first.ID {
		t.Fatal("a recreated secret reused the deleted id")
	}
	if _, err := doDelete(t, "--secret", "p/GONE_SOON", "--yes"); err != nil {
		t.Fatal(err)
	}

	var err error
	out := captureStdout(t, func() { err = runAudit([]string{"--secret", "p/GONE_SOON"}) })
	if err != nil {
		t.Fatalf("audit of a deleted secret errored: %v", err)
	}
	if n := strings.Count(out, "secret.delete"); n != 2 {
		t.Fatalf("shows %d delete entries, want 2:\n%s", n, out)
	}
	if !strings.Contains(out, "2 deleted incarnation(s)") {
		t.Fatalf("does not say what it is showing:\n%s", out)
	}
	// An unknown ref is still an error: the fallback is not a way to ask about
	// anything.
	captureStdout(t, func() { err = runAudit([]string{"--secret", "p/NEVER_EXISTED"}) })
	if err == nil {
		t.Fatal("audit of a secret that never existed did not error")
	}
	// The name with a wildcard in it matches only itself.
	captureStdout(t, func() { err = runAudit([]string{"--secret", "p/GONE%SOON"}) })
	if err == nil {
		t.Fatal("a % in the ref matched a deleted secret")
	}
}

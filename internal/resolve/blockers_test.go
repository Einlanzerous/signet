package resolve

import (
	"strings"
	"testing"

	"github.com/Einlanzerous/signet/internal/store"
)

func rec(action string) store.AuditRecord {
	return store.AuditRecord{Actor: "test", Action: action, EventKind: store.KindTargetConfig, ActorRole: store.RoleHuman}
}

func blockersFor(t *testing.T, r Reader, project, name string) []string {
	t.Helper()
	var sec *store.Secret
	switch s := r.(type) {
	case *store.Store:
		sec, _ = s.GetSecret(project, name)
	}
	if sec == nil {
		t.Fatalf("no secret %s/%s", project, name)
	}
	b, err := DeleteBlockers(r, sec)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustMutate(t *testing.T, st *store.Store, fn func(m *store.Mutation) error) {
	t.Helper()
	if _, err := st.Mutate(func(m *store.Mutation) (store.AuditRecord, error) { return rec("x"), fn(m) }); err != nil {
		t.Fatal(err)
	}
}

func requireOneBlocker(t *testing.T, got []string, contains ...string) {
	t.Helper()
	if len(got) != 1 {
		t.Fatalf("blockers = %q, want exactly one", got)
	}
	for _, c := range contains {
		if !strings.Contains(got[0], c) {
			t.Fatalf("blocker %q does not name %q", got[0], c)
		}
	}
}

func TestANakedSecretHasNoBlockers(t *testing.T) {
	st, key := newStore(t)
	put(t, st, key, "p", "FREE", "v")
	if b := blockersFor(t, st, "p", "FREE"); len(b) != 0 {
		t.Fatalf("blockers = %q", b)
	}
}

func TestAGitHubTargetBlocksDeletionAndNamesTheFix(t *testing.T) {
	st, key := newStore(t)
	put(t, st, key, "p", "TOK", "v")
	sec, _ := st.GetSecret("p", "TOK")
	mustMutate(t, st, func(m *store.Mutation) error { _, err := m.AddGHTarget(sec.ID, "o/r", "prod", "TOK"); return err })
	requireOneBlocker(t, blockersFor(t, st, "p", "TOK"), "o/r", "prod", "target rm --secret p/TOK")
}

func TestAFileTargetsKeysAndItsRetiredLineBothBlockDeletion(t *testing.T) {
	st, key := newStore(t)
	put(t, st, key, "p", "A", "v")
	put(t, st, key, "p", "B", "v")
	put(t, st, key, "q", "A", "v") // same name, another project: unaffected
	mustMutate(t, st, func(m *store.Mutation) error {
		_, _, err := m.UpsertFileTarget("p", "/f.env", []string{"A", "B"}, "")
		return err
	})
	requireOneBlocker(t, blockersFor(t, st, "p", "A"), "/f.env", "rm-key")
	if b := blockersFor(t, st, "q", "A"); len(b) != 0 {
		t.Fatalf("another project's secret of the same name is blocked: %q", b)
	}

	mustMutate(t, st, func(m *store.Mutation) error {
		tgt, err := m.FindFileTarget("p", "/f.env")
		if err != nil {
			return err
		}
		_, _, err = m.RetireFileKeys(tgt, []string{"A"})
		return err
	})
	// Dropped from Keys but the line is still in the file: still a blocker.
	requireOneBlocker(t, blockersFor(t, st, "p", "A"), "retired line", "render")
}

func TestARenderedTargetBlocksByKeyAndByWhatItsLastPushDelivered(t *testing.T) {
	st, key := newStore(t)
	put(t, st, key, "p", "A", "v")
	put(t, st, key, "p", "B", "v")
	var tid string
	mustMutate(t, st, func(m *store.Mutation) error {
		tgt, err := m.AddGHRenderTarget("p", "o/r", "", "ENV", []string{"A", "B"})
		if tgt != nil {
			tid = tgt.ID
		}
		return err
	})
	requireOneBlocker(t, blockersFor(t, st, "p", "A"), "rendered target", "rm-key")

	if err := st.UpdateTargetPush(tid, "in sync", "", &store.PushProvenance{Digest: "d", Keys: []string{"A", "B"}}, "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	mustMutate(t, st, func(m *store.Mutation) error {
		tgt, err := m.FindGHRenderTarget("p", "o/r", "", "ENV")
		if err != nil {
			return err
		}
		_, _, err = m.RemoveRenderKeys(tgt, []string{"A"})
		return err
	})
	// Out of the key set, still in the destination until a sync delivers it.
	requireOneBlocker(t, blockersFor(t, st, "p", "A"), "last push", "--allow-shrink")
	if b := blockersFor(t, st, "p", "B"); len(b) != 1 {
		t.Fatalf("B is still carried: %q", b)
	}
}

func TestDerivedSecretsComposedFromItBlockDeletion(t *testing.T) {
	st, key := newStore(t)
	put(t, st, key, "csrv", "PW", "v")
	derived(t, st, "drydock", "DSN", "u:{{csrv/PW}}@h")
	derived(t, st, "drydock", "WRAPPED", "[{{DSN}}]")
	requireOneBlocker(t, blockersFor(t, st, "csrv", "PW"), "drydock/DSN", "drydock/WRAPPED")
	// A derived secret nothing reads can go.
	if b := blockersFor(t, st, "drydock", "WRAPPED"); len(b) != 0 {
		t.Fatalf("blockers = %q", b)
	}
}

func TestTheCredentialSignetUsesForGitHubCannotBeDeleted(t *testing.T) {
	st, key := newStore(t)
	put(t, st, key, "signet", "SIGNET_PAT", "v")
	requireOneBlocker(t, blockersFor(t, st, "signet", "SIGNET_PAT"), "GitHub")
}

// The gate is only a gate if it reads through the transaction that deletes: a
// derive landing after a Store-side read would otherwise be deleted under.
// Inside a mutation the Mutation reader sees the transaction's own writes (the
// Store cannot even be read from there — its connection waits on the write
// lock, which is the same reason an advisory read is the wrong tool).
func TestTheGateReadThroughATransactionSeesADeriveAddedInIt(t *testing.T) {
	st, key := newStore(t)
	put(t, st, key, "csrv", "PW", "v")
	sec, _ := st.GetSecret("csrv", "PW")

	var viaTx []string
	mustMutate(t, st, func(m *store.Mutation) error {
		d, err := m.CreateSecret("drydock", "DSN", "", false, "")
		if err != nil {
			return err
		}
		if err := m.SetDerivation(d.ID, "u:{{csrv/PW}}@h"); err != nil {
			return err
		}
		viaTx, err = DeleteBlockers(m, sec)
		return err
	})
	if len(viaTx) != 1 || !strings.Contains(viaTx[0], "drydock/DSN") {
		t.Fatalf("the transactional gate missed a derive added in the transaction: %q", viaTx)
	}
}

package store

import (
	"strings"
	"testing"
)

func mustUpsertFile(t *testing.T, s *Store, project, path string, keys []string) *Target {
	t.Helper()
	var tgt *Target
	if _, err := s.Mutate(func(m *Mutation) (AuditRecord, error) {
		got, _, err := m.UpsertFileTarget(project, path, keys, "")
		if err != nil {
			return AuditRecord{}, err
		}
		tgt = got
		return testRecord("file target " + path), nil
	}); err != nil {
		t.Fatal(err)
	}
	return tgt
}

func retire(t *testing.T, s *Store, project, path string, names ...string) ([]string, error) {
	t.Helper()
	var dropped []string
	_, err := s.Mutate(func(m *Mutation) (AuditRecord, error) {
		tgt, err := m.FindFileTarget(project, path)
		if err != nil || tgt == nil {
			t.Fatalf("find file target: %v %v", tgt, err)
		}
		_, d, err := m.RetireFileKeys(tgt, names)
		dropped = d
		return testRecord("retire"), err
	})
	return dropped, err
}

func fileCfg(t *testing.T, s *Store, project, path string) FileConfig {
	t.Helper()
	tgt, err := s.FindFileTarget(project, path)
	if err != nil || tgt == nil {
		t.Fatalf("find file target: %v %v", tgt, err)
	}
	cfg, err := tgt.FileConfig()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestRetiringAFileKeyMovesOnlyThatKeyToRetired(t *testing.T) {
	s := testStore(t)
	mustUpsertFile(t, s, "p", "/f.env", []string{"C", "A", "B"})

	dropped, err := retire(t, s, "p", "/f.env", "B")
	if err != nil {
		t.Fatal(err)
	}
	cfg := fileCfg(t, s, "p", "/f.env")
	if strings.Join(dropped, ",") != "B" || strings.Join(cfg.Keys, ",") != "A,C" || strings.Join(cfg.Retired, ",") != "B" {
		t.Fatalf("dropped=%v keys=%v retired=%v", dropped, cfg.Keys, cfg.Retired)
	}
	if cfg.Manages("B") || !cfg.Retires("B") {
		t.Fatal("B should be retired and no longer managed")
	}
}

func TestRetiringRefusesANameTheTargetDoesNotManageAndTheLastKey(t *testing.T) {
	s := testStore(t)
	mustUpsertFile(t, s, "p", "/f.env", []string{"A", "B"})

	if _, err := retire(t, s, "p", "/f.env", "NOPE"); err == nil || !strings.Contains(err.Error(), "does not manage NOPE") {
		t.Fatalf("an unmanaged name was accepted: %v", err)
	}
	// All-or-nothing: one bad name in the list must not retire the good one.
	if _, err := retire(t, s, "p", "/f.env", "A", "NOPE"); err == nil {
		t.Fatal("a partly bad request was accepted")
	}
	if cfg := fileCfg(t, s, "p", "/f.env"); strings.Join(cfg.Keys, ",") != "A,B" || len(cfg.Retired) != 0 {
		t.Fatalf("a refused request changed the target: %+v", cfg)
	}
	if _, err := retire(t, s, "p", "/f.env", "A", "B"); err == nil || !strings.Contains(err.Error(), "target rm") {
		t.Fatalf("emptying the target was accepted, or does not point at `target rm`: %v", err)
	}
}

// Un-retire is the file target's own invariant, so it lives in the one function
// add-key and import both go through, not at either call site.
func TestUpsertingAKeyBackTakesItOffTheRetiredList(t *testing.T) {
	s := testStore(t)
	mustUpsertFile(t, s, "p", "/f.env", []string{"A", "B", "C"})
	if _, err := retire(t, s, "p", "/f.env", "B", "C"); err != nil {
		t.Fatal(err)
	}

	mustUpsertFile(t, s, "p", "/f.env", []string{"B"})

	cfg := fileCfg(t, s, "p", "/f.env")
	if strings.Join(cfg.Keys, ",") != "A,B" || strings.Join(cfg.Retired, ",") != "C" {
		t.Fatalf("keys=%v retired=%v", cfg.Keys, cfg.Retired)
	}
}

// render computes what it removed outside any transaction; a rm-key can land in
// between. Writing back the list as render saw it would wipe that name while its
// line is still in the file.
func TestClearingRetiredKeepsAKeyRetiredSinceTheRenderBegan(t *testing.T) {
	s := testStore(t)
	tgt := mustUpsertFile(t, s, "p", "/f.env", []string{"A", "B", "C"})
	if _, err := retire(t, s, "p", "/f.env", "B"); err != nil {
		t.Fatal(err)
	}
	// ...render begins here, sees Retired=[B]...
	if _, err := retire(t, s, "p", "/f.env", "C"); err != nil { // a concurrent rm-key
		t.Fatal(err)
	}
	var removed int
	if _, err := s.Mutate(func(m *Mutation) (AuditRecord, error) {
		n, err := m.ClearRetired(tgt.ID, []string{"B"})
		removed = n
		return testRecord("clear"), err
	}); err != nil {
		t.Fatal(err)
	}
	cfg := fileCfg(t, s, "p", "/f.env")
	if removed != 1 || strings.Join(cfg.Retired, ",") != "C" {
		t.Fatalf("removed=%d retired=%v: the concurrently retired name was lost", removed, cfg.Retired)
	}
}

func TestRetiredSurvivesAConfigRoundTripAndIsAbsentWhenEmpty(t *testing.T) {
	s := testStore(t)
	tgt := mustUpsertFile(t, s, "p", "/f.env", []string{"A", "B"})
	if strings.Contains(tgt.Config, "retired") {
		t.Fatalf("an empty Retired list is written into the config: %s", tgt.Config)
	}
	if _, err := retire(t, s, "p", "/f.env", "B"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.FindFileTarget("p", "/f.env"); !strings.Contains(got.Config, `"retired":["B"]`) {
		t.Fatalf("config = %s", got.Config)
	}
}

func TestMutateValueNAppendsEveryRecordOrNone(t *testing.T) {
	s := testStore(t)
	before, _ := s.CountAudit()
	bad := testRecord("second")
	bad.EventKind = "not_a_kind"

	_, _, err := MutateValueN(s, func(m *Mutation) (int, []AuditRecord, error) {
		if _, err := m.CreateSecret("p", "A", "", false, ""); err != nil {
			return 0, nil, err
		}
		return 0, []AuditRecord{testRecord("first"), bad}, nil
	})
	if err == nil {
		t.Fatal("an invalid second record was accepted")
	}
	after, _ := s.CountAudit()
	if after != before {
		t.Fatalf("the first record landed without the second: %d -> %d", before, after)
	}
	if sec, _ := s.GetSecret("p", "A"); sec != nil {
		t.Fatal("the change survived its failed ledger entry")
	}

	_, entries, err := MutateValueN(s, func(m *Mutation) (int, []AuditRecord, error) {
		return 0, []AuditRecord{testRecord("one"), testRecord("two"), testRecord("three")}, nil
	})
	if err != nil || len(entries) != 3 {
		t.Fatalf("entries=%d err=%v", len(entries), err)
	}
	if ok, _, _, err := s.VerifyAudit(); err != nil || !ok {
		t.Fatalf("chain does not verify after an N-record mutation: %v", err)
	}
	if _, _, err := MutateValueN(s, func(m *Mutation) (int, []AuditRecord, error) { return 0, nil, nil }); err == nil {
		t.Fatal("a change with no ledger entry was accepted")
	}
}

func TestRemovingRenderKeysDropsOnlyThoseAndRefusesTheSameCasesAsFiles(t *testing.T) {
	s := testStore(t)
	tgt := mustAddRenderTarget(t, s, "p", "o/r", "", "ENV", []string{"A", "B", "C"})
	drop := func(names ...string) ([]string, error) {
		var out []string
		_, err := s.Mutate(func(m *Mutation) (AuditRecord, error) {
			_, d, err := m.RemoveRenderKeys(tgt, names)
			out = d
			return testRecord("rm"), err
		})
		return out, err
	}
	if _, err := drop("NOPE"); err == nil {
		t.Fatal("an unmanaged name was accepted")
	}
	if d, err := drop("C", "B", "C"); err != nil || strings.Join(d, ",") != "B,C" {
		t.Fatalf("dropped %v, %v", d, err)
	}
	if _, err := drop("A"); err == nil || !strings.Contains(err.Error(), "target rm") {
		t.Fatalf("the last key was droppable: %v", err)
	}
}

// The shrink waiver names a secret, so selection by Keys alone — which no longer
// holds a dropped key — left the guard with no working waiver.
func TestSelectingRenderTargetsAlsoFindsAKeyOnlyTheLastPushDelivered(t *testing.T) {
	s := testStore(t)
	tgt := mustAddRenderTarget(t, s, "p", "o/r", "", "ENV", []string{"A", "B"})
	other := mustAddRenderTarget(t, s, "q", "o/r", "", "OTHER", []string{"B"})
	if err := s.UpdateTargetPush(tgt.ID, "in sync", "", &PushProvenance{Digest: "d", Keys: []string{"A", "B", "GONE"}}, "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	all, err := s.RenderTargets()
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		project, name string
		want          int
	}{
		{"p", "A", 1},    // in Keys
		{"p", "GONE", 1}, // only in PushedKeys
		{"p", "ZZZ", 0},  // neither
		{"q", "GONE", 0}, // another project's target never matches
		{"q", "B", 1},
	} {
		got, err := RenderTargetsCarrying(all, c.project, c.name)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != c.want {
			t.Errorf("%s/%s selected %d targets, want %d", c.project, c.name, len(got), c.want)
		}
	}
	_ = other
}

func TestTxScopedReadersSeeTheTransactionsOwnWrites(t *testing.T) {
	s := testStore(t)
	_, err := s.Mutate(func(m *Mutation) (AuditRecord, error) {
		sec, err := m.CreateSecret("p", "A", "", false, "")
		if err != nil {
			return AuditRecord{}, err
		}
		if got, err := m.GetSecret("p", "A"); err != nil || got == nil || got.ID != sec.ID {
			t.Errorf("GetSecret in the transaction: %v %v", got, err)
		}
		if all, err := m.ListSecrets(); err != nil || len(all) != 1 {
			t.Errorf("ListSecrets in the transaction: %v %v", all, err)
		}
		if _, err := m.AddGHTarget(sec.ID, "o/r", "", "A"); err != nil {
			return AuditRecord{}, err
		}
		if ts, err := m.TargetsForSecret(sec.ID); err != nil || len(ts) != 1 {
			t.Errorf("TargetsForSecret in the transaction: %v %v", ts, err)
		}
		if ts, err := m.ListTargets(); err != nil || len(ts) != 1 {
			t.Errorf("ListTargets in the transaction: %v %v", ts, err)
		}
		if _, _, err := m.UpsertFileTarget("p", "/f", []string{"A"}, ""); err != nil {
			return AuditRecord{}, err
		}
		if ts, err := m.FileTargetsForProject("p"); err != nil || len(ts) != 1 {
			t.Errorf("FileTargetsForProject in the transaction: %v %v", ts, err)
		}
		return testRecord("readers"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

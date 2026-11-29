package store

import (
	"strings"
	"testing"
)

func deleteRecord(sec *Secret) AuditRecord {
	return AuditRecord{
		Actor: "tester", Action: "secret.delete", SecretID: sec.ID,
		Details:   "ref=" + sec.Project + "/" + sec.Name + " id=" + sec.ID + " versions=0 last_vhash=- provenance=issued",
		EventKind: KindSecretDelete, ActorRole: RoleHuman,
	}
}

func TestDeletingASecretRemovesItButNotItsHistory(t *testing.T) {
	s := testStore(t)
	sec := mustCreateSecret(t, s, "p", "GONE_ONE", "", false)
	mustAddVersion(t, s, sec.ID, []byte("n"), []byte("c"), "vh")

	if _, err := s.Mutate(func(m *Mutation) (AuditRecord, error) {
		return deleteRecord(sec), m.DeleteSecret(sec.ID)
	}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetSecret("p", "GONE_ONE"); got != nil {
		t.Fatal("the row survived")
	}
	if n, _ := s.VersionCount(sec.ID); n != 0 {
		t.Fatalf("%d versions survived", n)
	}
	entries, err := s.ListAudit(0, sec.ID)
	if err != nil || len(entries) != 1 || entries[0].EventKind != KindSecretDelete {
		t.Fatalf("the delete entry is not findable by the deleted secret's id: %v, %v", entries, err)
	}
	if ok, _, _, err := s.VerifyAudit(); err != nil || !ok {
		t.Fatalf("chain does not verify after a delete: %v", err)
	}
	ids, err := s.DeletedSecretIDs("p/GONE_ONE")
	if err != nil || len(ids) != 1 || ids[0] != sec.ID {
		t.Fatalf("ids = %v, %v", ids, err)
	}
	// Underscore and percent are not wildcards.
	for _, ref := range []string{"p/GONEXONE", "p/GONE%"} {
		if ids, _ := s.DeletedSecretIDs(ref); len(ids) != 0 {
			t.Fatalf("%q matched %v", ref, ids)
		}
	}
}

// If the ledger cannot record the delete, the secret must still be there.
func TestADeleteTheLedgerRefusesDoesNotHappen(t *testing.T) {
	s := testStore(t)
	sec := mustCreateSecret(t, s, "p", "STAYS", "", false)
	bad := deleteRecord(sec)
	bad.EventKind = "not_a_kind"
	if _, err := s.Mutate(func(m *Mutation) (AuditRecord, error) { return bad, m.DeleteSecret(sec.ID) }); err == nil {
		t.Fatal("an invalid record was accepted")
	}
	if got, _ := s.GetSecret("p", "STAYS"); got == nil {
		t.Fatal("the secret was deleted without a ledger entry")
	}
}

// The store enforces the one thing it can see, whatever its caller checked.
func TestDeleteRefusesASecretWithAGitHubTargetAttached(t *testing.T) {
	s := testStore(t)
	sec := mustCreateSecret(t, s, "p", "WIRED", "", false)
	mustAddGHTarget(t, s, sec.ID, "o/r", "WIRED")
	_, err := s.Mutate(func(m *Mutation) (AuditRecord, error) { return deleteRecord(sec), m.DeleteSecret(sec.ID) })
	if err == nil || !strings.Contains(err.Error(), "delete secret") {
		t.Fatalf("err = %v", err)
	}
	if got, _ := s.GetSecret("p", "WIRED"); got == nil {
		t.Fatal("the secret was deleted from under its target")
	}
}

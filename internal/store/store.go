// Package store is signet's embedded persistence layer: a single SQLite
// database (modernc.org/sqlite, pure Go) in WAL mode.
//
// Signet deliberately does not use the construct-server shared Postgres: the
// vault must stay available when the docker stack is down — that is exactly
// when it is needed most — and storing the Postgres credential inside Postgres
// would make cold starts circular.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// dbTimeout bounds how long a Store method will wait for a connection from the
// pool. Every query here is a local SQLite read or write measured in
// milliseconds, so this is far above any legitimate call — it exists to put a
// ceiling on one specific failure.
//
// The pool holds a single connection (see Open) and Mutate holds it for the
// duration of its transaction. A Store method called from inside a Mutate
// closure therefore waits for a connection that its own transaction is holding:
// a wait nothing can end, because the transaction cannot progress until the
// closure returns. Unbounded, that is a process wedged forever with no error;
// bounded, it is a context deadline naming the query that could not get a
// connection. Mutation's tx-scoped methods are the way to write from inside a
// closure, and reads belong before the Mutate call.
const dbTimeout = 15 * time.Second

// pooled returns the context every Store-level database call runs under. The
// caller must cancel it after the rows are consumed, not before — a cancelled
// context invalidates rows that have not been scanned yet.
func pooled() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), dbTimeout)
}

// Store wraps the SQLite handle. The mutex serializes writes within this
// process; the chain's total order across processes comes from the
// immediate-locked transaction each write runs in.
type Store struct {
	db *sql.DB
	mu sync.Mutex
}

// Open opens (creating if needed) the database at path and applies migrations.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	// _txlock=immediate takes the write lock at BEGIN rather than at first
	// write. Do not remove it as redundant next to Mutate's explicit
	// transaction — the two are both load-bearing, and neither works alone.
	//
	// Without the transaction, two processes read the same chain head and fork
	// the chain. Without this parameter, the transaction is deferred: it starts
	// SHARED and upgrades to RESERVED at the first write, and two writers
	// holding SHARED deadlock on that upgrade. busy_timeout cannot rescue it,
	// because neither side can make progress by waiting. Stripping either half
	// makes TestConcurrentAppendKeepsChainIntact fail — as a fork, or as
	// SQLITE_BUSY.
	//
	// The driver applies the mode only to write transactions (modernc.org/sqlite
	// tx.go: "begin "+beginMode when !opts.ReadOnly), so reads are unaffected.
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	// SQLite is single-writer; keep the pool at one connection so writes
	// never contend and pragmas apply to every statement.
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying database.
func (s *Store) Close() error { return s.db.Close() }

// Mutation is a set of changes in flight inside one transaction. Its methods
// are the write half of the vault — new versions, targets, policy — and they
// hang off this type rather than off Store so that none of them can be reached
// without the audit entry Mutate demands.
//
// It deliberately does not carry the *Store. The pool is capped at one
// connection (see Open), so calling back into a Store method while this
// transaction is open waits for the connection this transaction is already
// holding — see dbTimeout, which is what stops that being permanent. Reads a
// mutation depends on belong before the Mutate call, or on this type as
// tx-scoped methods of their own.
type Mutation struct {
	tx *sql.Tx
}

// Mutate applies the changes fn makes and the audit entry fn returns to
// describe them, in one transaction: either both land or neither does. It is
// the only way to change vault state, because a mutation this ledger does not
// record is precisely what the ledger exists to make impossible.
//
// fn returns the record instead of receiving one because the record usually
// cannot be written until the change has happened — it names the version number
// or the id the change produced. When the caller also needs something the
// change produced, use MutateValue rather than assigning to a captured
// variable.
//
// Reading the chain head and writing the entry that links to it happen in this
// same immediate-locked transaction. A mutex alone would not do: it orders
// writers within this process, but the vault is also reachable from CLI
// invocations running beside the daemon, and two processes that read the same
// head both write entries claiming the same prev_hash — a fork the append-only
// triggers make unrepairable.
func (s *Store) Mutate(fn func(*Mutation) (AuditRecord, error)) (*AuditEntry, error) {
	_, e, err := MutateValue(s, func(m *Mutation) (struct{}, AuditRecord, error) {
		rec, err := fn(m)
		return struct{}{}, rec, err
	})
	return e, err
}

// MutateValue is Mutate for a change that produces something the caller needs
// afterwards — the version that was written, the target that was attached.
//
// It exists so those values do not have to escape through a variable the
// closure assigns. Such a variable is written before the commit and survives a
// rollback, leaving the caller holding the id of a version or target that does
// not exist. Returning the value instead means it is only ever handed back on
// the path where the change and its ledger entry both landed.
//
// It carries Mutate's guarantees unchanged — same transaction, same chain lock;
// see there for why both are needed. It is a function rather than a method
// because Go does not allow methods to introduce type parameters.
func MutateValue[T any](s *Store, fn func(*Mutation) (T, AuditRecord, error)) (T, *AuditEntry, error) {
	v, entries, err := MutateValueN(s, func(m *Mutation) (T, []AuditRecord, error) {
		v, rec, err := fn(m)
		return v, []AuditRecord{rec}, err
	})
	if err != nil {
		var zero T
		return zero, nil, err
	}
	return v, entries[0], nil
}

// MutateValueN is MutateValue for a change that is several ledger facts: one
// entry per record, all appended in the same transaction as the change, so
// either every one lands with it or none does.
//
// It exists because the alternative at a call site is a loop of Mutate calls,
// and a loop is not atomic: a failure on the second leaves the first change
// committed with the rest unrecorded and unapplied, which is the half-written
// state this package is built to make impossible. rm-key names N keys and
// writes N entries so that `audit --secret` finds each one; they belong to one
// change and share its fate.
//
// At least one record is required: a mutation with no entry is exactly what
// Mutate refuses to allow. The records are built after the change, so they
// are validated as they are appended, inside the transaction: a bad one rolls
// the whole change back.
func MutateValueN[T any](s *Store, fn func(*Mutation) (T, []AuditRecord, error)) (T, []*AuditEntry, error) {
	var zero T

	s.mu.Lock()
	defer s.mu.Unlock()

	ctx, cancel := pooled()
	defer cancel()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, nil, fmt.Errorf("mutate: begin: %w", err)
	}
	defer tx.Rollback()

	v, recs, err := fn(&Mutation{tx: tx})
	if err != nil {
		return zero, nil, err
	}
	if len(recs) == 0 {
		return zero, nil, errors.New("mutate: a change with no ledger entry is refused")
	}
	entries := make([]*AuditEntry, 0, len(recs))
	for _, rec := range recs {
		e, err := appendAuditTx(tx, rec)
		if err != nil {
			return zero, nil, err
		}
		entries = append(entries, e)
	}
	if err := tx.Commit(); err != nil {
		return zero, nil, fmt.Errorf("mutate: commit: %w", err)
	}
	return v, entries, nil
}

// newID returns a random 128-bit hex identifier.
func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("store: id entropy unavailable: %v", err))
	}
	return hex.EncodeToString(b)
}

// migrations are applied in order; schema_migrations records progress.
var migrations = []string{
	// 001 — initial schema.
	`
CREATE TABLE secrets (
    id         TEXT PRIMARY KEY,
    project    TEXT NOT NULL,
    name       TEXT NOT NULL,
    scope      TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT 'active',
    generated  INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (project, name)
);

CREATE TABLE secret_versions (
    id         TEXT PRIMARY KEY,
    secret_id  TEXT NOT NULL REFERENCES secrets(id),
    version_no INTEGER NOT NULL,
    nonce      BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    vhash      TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (secret_id, version_no)
);

CREATE TABLE targets (
    id                     TEXT PRIMARY KEY,
    kind                   TEXT NOT NULL CHECK (kind IN ('file', 'gh-actions')),
    secret_id              TEXT REFERENCES secrets(id),
    project                TEXT,
    config                 TEXT NOT NULL,
    last_pushed_version_id TEXT,
    last_pushed_at         TEXT,
    last_state             TEXT NOT NULL DEFAULT 'never',
    last_error             TEXT,
    created_at             TEXT NOT NULL
);

CREATE TABLE audit_log (
    seq       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    secret_id TEXT,
    target_id TEXT,
    details   TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
);

CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;

CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;

CREATE INDEX idx_versions_secret ON secret_versions(secret_id, version_no DESC);
CREATE INDEX idx_targets_secret  ON targets(secret_id);
CREATE INDEX idx_targets_project ON targets(project);
CREATE INDEX idx_audit_secret    ON audit_log(secret_id);
`,
	// 002 — structured audit ledger. All columns default to the empty/legacy
	// value so entries written before this migration stay byte-identical: they
	// keep verifying under hash version 1, and only new entries are hashed with
	// the extended scheme.
	`
ALTER TABLE audit_log ADD COLUMN event_kind   TEXT    NOT NULL DEFAULT '';
ALTER TABLE audit_log ADD COLUMN actor_role   TEXT    NOT NULL DEFAULT '';
ALTER TABLE audit_log ADD COLUMN status       TEXT    NOT NULL DEFAULT '';
ALTER TABLE audit_log ADD COLUMN hash_version INTEGER NOT NULL DEFAULT 1;

CREATE INDEX idx_audit_kind_ts ON audit_log(event_kind, ts);
`,
	// 003 — derived secrets. A non-empty derivation means the value is composed
	// from other secrets at read time and this entry has no secret_versions row
	// of its own; see internal/derive. Defaulting to '' leaves every existing
	// secret plainly non-derived, so nothing needs backfilling.
	//
	// The template is stored in the clear, unlike every value in this database.
	// That is deliberate: a derivation is a *relationship* between entries, and
	// the blind registry already exposes relationships — projects, names,
	// targets — so that drift can be reasoned about without the master key. It
	// does mean the literal text around the references (a host, a username, a
	// scheme) is readable from the database alone, which is why `derive` refuses
	// a template with no references: that is the shape that would smuggle a
	// credential into a metadata column.
	`
ALTER TABLE secrets ADD COLUMN derivation TEXT NOT NULL DEFAULT '';
`,
	// 004 — drift detection for derived secrets on gh-actions targets.
	//
	// GHState answers "is this destination current?" by comparing the target's
	// last pushed version id against the secret's current version. A derived
	// secret has neither, so that comparison fell through to "in sync" and
	// stayed there however far its inputs moved — a destination reporting
	// health it could not have checked. The digest is what it compares instead:
	// an HMAC of the resolved value under the master key (see vault.ValueDigest),
	// so the same value gives the same digest while the database alone reveals
	// only whether two values differ.
	`
ALTER TABLE targets ADD COLUMN last_pushed_digest TEXT NOT NULL DEFAULT '';
`,
	// 005 — rendered blob targets, and the environment scope both GitHub kinds
	// can carry.
	//
	// A gh-render target delivers a whole rendered env file as the value of one
	// GitHub secret, so it is project-scoped like a file target and key-shaped
	// like neither of the existing kinds. Widening the kind CHECK means
	// rebuilding the table: SQLite has no ALTER for a constraint.
	//
	// last_pushed_keys records the key set the last successful push carried. It
	// is what makes a shrinking render refusable — the destination's value is
	// never readable back, so the only account of what is currently deployed is
	// the one signet keeps of what it last sent. Without it, a key dropped from
	// the vault leaves the deployed environment silently, which is the exact
	// failure this whole target kind exists to end.
	`
CREATE TABLE targets_new (
    id                     TEXT PRIMARY KEY,
    kind                   TEXT NOT NULL CHECK (kind IN ('file', 'gh-actions', 'gh-render')),
    secret_id              TEXT REFERENCES secrets(id),
    project                TEXT,
    config                 TEXT NOT NULL,
    last_pushed_version_id TEXT,
    last_pushed_at         TEXT,
    last_state             TEXT NOT NULL DEFAULT 'never',
    last_error             TEXT,
    created_at             TEXT NOT NULL,
    last_pushed_digest     TEXT NOT NULL DEFAULT '',
    last_pushed_keys       TEXT NOT NULL DEFAULT ''
);

INSERT INTO targets_new
    (id, kind, secret_id, project, config, last_pushed_version_id,
     last_pushed_at, last_state, last_error, created_at, last_pushed_digest)
SELECT id, kind, secret_id, project, config, last_pushed_version_id,
       last_pushed_at, last_state, last_error, created_at, last_pushed_digest
FROM targets;

DROP TABLE targets;
ALTER TABLE targets_new RENAME TO targets;

CREATE INDEX idx_targets_secret  ON targets(secret_id);
CREATE INDEX idx_targets_project ON targets(project);
`,
}

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY)`); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	var current int
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	for i := current; i < len(migrations); i++ {
		tx, err := s.db.Begin()
		if err != nil {
			return fmt.Errorf("migrate %d: %w", i+1, err)
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migrate %d: %w", i+1, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version) VALUES (?)`, i+1); err != nil {
			tx.Rollback()
			return fmt.Errorf("migrate %d: %w", i+1, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migrate %d: %w", i+1, err)
		}
	}
	return nil
}

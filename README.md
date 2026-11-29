# Signet

Credential vault and outbound-sync control plane for the Construct (IDEA-13,
first slice). A single static Go binary — CLI + thin HTTP API — that is the
source of truth for the `.env` files scattered across `~/projects` and for the
secrets that must also live off-box (GitHub Actions repo secrets).

Signet is **host-resident**, not part of the docker stack: the vault has to
keep working when the stack is down, which is exactly when you need it. State
is a single SQLite file; crypto is AES-256-GCM under a master key file.

```
signet init                                          # master key + database
signet import --project lyceum ~/projects/lyceum/.env
signet generate --project construct-server --name API_TOKEN   # signet mints it
signet set --project construct-server --name API_TOKEN        # value on stdin
signet rotate --secret construct-server/API_TOKEN             # new value + fan-out
signet expire --secret construct-server/API_TOKEN --on 2027-02-24   # date only, value untouched
signet target add --secret construct-server/RELEASE_BOT_PRIVATE_KEY \
    --gh-repo Einlanzerous/purser
signet target list [--secret <p>/<NAME>] [--project <p>]
signet target add-key --project <p> --path </path/.env> --name NAME
signet target rm-key --project <p> --path </path/.env> --name NAME   # the inverse; render removes that line
signet target rm --secret <p>/<NAME> --gh-repo owner/name   # detach only
signet delete --secret <p>/<NAME> [--yes]           # erase a secret nothing delivers; dry run without --yes
signet sync --check                                  # can the PAT reach every repo?
signet sync                                          # seal & push to GitHub Actions
signet render --project lyceum --check               # drift-check the env file
signet render --project lyceum                       # write it
signet exec --project lyceum -- ./deploy.sh          # inject; never printed
signet exec --project lyceum --redact -- ./probe.sh  # and filter what comes back
signet status
signet audit --verify
signet serve                                         # HTTP mirror for Switchyard
```

**Detaching a target removes signet's record, nothing else.** `target rm` (and
the mirror's `remove-target`) stop signet managing a destination; the Actions
secret in the repo, or the rendered env file on disk, is left exactly as it is.
Deleting a credential from a repo can break that repo's workflows, and that call
belongs to whoever owns it. Both the CLI and the API say so in their output.
Audit entries naming a removed target keep pointing at it — the chain is
append-only, so history is not rewritten when a target goes away.

**`render` merges; it does not retype the file.** The managed keys get the
vault's current values and every other line survives — comments, blank-line
grouping, key order, and keys signet does not manage. These files are
hand-maintained and gitignored, so anything a canonical rewrite dropped would be
gone with no copy to restore from, and `render` is what you reach for when a file
is *already* in trouble. Two consequences worth knowing:

- A key present in the file but not on the target is **kept**, and both `render`
  and `render --check` name it. `--prune` deletes those keys instead, listing
  each one on the terminal and in the audit entry; `render --check --prune` is
  the dry run for it.
- A file that exists but does not parse is an error, not a rewrite. Signet will
  not overwrite content it could not read, and `--check`, `target list` and
  `status` all report that file as `unreadable` rather than as drift, since
  render is not going to fix it.
- An existing file keeps the mode and ownership it already has; the recorded
  mode applies to a file signet is creating. A `.env` deliberately set to 0640
  for a service group stays that way.
- Multi-line values (PEM keys) are written as literal blocks, not collapsed to
  backslash-escaped single lines, so a rotation does not change a file's format
  out from under `source .env` or compose's `env_file`.

**Taking a key back out is `target rm-key`, and it is per target.** `add-key`
had no inverse, so a key once added stayed (SGNT-39). `signet target rm-key`
drops named keys from one target's key set without detaching the target; the
secret and every other target are untouched, so `ANTHROPIC_API_KEY` can leave a
render and stay on its repo secret. It refuses a name the target does not
manage (listing what it does) and refuses to empty the target, which is
`target rm`. A per-secret GitHub target has no key set: `rm-key --secret` is a
usage error pointing at `target rm --secret`. Each dropped key writes its own
ledger entry (found by `audit --secret p/K`), all in the one transaction as the
change.

- **File target.** `render` merges, so a key that merely left the key set would
  stay in the file for good. rm-key therefore moves it to the target's `retired`
  list, and the next `render` removes exactly that line — not the comments, not
  the keys signet does not manage (that is what `--prune` would take), and not
  the file's mode. It does so only when the file holds the vault's value for it;
  if the value differs the line may be the only copy, so render keeps it, says
  so, and exits non-zero. `render --check`, `status`, `target list` and the
  mirror report a pending retired key (`retired (pending removal)`), and
  `add-key` or `import` of the name puts it back. rm-key refuses a secret the
  vault does not hold, since render would delete the line with no copy left.
  A binary older than this field would re-save the target without its `retired`
  list, so confirm `signet version` on the host before relying on it, and note
  that `target rm` of a target with a pending list says the file still holds the
  keys.
- **Rendered target.** Nothing is queued: the blob is rebuilt from the key set at
  every push, so the next `sync` simply carries one key fewer — and is refused as
  a shrink, which is the point of that guard. rm-key prints the exact waiver,
  `signet sync --secret p/K --allow-shrink`; selection by `--secret` matches a
  target whose last push delivered K, not only one whose key set holds it (the
  CLI and the API share one selector). `render --check`, `status` and `target
  list` show the pending shrink before sync does, and the mirror carries it as
  `pending_drop`. Until the waived sync runs, an unfiltered `sync` exits non-zero.
  When the key is dropped from several renders, that one command still works:
  a narrowed `--allow-shrink` is accepted while every shrinking target drops
  exactly the named key, and refused (naming the extras) if one would also lose a
  key you did not name. An unfiltered `--allow-shrink` is refused for more than one
  target. A single shrinking target is waived whatever it drops; two renders that
  each drop several keys have no single waiver (the refusal names the route: add
  the unintended keys back, waive one key at a time).
  The HTTP API still cannot waive a shrink.

**Erasing a secret is `signet delete`, and it is refused while anything still
uses it.** A vault that only grows made "no target" ambiguous: was a secret
deliberately undelivered, or not wired up yet? With `delete`, the first case stops
existing — a `-` in `status`'s TARGETS column means not wired up (SGNT-39).
`signet delete --secret p/NAME` is a dry run: it prints the version count, the
last value hash, and every blocker, and exits non-zero if there are any. `--yes`
deletes the versions and the row, and writes one `secret_delete` ledger entry
(`ref=p/NAME id=… versions=N last_vhash=… provenance=…`, never a value) in the same
transaction. It is irreversible: the recovery for a mistaken delete is the
credential's issuer, not signet.

It is refused, naming each blocker and its fix, while the secret has a GitHub
target, is in any file target's key set or pending-removal (`retired`) list, is in
a rendered target's key set or in what its last push delivered, is read by a
derived secret, or is `signet/SIGNET_PAT`. The checks read targets and the
derivation graph, never a project name (a project can share a name with a dead
one while a secret in it keeps a live target), and they run again inside the
deleting transaction, so a `derive` or `target add` that lands after the dry run
is caught. There is no `--project` form and no API route. `delete` is not on the
agent allowlist: each run is a human's decision.

Once a secret is gone, `signet audit --secret p/NAME` shows its `secret.delete`
entries (every one, if the name was deleted, recreated and deleted again) and the
ledger of each deleted id, instead of an error. While a recreated secret of that
name is live, the command follows the live one; the earlier incarnation's history is
reachable through its `secret.delete` entry. The mirror relays the new
`secret_delete` kind as an opaque string, and a deleted secret simply stops
appearing in it.

**Being in the vault and being rendered are different states.** `set` stores a
value; only `import` or `target add-key` records that a file *wants* it. `set`
warns when it writes a key no file target lists, because otherwise the gap is
invisible until someone runs `render --check` by hand.

## The two secret classes

| Class | Example | Model |
|---|---|---|
| **Managed, not blind** | `~/projects/*/.env` dev files | Signet is the registry + renderer + drift detector. The human (and their agents) can read these files — pretending otherwise would be blindness theater. |
| **Blind (future)** | `.env.vault` for the compose stack | Daemon-owned file, mode 0600, separate system user; agents never get read access to a valid injection destination. Lands with the Phase-2 watcher/healer work. |

## Minting versus setting, and why they are separate verbs

`signet generate` mints a value and stores it. `signet set` reads one from
stdin. They differ in whether a credential passes through whatever is running
the command, which is the distinction worth gating — and Claude Code's
permission rules match a command **prefix**, so they can gate a verb and cannot
gate a flag:

```
Bash(signet set --generate:*)
  matches  signet set --generate --project p --name N
  misses   signet set --project p --name N --generate
```

A rule whose correctness depends on argument order is not a rule. As separate
verbs, `Bash(signet generate:*)` grants exactly the half that never carries
plaintext inward. `set --generate` still works and does the same thing.

**Minting over an existing value needs `--replace`** — from `generate` *and*
from `set --generate`, since they perform the identical write and a guard one
of them walks around is not a guard. Minting is the case that needs it: the
replaced value is gone and nobody ever saw the new one, so an accidental
overwrite of a live PAT is unrecoverable in a way an accidental `set` — where
you supplied the value — is not. On a secret signet already minted, the message
points at `rotate` instead; that is the operation you almost certainly want,
since it also pushes.

**`signet import` records imported values as externally issued**, so a secret
whose value came from an env file stops being rotatable even if signet minted
an earlier one. The provenance follows the *value*, not the secret.

`signet expire --secret p/NAME (--on YYYY-MM-DD | --clear)` sets or clears the
expiry of a secret already in the vault, for when it was stored without
`--expires` and `set`/`rotate` would make you supply a value again. It never
reads stdin, decrypts or prints the value, and writes no new version. It is the
same function as the API's `set-expiry` and records the same `secret.set-expiry`
entry, with outcome `updated` or `unchanged` (the date was already that).
`--on` with `--clear`, a date that is not `YYYY-MM-DD`, or an unknown secret
exits non-zero and changes nothing.

A write that does not push — `set`, `generate` — warns when the secret (or a
derived secret built on it) has GitHub destinations still holding the previous
value, and names the `sync` commands that fix it.

`signet rotate --secret p/NAME [--expires YYYY-MM-DD] [--no-sync]` mints a
replacement for a secret signet already minted, then pushes it — **and pushes
every derived secret built on it**, since those changed at the same instant and
their own destinations would otherwise keep a value composed from the previous
version.

It refuses externally-issued secrets (signet can fan out a new value, not mint
one) and derived secrets (they have no value of their own — rotate an input),
re-checking both inside the write transaction so the refusal is binding rather
than advisory. `--expires` moves the expiry with the value; without it, an
existing expiry is reported as unchanged rather than left to silently describe
the version this command replaced. A push failure exits non-zero: a rotation
that lands in the vault and not at the destination leaves the old value live
where it is actually used.

## Derived secrets

A secret whose value is **composed from other secrets** holds a template instead
of a value:

```
signet derive --project drydock --name DRYDOCK_DATABASE_URL \
  --from 'postgres://drydock_user:{{construct-server/DRYDOCK_DB_PASSWORD}}@127.0.0.1:5432/drydock'
```

`{{NAME}}` refers to the deriving secret's own project; `{{project/NAME}}`
crosses projects, which the motivating case requires — the password lives in
`construct-server` and the DSN in `drydock`.

**Nothing is stored.** The value is expanded on every render, reveal and sync,
which is the whole point: a composed value that is written down can fall out of
step with what it was composed from. Before this existed, rotating the password
left the DSN silently wrong *and* `render --check` reported both files in sync,
because each entry individually matched what the vault held. The one tool whose
job is noticing divergence structurally could not notice it.

Consequences worth knowing:

- **A derived secret cannot be `set` or rotated.** It has no value of its own.
  Rotate one of its inputs, or change the template with `derive --from`.
  `signet import` skips it for the same reason and says which keys it skipped —
  re-importing a file signet rendered would otherwise store a copy of the
  composed value, which is the drift this exists to prevent.
- **Setting an input names what else just changed**, following chains and
  crossing projects, and which renders to run.
- **`reveal` prints the value on stdout and its provenance on stderr**, so it
  stays pipeable while still answering "where did this come from". It also
  appends an audit entry to **each input's** ledger: revealing a composed value
  discloses its inputs' plaintext, and that has to be recorded where someone
  investigating *that* credential would look.
- **Converting an existing stored secret needs `--replace`.** Its stored value
  may be live somewhere signet cannot see, so discarding it is deliberate. The
  old versions stay in history and stop being read — `derive --clear` puts the
  last one back and makes the secret ordinary again.
- **Drift is tracked by an HMAC of the resolved value**, since there is no
  version to compare. `status` shows `derived #<digest>`, never a version hash:
  a converted secret's old versions are abandoned, and printing one would
  present a value nothing reads as current.
- **A derivation naming no secrets is refused.** That is a constant, which is
  what an ordinary secret already is.
- **Cycles are refused** with the chain that forms them.
- **The template is stored unencrypted**, unlike every value in this database. It
  is a relationship between entries — the same class of metadata as projects,
  names and targets, which the blind mirror already exposes so drift can be
  reasoned about without the master key. Do not put credential material in the
  literal text around the references.

### Transforms

A reference can be put through a named transform on its way into the template:

```
signet derive --project drydock --name DRYDOCK_AUTH_PASSWORD_HASH \
  --from '{{DRYDOCK_AUTH_PASSWORD | scrypt}}'
```

| transform | output |
|---|---|
| `base64` | standard base64 with padding — a Kubernetes Secret's data field, half of a basic-auth header |
| `hex` | lowercase hex |
| `scrypt` | `scrypt$16384$8$1$<salt>$<hash>`, the format Drydock's `verifyPassword` reads |
| `bcrypt` | **refused** at declaration, with the reason |

The pipe has to have a space on each side. Names are not validated anywhere in
signet, so `a|b` and `a:b` can be secret names, and whitespace inside a
reference was already an error — which makes `NAME | scrypt` a form no stored
template can contain, and leaves every existing template meaning what it meant.
One transform per reference; to chain, derive an intermediate secret. Basic auth
is base64 of `user:password`, so derive the pair (`{{USER}}:{{PW}}`) and then
`Basic {{PAIR | base64}}`.

**A transform must give the same output every time**, because the value is
computed on every read and never stored. One that does not — any password hash
with a random salt — would change on every render and make `render --check`
report permanent drift: the failure derived secrets exist to remove, back again
and louder, which teaches an operator to skip the drift report on the run where
it is right. So this is enforced where a transform is *declared*: a name is
accepted only if it is in the registry (`internal/derive/transform.go`), a suite
test applies every entry repeatedly and compares, and `bcrypt` is recognised only to
be refused — its library takes no salt from the caller, so there is no way to
make it deterministic.

**How `scrypt` gets a salt that is stable.** The salt is an HMAC, under the
master key, of the deriving secret's name and the input value. That gives it the
properties the alternatives each lack: it is the same on every read of an
unchanged vault; it changes when the password does, which a salt fixed per secret
would not; and without the master key it cannot be predicted, so putting the
value in its own salt gives an attacker holding the hash nothing to precompute.
Nothing extra is stored — the salt is written into the hash string, where a
verifier looks for it. Consequences: the hash is a function of the master key, so
a vault re-created under a different key renders a different hash (signet has no
verb that changes the key, and a restore with the same key changes nothing); the
same password hashed in two secrets gives two different hashes; and each read
costs one scrypt — about 30 ms and 16 MiB on this host — including each request
to the mirror, which resolves every derived secret uncached.

Determinism also means rotating back to an earlier password reproduces that
password's earlier hash, byte for byte — a rotation to a new value always moves
the salt, but nothing remembers the old ones.

`scrypt` refuses an empty input rather than produce a hash that accepts an empty
login. There is deliberately no bare `sha256`: an unsalted hash of a low-entropy
secret is brute-forceable from wherever it lands, which is why signet keys its own
digests, and a hash you want in a config file is what `scrypt` is for.

`reveal` treats a transformed secret like any composed one: the value on stdout,
the template — transform included — on stderr, and an entry on each input's
ledger. That entry is written whatever the transform: a `base64` discloses the
input outright, and a `scrypt` still hands over something to attack offline.

## Running a command with secrets — `signet exec`

```sh
signet exec --project construct-server -- ./deploy.sh
signet exec --secret construct-server/PURSER_CF_API_TOKEN -- ./cf-probe.sh
signet exec --project drydock --redact -- pytest -q
```

The values are resolved, placed in the child's environment keyed by secret
name, and never written to a terminal. `--secret` is repeatable and wins over
`--project` for the same key, which is how one value is swapped out of an
otherwise ordinary project environment.

The invariant this serves is **"plaintext never enters the transcript"** — not
"only certain commands may read secrets". Those are different, and only the
first is achievable: a permission rule matches a tool invocation, not the
processes it spawns, so a script that calls `signet reveal` internally runs
unprompted while the honest direct path is refused. Gating the verb costs the
capability without buying the guarantee. `exec` is the shape that does buy it,
and it is the same one `op run`, `aws-vault exec`, `chamber exec` and
`doppler run` arrived at.

Details worth knowing:

- **A secret that cannot be resolved is an error**, not an omission. The child
  would otherwise start with the variable unset and read it as empty. A secret
  registered but never given a value is skipped by a `--project` sweep, since
  that is absent rather than broken.
- **Injected values override inherited ones.** An inherited variable of the same
  name is the stale copy signet exists to replace.
- **The child's exit code is signet's exit code.** `signet exec -- pytest` is
  asked to run pytest, and a wrapper needs pytest's answer.
- **SIGINT and SIGTERM are forwarded**, so a supervisor or CI cancel does not
  kill the wrapper and orphan the command holding the credentials.
- **Every injection is audited per secret**, under the same event kind as
  `reveal` — including the inputs of a derived secret, whose values it carries.
  `signet audit --secret <input>` shows the disclosure.

## Where plaintext leaves, and what the ledger records

Values leave the vault through `reveal`, `exec`, a rendered file target, the
sealed push to GitHub, and the read of the GitHub PAT itself. **Every one of
them writes an entry carrying the `SecretID`**, because the question the ledger
has to answer is asked from the credential's side — *where has this value been*
— and `signet audit --secret <ref>` filters on exactly that. An entry naming
only a target answers it empty.

A **disclosure of a derived secret is a disclosure of its inputs**, so each
channel also writes against every secret the value was composed from,
transitively and across projects. That rule lives in `internal/disclose`; a new
egress path inherits it rather than restating it.

**Adding a channel means updating three places**, and they are deliberately not
collapsed into one: `internal/disclose`'s list, which is the authoritative
count and the one a maintainer is told to treat as a checklist; the **Boundary**
section above, because that is where the security perimeter is stated and where
the agent-allowlist decision is made; and here. The count went stale in all
three during the change that introduced the fifth and sixth channels, which is
the argument for naming the obligation rather than trusting a cross-reference.

**This makes renders wordy on purpose.** A 95-key render writes 95 per-secret
entries beside its one per-target entry. That is the trade — an entry that is
not *on* the credential is not findable *from* it — but it means the default
`signet audit` (newest 50) can be a page of `secret.render` rows with the
`render` entry they cite pushed off the end. Reach it with `--limit`, or ask
from the side you actually care about:

```
signet audit --secret construct-server/DB_PASSWORD   # where has this been written
signet audit --limit 200                             # the render entry itself
```

### `--redact`

Filters the child's stdout and stderr, replacing any value signet manages with
`«redacted:project/NAME»`:

```
$ signet exec --project construct-server --redact -- ./probe.sh
signet: redacting 96 value(s) from the child's output; 2 shorter than 8 chars are NOT redacted: construct-server/AMBER_TAG, construct-server/DRYDOCK_TAG
Authorization: Bearer «redacted:construct-server/PURSER_CF_API_TOKEN»
```

This flips the guarantee from *"the caller did not echo it"* to *"the stream was
filtered on the way out"*. An accidental `echo $TOKEN`, a curl dumping request
headers on error, a stack trace carrying the environment — all become
non-events. No generic secret tool can do this, because none of them know the
value set.

The filter covers **every value the vault can resolve**, not only what this
invocation injected: a command that reads a credential from a file signet also
manages leaks a value signet knows perfectly well.

**Its limits, which are not incidental:**

- **It bounds accidents, not intent.** `signet exec -- printenv` still exists.
  Redaction matches literal values, so a secret that has been base64'd,
  line-wrapped, or otherwise transformed passes through untouched. Reading
  `--redact` as a boundary against a hostile process would be the same false
  guarantee as the permission rule it replaces.
- **The injected values are visible to other processes.** While the child runs,
  anything running as the same user can read `/proc/<pid>/environ`. That is
  inherent to environment injection and true of every tool in this class, but it
  is worth stating in the agent case, where other commands genuinely do run as
  the same user.
- **Values shorter than 8 characters are not redacted**, and are named on the
  summary line. Redacting `5432` or `true` would replace ordinary text
  throughout the output, and an operator who learns to read past
  `«redacted:…»` will read past the one that mattered.
- **The coverage summary is on stderr**, because on stdout it would corrupt
  anything being piped. So `--redact 2>/dev/null` gives you a filtered stdout
  with no record of what was *not* filtered. If you discard stderr, you discard
  the caveat that qualifies the guarantee.
- **Do not use it when the command's output is the artifact.** The filter
  applies to stdout, so a command whose job is to *produce* a file containing
  credentials will produce one full of placeholders.
- **The child loses its terminal**, since its output goes through a pipe.
  Progress bars, colour, and anything asking `isatty` will behave as though
  redirected. This is why it is a flag rather than the default.

## Boundary

- **The HTTP API never returns plaintext.** It serves metadata, version hashes
  (`#a3f9c1` = first 6 hex of SHA-256(nonce‖ciphertext) — never derived from
  plaintext alone), sync state, and the audit chain. The Switchyard admin UI is
  a *blind mirror* built on exactly this surface.
- Plaintext leaves the vault in five audited ways only: `signet reveal`
  (stdout), `signet exec` (a child process's environment), rendered env-file
  targets, the sealed push to GitHub Actions, and signet's own read of the
  GitHub PAT. Every one records against the credential — see "Where plaintext
  leaves, and what the ledger records" for what that means.
- **Ledger attribution**: CLI writes record `human` unless `SIGNET_ACTOR_ROLE`
  says otherwise. Agents driving allowlisted verbs should set it to
  `rule_engine`, or their changes are indistinguishable from a person's in a
  log whose purpose is saying who acted. Only roles an API caller could declare
  are accepted — `daemon` and `healer` mean signet acted on its own initiative,
  which nothing outside the daemon can honestly assert — and an unusable value
  fails before the command does any work.
- Rotation of externally-issued credentials (GitHub App keys, API keys) is
  human-in-the-loop by design: Signet automates the **fan-out**, not the
  minting. `rotate` only self-serves for secrets signet minted itself
  (`signet generate`); everything else is refused with instructions.
- Every mutation appends to a hash-chained, append-only audit log (SQLite
  triggers block UPDATE/DELETE; `signet audit --verify` walks the chain). Each
  entry is typed — event kind, actor role, structured outcome — and those fields
  are covered by the hash, so they are as tamper-evident as the text beside them.
  The change and its entry share one transaction: a write the ledger cannot
  record does not happen at all.
- Switchyard's own webhook deliveries and rule fires stay in Switchyard's
  Postgres. Signet is a credential vault and control plane, not Switchyard's
  automation log; the `webhook_delivery` / `rule_fire` kinds are for actions the
  **daemon itself** performs.

## GitHub Actions sync

GitHub resolves `${{ secrets.* }}` from its own store — a local vault can never
serve workflows at runtime, so push-sync is the mechanism: fetch the repo
public key, seal with a libsodium-compatible anonymous box, PUT the secret.
Drift is metadata-based (GitHub never returns values): a destination updated
out-of-band after our last push, or missing entirely, counts as drift.

Sync authenticates with a fine-grained PAT holding *Secrets: read/write* on the
target repos. This is the vault's **root credential** — it cannot itself be
blind, and its expiry should be tracked in the vault like anything else.

`sync` resolves it in order, most specific first:

1. `SIGNET_GITHUB_TOKEN` from the environment
2. `SIGNET_PAT` from the environment
3. `signet/SIGNET_PAT` from the vault
4. otherwise it fails, naming all three by name

A variable holding only whitespace carries no credential and falls through to
the next step, including from step 1 to step 2 — a CRLF-terminated line
exported from a `.env` file is not a token, and letting one shadow either the
`SIGNET_PAT` behind it or the vault would spend the run on a 401 that names
neither the variable nor the whitespace in it. This is decided in `config`,
where the two variables collapse into one value, so it holds for `serve` as
much as for `sync`: the daemon is the component actually fed from an env file.

That same collapse is why step 4 recites the whole chain. By the time a resolve
fails, signet genuinely cannot tell which variable was consulted, so naming
only the first would misdirect whoever exported the second.

Step 3 is what keeps the root credential out of the caller's hands: the vault
holds its own PAT like any other secret, so `signet sync` needs no wrapper
arranging the environment first, and nothing has to put the token on a command
line to get it there. The fallback decrypts a credential, so it is recorded in
the ledger as a `secret_reveal` and printed on stderr rather than happening
silently, and a PAT whose expiry day has passed is refused at this seam, with
the date — a dead PAT otherwise arrives as a bare 401 from GitHub. Only
`sync` and the `target add` preflight below read the vault this way; `serve`
still takes its token from the environment. Each read is a `secret_reveal`
entry that states which of the two it was, so an audit of the root credential
can tell a push from a check.

### Environment secrets, and whole-file rendered targets

A GitHub secret can be scoped to a **deployment environment** rather than to the
repository. That is not a label on the same thing: the secret lives behind
`/repos/{owner}/{repo}/environments/{env}/secrets/...` and is sealed with the
*environment's* public key, so sealing against the repository key and PUTting to
the environment path produces a secret GitHub stores and no workflow can read.
`--gh-environment` carries the scope, and everything downstream — the push, the
drift check, the preflight probe — follows it to the right endpoints.

```
signet target add --secret csrv/API_TOKEN --gh-repo owner/name --gh-environment home-server
```

The environment is part of the destination's identity, not a note beside it. The
same secret name in the same repository is one destination at repository scope
and a different one under an environment, so `(repo, environment, secret_name)`
is what `target add` refuses to duplicate.

A **rendered target** (`gh-render`) is the other axis: a whole env file,
delivered as the value of a single secret. It belongs to a project rather than
to one secret, carries its own key set, and is pushed as one atomic blob whose
digest is its drift record.

```
signet target add --project construct-server --render-as-secret \
  --gh-repo Einlanzerous/construct-server \
  --gh-environment home-server --gh-secret PROD_ENV_FILE
```

The key set is **seeded from the project's file target**, not from the whole
project. "Every secret in the project" is wrong in both directions: it carries
keys the environment has never held into it, and it makes every later
`signet set` on that project a silent change to a live environment. Widening
stays an explicit act:

```
signet target add-key --project construct-server --gh-secret PROD_ENV_FILE --name AMBER_TAG
```

#### Why this kind is guarded more heavily than the others

A rendered target is the only destination where **an absent key is invisible**.
GitHub never returns a secret's value, so nothing can diff the destination
against the vault; and the consumer of an env file interpolates a missing key to
the empty string, so a short file deploys a half-configured container rather
than failing. Three production incidents took exactly that shape. Four guards
sit in front of it:

- **A target that manages no keys refuses the push.** The blob it would deliver
  is a complete, well-formed env file containing nothing, which the consumer
  would apply in full — the most destructive thing this code can do, and the one
  the shrink guard below cannot catch, because a first push has no previous
  delivery to compare against.
- **A managed key with no value refuses the whole push.** Not a partial render —
  a shorter env file is still a valid env file, which is precisely the danger.
  `signet render --project <p> --check` reports this as `INCOMPLETE` before a
  sync discovers it.
- **A render that would deliver fewer keys than the last push is refused**, and
  the refusal is recorded in the ledger. Signet's record of what it last sent is
  the only account of what the destination holds. `--allow-shrink` overrides it
  when the removal is deliberate — but only for a run narrowed to one rendered
  target with `--secret`, so the waiver names the environment it is meant for
  rather than covering every target the run happens to touch.
- **`--against` compares the render against a live env file.** This is the only
  guard that covers the *first* push, which has no previous delivery to compare
  with:

```
signet render --project construct-server --check --against /opt/construct-server/.env
```

It names each key the file has and the render lacks — every one of which would
go empty in the deployed environment on the next deploy — and counts the ones it
would add. An empty report is what makes a first push safe.

`--check` **exits non-zero** when it finds anything that would stop a push:
keys that would be dropped, managed keys the vault cannot resolve, or a target
that manages nothing at all — or, for a file target, a retired key whose file
value differs from the vault's, which render would refuse to remove. The report is printed in full either way, so the
command is equally usable by eye and as a gate in a deploy script.

### A state marked `*` has a reason printed with it

A refused push is reported as `drift`, not `error`. That is deliberate: nothing
was sealed and nothing was sent, so the destination still holds what the last
successful push put there, and *stale* is the fact an operator acts on. Pinning
the target to `error` would hide the drift underneath it until some later sync
succeeded.

But "drift" does not say a push was **declined**, which is what explains the
drift and usually names the fix. So a state whose word does not carry its reason
is marked with a trailing `*`, and the reason is printed alongside:

```
$ signet target list --project construct-server
SECRET                      KIND       DESTINATION                        STATE   LAST SYNCED
construct-server (95 keys)  gh-render  o/r · home-server · PROD_ENV_FILE  drift*  2026-08-20T00:00:00Z

  * o/r · home-server · PROD_ENV_FILE — the last push attempt was declined: this render …
```

`signet status`, `signet target list` and `signet render --check` all do this,
through one function. The note at the end of a `render` is prose and prints no
state word, so it carries the same reason inline rather than marking anything —
but it comes from that same function, so the four cannot word one fact four
ways. A **refusal** reads as `the last push attempt was declined` and a **failure**
as `last push failed`, because the two are different facts: after a refusal the
deployed environment is intact and stale, and after a failure that is not known.

**Only three states are marked** — `error`, and `drift` or `unknown` on a
target whose last push was refused. The recorded reason outlives the refusal
(nothing clears it short of a later successful push), so marking on its presence
alone would show an operator who *fixed* a refusal a `never*` or `in sync*`
still quoting the refusal they just fixed, at the moment they were checking
whether the fix took.

`unknown` is on that list as a **guard, not a state you will see** — and the
caveat comes first because everything after it is conditional. **No push path
writes a row that reaches it:** every success path that writes a row `GHState`
answers fills one of the two fingerprint columns, and every refusal or failure
leaves the timestamp alone. (`render`'s file-target write fills neither and does
set the timestamp — but file targets are answered by `fileState`, and `GHState`
is never called on one. `GHState`'s own doc enumerates the writers in full, so
the claim can be audited rather than trusted.)
It is kept because the alternative is answering `drift` — a definite claim —
off a column nobody wrote, which is the assumption `GHState` exists to refuse.
A future push path that leaves a fingerprint unwritten gets the honest answer
instead of inheriting the confident one.

If one ever does, the word means *delivered once, with nothing recorded to
compare* — signet cannot say whether the destination is current. A refusal
leaves those columns untouched, so such a target that is then refused would
carry a refusal **still in force**, and suppressing the reason under a word that
already admits it cannot tell you anything would leave nothing to act on. That
is why it is marked.

It is deliberately narrow. An empty fingerprint alone is not enough: a target
that recorded a **version id** was delivered a stored value, so if that secret
is derived now the destination provably holds something the vault has replaced,
and that is reported as `drift` — which is the one shape here a real vault does
hold, reached by `derive --replace` on a secret with an existing target.

**A reason is history, and is worded as history.** Nothing recomputes whether it
still holds, so a `drift*` note can name a condition already fixed — set the key
a refusal asked for and the render resolves, differs from what was delivered,
and reports `drift` with that refusal still quoted. The mark is earned (the
target *is* stale, and `sync` *is* the next step) but the text may be out of
date, which is why it reads "the last push attempt was declined: …" rather than an
imperative. Recomputing currency would mean re-deriving every refusal kind in
the view, and the transport failures behind `error` cannot be re-derived at all.

`unresolved` is not a state signet derives — it is a word `target list` and
`status` substitute when a secret's value cannot be resolved at all. It still
carries the mark and the note, because the underlying state is what decides
them: a target whose last push failed, on a secret that has *also* stopped
resolving, would otherwise print a bare word and put the push failure back
where only `signet audit` could reach it.

`empty` and `incomplete` are marked too, from a **second source**. Their reason
cannot be quoted from `LastError` — nothing was attempted, so there is no
history to quote — so it is *derived* on every view from the vault as it stands:
the keys a target manages but the vault cannot supply, or the fact that it
manages none. Being recomputed rather than recalled, a derived reason is true by
construction and needs no gate; the history reasons above need one precisely
because they outlive the decision they record.

One place produces the sentence, so `target list`, `status`, `render --check`
and the note at the end of a `render` cannot describe one refusal two ways —
the same property the quoted reasons have. It is the sentence `sync` itself
would refuse with:

```
$ signet target list --project construct-server
SECRET                     KIND       DESTINATION                        STATE        LAST SYNCED
construct-server (3 keys)  gh-render  o/r · home-server · PROD_ENV_FILE  incomplete*  -

  * o/r · home-server · PROD_ENV_FILE — 1 managed key(s) have no value in the
    vault, so sync will refuse it: PENDING — set them, or drop them from the target
```

`render --check` prints that same sentence and then adds what a one-line note
cannot: *why* a particular key has no value, for the keys that have an
explanation beyond not being set.

**A rendered target that manages no keys gets a row of its own.** `signet
status` builds its `TARGETS` column per secret, attaching a rendered target to a
row only when it carries that key — so a target managing *no* keys was attached
to nothing and left the view entirely, in every state, with or without a reason.
That is the omission `empty` could least afford: it is the refusal whose blob
would be applied in full. Such a target is now listed after its project's rows,
with the key count standing where a secret name would — the notation `target
list` already uses to name a rendered target as a subject rather than a secret:

```
$ signet status
PROJECT  SECRET    VHASH    STATUS  EXPIRES  TARGETS
demo     ALPHA     #dc9ad8  active  -        file:/etc/demo/.env [in sync]
demo     (0 keys)  -        -       -        gh-render:o/r·home-server→PROD_ENV_FILE [empty*]

  * o/r·home-server→PROD_ENV_FILE — the target manages no keys, so sync will
    refuse it rather than deliver an empty environment — attach them with
    `signet target add-key`
```

A row rather than a line under the table, because a note with no marked row to
explain is the same false alarm as a marked row with no note. With a row, the
mark and the note come from the same two functions every other state uses.

**A file target that manages no keys gets the same row** (SGNT-50). The file
loop is gated by the same `Manages` check, so such a target left the view the
same way. A plain `render` of one merges nothing, so it shortens no deployed
environment — but `render --prune` does: a target that manages nothing makes
*every* key in the file unmanaged, so `--prune` empties it. Its row carries the
word `target list` prints for the whole file, and no mark, since a file target
carries no refusal:

```
demo     (0 keys)  -        -       -        file:/etc/demo/empty.env [in sync]
```

**One case is still missing**, the same omission by a different route, and it
shows in `target list`: `status` builds its project list from the secrets it
lists, so a project whose *only* content is a target has no rows at all and the
target is never reached. Reachable: `target add --render-as-secret` on a fresh
project succeeds with an empty key set. Tracked as **SGNT-49**.

**The table keeps its five columns.** A reason is free text of unbounded length
— the shrink guard's runs to three lines — and a column for it would make every
row as wide as the worst refusal, in the two views whose job is scanning many
targets at once. `status` is worse still: one rendered target annotates every
secret it carries, so the 95-key render would repeat its refusal 95 times. The
notes are de-duplicated by destination and printed under the table for that
reason. A `--verbose` flag was considered and rejected: an operator does not know
to ask for a reason they have not been told exists, which is the failure this
replaces.

Until this landed, `LastError` reached only the mirror's JSON, and a refused
target read as ordinary drift in every CLI view — the reason recoverable only
from `signet audit`, which requires already suspecting a refusal happened.

`signet sync --check` asks the other half of the question. Reachability is a
property of the credential; completeness is a property of the vault, and a
destination the PAT can write is not the same as a blob there is anything to
write. It renders every target it would push and reports the ones `sync` would
refuse, without sending anything.

One further rule falls out of the two target kinds sharing a destination: **one
GitHub secret can be claimed by only one target.** A `gh-actions` target holding
a credential and a `gh-render` target holding a whole env file write the same
path, so attaching both would make the deployed value depend on which ran last
while each reported itself in sync. `target add` refuses the second one,
whichever kind it is, naming what already holds the destination.

### A push that landed but was not recorded exits **3**

Delivering to GitHub is the one mutation signet cannot roll back when the ledger
refuses it: `store.Mutate` exists so a change the ledger cannot record does not
happen, and that guarantee stops at the network. So the fallback is that it must
be **loud** — which it was not. A push that reached GitHub and wrote none of its
ledger entries printed a `✓`, counted as a success and exited 0; the only trace
was a line on stderr, which a deploy script is usually redirecting.

`sync` and `rotate` now qualify the line and count it:

```
  ✓ construct-server/API_TOKEN → o/r (API_TOKEN)
  ! construct-server render → o/r · home-server · PROD_ENV_FILE — DELIVERED, NOT FULLY RECORDED
    NOT IN THE LEDGER — database is locked (the value left the vault; `signet audit` will not show it)
sync complete: 2 pushed, 0 failed, 1 not fully recorded
```

The delivery is still reported, because it really happened — an operator told
this *failed* would re-run a push that has already changed a live environment.
What is wrong is signet's account of it. Two things can be, and they cost
different things:

| | consequence |
|---|---|
| **ledger entry** | `signet audit --secret <ref>` will not show this disclosure. The chain has a hole where a credential left the vault, and nothing marks it as incomplete. |
| **target state** | `GHState` compares against a version or digest the destination no longer holds, so the target reports a currency nobody established — and nothing later corrects it. |

**Exit 3, not 1**, and that is the whole point of having it. The two demand
opposite responses from a deploy script: a transport failure means the
destination does **not** have the value, so stop — the environment is not ready.
An unrecorded push means it **does**, so continuing is correct and aborting the
deploy would be acting on the wrong fact. Collapsing them into 1 makes the script
do the wrong thing in whichever case it was not written for. A run with both
exits 1, since the undelivered push is the more urgent of the two and its
response is right for both.

The count appears in the summary only when it is non-zero. A permanent
", 0 not fully recorded" trains the eye to skip the position where the number
matters, which is the failure the render warning had (SGNT-31).

The HTTP mirror never had this gap: `internal/api` serializes the whole
`PushResult`, so a caller has always seen `audit_error` and `state_error` in the
JSON. It was only the CLI that dropped them.

### The repository grant is a manual step, so signet checks it early

The PAT is fine-grained: every new repo must be added to its **repository list**
with *Secrets: read and write* before a push can work. Signet cannot widen its
own grant — that is human-in-the-loop by design — so the most it can do is find
out early and say what to do.

The probe has two halves, because a push needs two grants. It reads the
destination's Actions public key (public material; no secret is sent or
returned), and then asks whether a write would be permitted — by requesting the
deletion of a reserved secret name (`SIGNET_PREFLIGHT_PROBE_DO_NOT_CREATE`).
Authorization is resolved before the resource is looked up, so `403` means the
credential may not write here and `404` means it may. Nothing is created.

The delete is only issued after a read confirms the name is absent, which is
what makes it non-destructive as a property rather than as a likelihood — if
the name *is* present, the probe declines to run and says so instead of
deleting it. On the one path where a delete can still land (the name appearing
between those two calls), the operator is told what was removed rather than
seeing a bare tick.

GitHub's REST documentation lists `204` as the only response for this endpoint
and does not promise the `404`; the behaviour is what the API actually does,
verified across nine live destinations. If that ever changes, the unexpected
status is reported as inconclusive — the only branch that reports write access
is the one that saw the documented-absent answer.

That second half exists because the first cannot stand in for it. Reading a
sealing key needs *Secrets: read*; delivering a value needs write, and at
environment scope those are separate grants on the same token. A rollout once
passed preflight against an environment it could read and `403`'d on the PUT —
`--check` now reports that destination as read-only before you push. A write
probe that is rate-limited or 5xx's is reported as inconclusive rather than
reachable, for the same reason.

`target add` warns if the credential cannot reach the destination. **The target is still added**: attaching a destination and widening
the PAT are two steps in either order, and the check is skippable with
`--no-preflight` or when no credential resolves. `sync --check` does the same
across every destination at once, one probe per *destination* — a repository, or
an environment within one — rather than per secret. An environment cannot be
vouched for by its repository: it has its own key behind its own path, and it
has to already exist, since pushing a secret does not create it. A 404 there is
as likely to mean "no such environment" as "no such grant", and the hint says
so. The mirror's `add-target` reports the same thing as a `preflight` state plus
a `warning` on its success response.

**What a pass proves.** Both grants a push needs: the destination is reachable
and a write to it is permitted. What it does not prove is that the push will
succeed for reasons unrelated to access — the destination can still change
between the check and the push, and preflight is skippable.

A destination that answers reads and refuses writes is reported as `read-only`
and counted as unreachable, because a push to it will 403. A write check that
is rate-limited or 5xx's is reported as inconclusive rather than reachable: the
half that decides whether a push lands is the half that went unanswered.

Adding many destinations at once is better served by `--no-preflight` followed
by one `sync --check`: each add otherwise decrypts the root PAT and writes a
`secret_reveal` entry of its own, and the run-wide check resolves it once.

When a push does fail, the cause leads and the response follows:

```
✗ construct-server/ANTHROPIC_API_KEY → Einlanzerous/argosy: the GitHub credential
  cannot reach Actions Secrets on Einlanzerous/argosy — usually the repository is
  missing from the fine-grained PAT's repository list (Secrets: read and write);
  an archived repo, disabled Actions, or an org SAML/IP policy answers the same 403
  GitHub said: GET /repos/…/actions/secrets/public-key: 403 Forbidden: {"message":…}
```

A 403's own prose ("Resource not accessible by personal access token") is true
and leads nowhere, so it does not lead — but it is never suppressed either, on
the terminal or in the `sync.push.failed` ledger entry, because the grant list
is only the *likeliest* cause of a 403 and someone told to edit a PAT that is
already correct needs the response to work that out.

Throttling is told apart from denial: GitHub answers a secondary rate limit with
403, a non-zero remaining count, and often no `Retry-After`, so the headers are
checked first and the message consulted as a fallback. That fallback can only
downgrade a denial to "inconclusive, retry" — never the reverse — so GitHub
rewording it costs precision, not correctness. Anything inconclusive (rate
limit, 5xx, timeout) is reported as `?` and never fails `sync --check`: it is
not evidence against a grant, and failing on it would make an unrelated GitHub
hiccup indistinguishable from a misconfigured PAT.

## HTTP API (Switchyard mirror contract)

Bearer auth (`SIGNET_API_TOKEN`), listens on `SIGNET_ADDR`
(default `127.0.0.1:4010`).

`SIGNET_ADDR` takes a comma-separated list, because a host serving both
host-local and containerized clients would otherwise have to choose between
them: loopback alone strands every container, and `0.0.0.0` puts a credential
vault on every interface the host has, LAN included. Naming the interfaces is
the middle position —

```
SIGNET_ADDR=127.0.0.1:4010,172.17.0.1:4010   # loopback + the docker bridge
```

— and every address serves the same handler, so a request is identical
whichever one it arrived on. The daemon binds all of them before serving any,
and **refuses to start if any one fails**, naming it. Half-listening is the
failure worth preventing: it answers `/healthz` from the host while refusing
every container, so it looks healthy from the one place that isn't broken. The
startup log states the addresses as actually bound.

`serve` brackets its own lifetime, so the journal can always answer why the
daemon is not running:

```
signet: api listening on 127.0.0.1:4010, 172.17.0.1:4010
signet: received SIGTERM — shutting down
signet: api stopped, released 127.0.0.1:4010, 172.17.0.1:4010
```

Every other way out returns an error, which exits non-zero and says what
happened. A signal exits **0**, deliberately — a deliberate `systemctl stop` is
not a failure — so these two lines are the only record that one arrived. If the
journal shows them with no `Stopping signet.service...` from systemd above them,
something other than systemd signalled the vault.

Hosts must be IP literals. A name is refused, because `net.Listen` resolves it
and binds exactly one of the answers — `localhost:4010` on a dual-stack host
listens on `127.0.0.1` **or** `::1`, so "all of them or none" would hold while
half the clients are turned away. List `127.0.0.1:4010,[::1]:4010` to get both.

> **Listing a Docker address makes Docker a boot dependency.** `172.17.0.1`
> only exists once dockerd has created `docker0`, and refusing to start is the
> whole point of the binding rule — so a unit that wins the race against Docker
> now fails to come up *at all*, including on loopback, where it used to come
> up fine. Order the unit behind Docker, and let it retry:
>
> ```ini
> [Unit]
> Wants=docker.service
> After=docker.service
>
> [Service]
> Restart=always
> RestartSec=5
> ```
>
> `Restart=always`, not `on-failure`: a signalled daemon exits **0**, which
> `on-failure` does not cover, so anything that stops it other than systemd
> leaves it down until a human notices. That is not hypothetical — it is how
> this daemon spent two multi-day windows offline (SGNT-19).
>
> This is the deliberate trade: a vault that is reachable on some interfaces
> and silently not on others is worse than one that is honestly down. Only list
> an address that something else creates if the unit is ordered behind it.

| Route | Purpose |
|---|---|
| `GET /healthz` | liveness (no auth) |
| `GET /v1/mirror/summary` | counts: secrets, projects, target states, audit length, chain verified |
| `GET /v1/mirror/secrets` | full blind registry, grouped by project |
| `GET /v1/mirror/secrets/{project}/{name}` | one secret: metadata, targets + sync state, its audit chain |
| `GET /v1/mirror/audit?limit=n` | newest audit entries + chain verification |
| `POST /v1/commands/sync` | `{project, name}` — seal & push that secret's gh targets |
| `POST /v1/commands/rotate` | `{project, name}` — new version for generated secrets (409 otherwise), then fan-out |
| `POST /v1/commands/add-target` | `{project, name, repo, secret_name?}` — attach a gh-actions target (validated, deduped; run `sync` to push). Reports the grant probe as `preflight` (`ok`/`read-only`/`denied`/`missing`/`rejected`/`unknown`) plus a `warning` whenever the probe has something to report — which includes a probe that passed, since the write check can act |
| `POST /v1/commands/remove-target` | `{project, name, repo, secret_name?}` — detach a gh-actions target; the destination Actions secret is left in place |
| `POST /v1/commands/set-expiry` | `{project, name, expires_at}` — set/clear expiry (`YYYY-MM-DD`, empty clears) |

Commands are *issued to* the daemon; the caller never touches key material.
`X-Signet-Actor: <name>` attributes API actions in the audit chain, and
`X-Signet-Actor-Role: <role>` declares *what kind* of caller it is (see below).
An unrecognized role is a 400 — signet will not guess one. Callers may declare
`human`, `rule_engine`, or `dispatcher`; `daemon` and `healer` are refused,
because they assert that signet acted on its own and no external caller can
truthfully say that.

### Audit entry schema

Each entry carries the free-text `actor` / `action` / `details` it always has,
plus typed fields consumers can render off directly. The typed fields are
**absent** on entries written before this landed, so treat them as optional and
fall back to the free text rather than inferring a value from it.

| Field | |
|---|---|
| `event_kind` | `vault_init` · `secret_write` · `secret_reveal` · `rotation` · `sync_push` · `drift_reconcile` · `render` · `target_config` · `policy_change` · `watcher_event` · `healer_action` · `webhook_delivery` · `rule_fire` · `secret_delete` |
| `actor_role` | `human` · `rule_engine` · `dispatcher` · `daemon` · `healer` |
| `status` | `{outcome, http_status?, latency_ms?, retried_from?, retried_to?}` |
| `hash_version` | which hashing scheme produced `hash` (see below) |

`outcome` is one of `delivered` · `failed` · `rotated` · `created` · `updated` ·
`unchanged` · `removed` · `verified_healthy` · `auto_resolved` · `reverted` ·
`no_action`.
`http_status` and `latency_ms` are recorded from the actual call, not assumed.
A numeric field is **present iff it was measured** — a push that completed in
under a millisecond reports `"latency_ms": 0`, which is distinct from the field
being absent because no call was made. `retried_from` / `retried_to` are
reserved for retry/recovery transitions; signet does not retry pushes yet, so
they are absent until it does.

`GET /v1/mirror/summary` also reports `healer_actions_7d`, an outcome→count map
over the last seven days. It is aggregated server-side because the audit
endpoint paginates, so counting a window from one page would undercount.
Entries carrying no readable outcome are counted under `unspecified`. The map is
empty until the watcher/healer phase lands.

### Chain versioning

Adding fields to a hash-chained log would invalidate every existing entry if the
hash formula simply changed, so entries record the scheme that produced them.
`hash_version: 1` is the original `"|"`-joined layout; `2` covers the typed
fields and length-prefixes each field so a value containing `|` cannot be
re-split across field boundaries to forge a match. Verification dispatches per
entry, so a vault written before the upgrade keeps verifying, and a v1 row that
somehow carries typed fields is rejected rather than trusted.

## Configuration

| Env | Default | |
|---|---|---|
| `SIGNET_DB` | `~/.local/share/signet/signet.db` | SQLite database |
| `SIGNET_MASTER_KEY_FILE` | `~/.config/signet/master.key` | hex AES-256 key, 0400 |
| `SIGNET_GITHUB_TOKEN` | *(empty — `sync` falls back to the vault)* | fine-grained PAT (env `SIGNET_PAT`, then vault `signet/SIGNET_PAT`) |
| `SIGNET_API_TOKEN` | *(required for `serve`)* | mirror bearer token |
| `SIGNET_ADDR` | `127.0.0.1:4010` | API listen addresses, comma-separated |

## Development

```
make build   # CGO_ENABLED=0 static binary
make test
make vet
```

Pure-Go SQLite (modernc.org/sqlite) — no CGO, cross-compiles cleanly.

**A new verb needs a permission decision before it ships.** Signet is driven by
agents under a `Bash(signet <verb>:*)` allowlist, and nothing prompts for that
decision — `derive` shipped in v1.6.0 and sat outside the rules for a week
before anyone noticed. When adding a `case` to the dispatch switch, say in the
PR whether the verb should be allowlisted and why. The question is not only
"does it mutate": `exec` mutates nothing and discloses plaintext, which is the
property that actually matters.

## Releasing, and the gate on it

Releases are automated. Conventional commits on `main` drive release-please,
which maintains a release PR; merging it tags, builds the static
`linux/amd64` binary, attaches it plus a checksum to the GitHub Release, and
dispatches `signet-released` to construct-server. That dispatch **announces
and does not deploy** (SERV-130): prod is pinned by `SIGNET_VERSION` in
construct-server's `versions-host.env`, and moves to `imperial-construct` only
when **Promote / Rollback a Version** (service `signet`) commits a new pin, which
runs the deploy behind the `signet-prod` approval gate. `/healthz` reports the
version actually running.

**The suite gates all of that.** `release.yml` calls `ci.yml` as a reusable
workflow and every later job is `needs:`-dependent on it, so a commit that does
not pass produces no tag, no GitHub Release, no binary, and no
`signet-released` announcement.

This is not the original wiring. Until SGNT-27, `Release Please` and `ci` were
separate workflows fired by the same push with no dependency between them, and
**v1.7.0 was tagged, built and published from a commit whose `ci` run was red.**
The released binary happened to be fine — the failure was a flaky test (SGNT-26)
— which is luck, not design. The reason it mattered here more than it would in
most repos is that a broken release reached the one human checkpoint *wearing
the same clothes as a good one*: the `signet-prod` gate shows an approver what
is being deployed, not whether it built clean.

Because `ci.yml` now runs on `main` only through that call, there is no longer a
separate `ci` *workflow* run on a `main` commit — the same signal appears as the
`ci / test` check of that commit's `Release Please` run. Pull requests are
unchanged, and `main` carries no branch protection or ruleset that named the old
check.

**The suite runs twice on a release**, and the second run is the load-bearing
one. `ci` gates release-please, so no tag is cut while `main` is red.
`verify-tag` then re-runs the suite **against the tag itself** and gates the
binary and the deploy dispatch on that.

The second gate exists because the tag is not necessarily the commit that was
pushed: release-please ties a release to the release PR and tags that PR's
*merge commit*. Gate the pushed commit only, and this is reachable — the
release-PR merge fails `ci`, the operator pushes a fix, the fix's run passes
`ci` **on the fix** and cuts the release **at the still-red merge commit**.
`verify-tag` is correct whether or not those two commits can actually diverge,
which is why it is a job rather than a comment asserting that they cannot.

**When something is blocked, the run says which of the two it was**, because
the states differ and so does the recovery:

| job | what happened | what exists |
|---|---|---|
| `blocked` | `ci` failed on the pushed commit | nothing — no tag, no release, no dispatch |
| `tag-unverified` | the suite failed against the tag | a tag and an empty GitHub Release; no binary, no dispatch |

A release that simply never appears is its own kind of invisible, which is why
both are announced rather than implied by an absent tag.

**Recovering from `blocked` usually needs nothing manual.** Push the fix to
`main`; that push runs the workflow again and release-please picks up every
commit since the last release. The release is delayed, not lost.

The exception is when the blocked commit was itself a **release-PR merge**.
Pushing a fix does not move the release: release-please tags that merge commit,
so the next green run cuts at the still-red commit and lands you in
`tag-unverified` below. Re-running the blocked run is the cleaner recovery
there.

**Recovering from `tag-unverified` needs a decision**, and it is the one case
where "push the fix" is not the answer. The tag already exists and pushing a fix
does not move it — release-please releases the merged release PR at its own
merge commit.

- **A flake** — use **Re-run failed jobs** on that run. Not *Re-run all jobs*:
  that re-runs release-please, which will not release the same PR twice (it
  already carries `autorelease: tagged`), so `release_created` comes back empty,
  every job below it skips, and **the run goes green having attached nothing**.
  Re-running only the failed jobs preserves release-please's outputs, so
  `verify-tag` and `build` see a real tag.
- **A real failure** — that commit should not ship. Fix forward and cut a new
  version, **and delete the empty tag and Release**. Cutting a newer version
  does not make the empty one installable; it stays published with nothing in
  it, and anyone installing by that tag gets nothing.

**An empty release cannot go quiet.** While *any* published release has no
assets, the `orphan-release` job fails on every later run of this workflow —
including after a newer version has been cut, which is the case that would
otherwise let one slip out of view. It is skipped on the run that cuts a
release, excludes drafts, and passes when every release carries its binary, so
it only speaks when there is something to say — and it keeps saying it until
someone acts, rather than reporting once in a run nobody revisits.

One consequence worth knowing: while `main` is red, release-please does not run
at all, so **the release PR stops updating too**. That is intended — the release
PR describes a release that currently cannot be cut.

The deploy half is deliberately *not* gated here. `deploy-signet.yml` lives in
construct-server and could check the release commit's status independently,
which would also cover releases cut by other means; that is a second layer and
a different repo's change. This one stops the bad tag existing in the first
place.

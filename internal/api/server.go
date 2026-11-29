// Package api is signet's thin HTTP surface: a read-only "blind mirror" for
// the Switchyard admin UI plus a small command set (sync, rotate) that is
// issued to the daemon — never performed by the caller.
//
// The API NEVER returns plaintext secret values. The daemon holds the vault
// key internally (it needs it to seal pushes and check file drift), but only
// metadata, version hashes, sync state, and audit entries cross this boundary.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Einlanzerous/signet/internal/ops"
	"github.com/Einlanzerous/signet/internal/resolve"
	"github.com/Einlanzerous/signet/internal/store"
	syncpkg "github.com/Einlanzerous/signet/internal/sync"
	"github.com/Einlanzerous/signet/internal/vault"
)

// Server wires the store, vault key, and GitHub client behind HTTP handlers.
type Server struct {
	st       *store.Store
	key      []byte
	gh       *syncpkg.GHClient
	apiToken string
}

// New builds a Server. gh may be nil when no GitHub token is configured.
func New(st *store.Store, key []byte, gh *syncpkg.GHClient, apiToken string) (*Server, error) {
	if apiToken == "" {
		return nil, errors.New("api: SIGNET_API_TOKEN must be set to serve")
	}
	return &Server{st: st, key: key, gh: gh, apiToken: apiToken}, nil
}

// Handler returns the routed HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleHealthz)
	mux.Handle("GET /v1/mirror/summary", s.auth(s.handleSummary))
	mux.Handle("GET /v1/mirror/secrets", s.auth(s.handleSecrets))
	mux.Handle("GET /v1/mirror/secrets/{project}/{name}", s.auth(s.handleSecretDetail))
	mux.Handle("GET /v1/mirror/audit", s.auth(s.handleAudit))
	mux.Handle("POST /v1/commands/sync", s.auth(s.handleCommandSync))
	mux.Handle("POST /v1/commands/rotate", s.auth(s.handleCommandRotate))
	mux.Handle("POST /v1/commands/add-target", s.auth(s.handleCommandAddTarget))
	mux.Handle("POST /v1/commands/remove-target", s.auth(s.handleCommandRemoveTarget))
	mux.Handle("POST /v1/commands/set-expiry", s.auth(s.handleCommandSetExpiry))
	return mux
}

func (s *Server) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		got := r.Header.Get("Authorization")
		if len(got) <= len(prefix) ||
			subtle.ConstantTimeCompare([]byte(got[:len(prefix)]), []byte(prefix)) != 1 ||
			subtle.ConstantTimeCompare([]byte(got[len(prefix):]), []byte(s.apiToken)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or invalid bearer token"})
			return
		}
		next(w, r)
	})
}

func (s *Server) actor(r *http.Request) string {
	if who := r.Header.Get("X-Signet-Actor"); who != "" {
		return "api:" + who
	}
	return "api"
}

// actorRole resolves the normalized role recorded in the audit chain. Callers
// declare it with X-Signet-Actor-Role; signet does not infer a role by parsing
// the free-text actor string, because a wrong guess mislabels a real entry in a
// tamper-evident log. An absent header means a person is acting through the
// admin UI — automation is expected to name itself.
//
// A caller may not claim daemon or healer: those assert that signet acted on
// its own, which no external caller can truthfully say.
//
// Command handlers resolve the role before doing anything else, so a bad header
// fails the same way on every route instead of behind whichever validation that
// particular command happens to run first.
func (s *Server) actorRole(w http.ResponseWriter, r *http.Request) (store.ActorRole, bool) {
	raw := r.Header.Get("X-Signet-Actor-Role")
	if raw == "" {
		return store.RoleHuman, true
	}
	if role := store.ActorRole(raw); store.DeclarableActorRole(role) {
		return role, true
	}
	writeErr(w, http.StatusBadRequest, "X-Signet-Actor-Role %q cannot be declared by an API caller (one of: %s)",
		raw, strings.Join(store.DeclarableActorRoles(), ", "))
	return "", false
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, format string, args ...any) {
	writeJSON(w, code, map[string]string{"error": fmt.Sprintf(format, args...)})
}

// ---- mirror views -----------------------------------------------------------

// TargetView is a target's blind mirror representation.
type TargetView struct {
	Kind string `json:"kind"`
	Repo string `json:"repo,omitempty"`
	// Environment is the deployment environment a GitHub secret is scoped to,
	// absent for a repository secret. Published because two targets differing
	// only in this are different destinations, and a mirror that omitted it
	// would show one repo·name pair twice with no way to tell which was which.
	Environment string `json:"environment,omitempty"`
	SecretName  string `json:"secret_name,omitempty"`
	Path        string `json:"path,omitempty"`
	State       string `json:"state"`
	// KeyCount is how many keys a rendered target carries. The blob's contents
	// are one opaque value at the destination, so the count is the only measure
	// of it a blind mirror can honestly publish.
	KeyCount     int                `json:"key_count,omitempty"`
	LastPushedAt string             `json:"last_pushed_at,omitempty"`
	LastError    string             `json:"last_error,omitempty"`
	Keys         []syncpkg.KeyState `json:"keys,omitempty"`
	// PendingDrop lists keys a rendered target's last push delivered and its key
	// set no longer carries (target rm-key). The destination still holds them
	// until a sync delivers the shorter blob, and that sync is refused as a
	// shrink until waived — so a mirror that showed only "drift" would hide that
	// a plain sync will not fix it.
	PendingDrop []string `json:"pending_drop,omitempty"`
}

// SecretView is a secret's blind mirror representation. No values, ever.
type SecretView struct {
	Name      string `json:"name"`
	Scope     string `json:"scope,omitempty"`
	Status    string `json:"status"`
	Generated bool   `json:"generated"`
	VHash     string `json:"vhash,omitempty"`
	VersionNo int    `json:"version_no"`
	ExpiresAt string `json:"expires_at,omitempty"`
	UpdatedAt string `json:"updated_at"`
	// Derivation is the template a derived secret is composed from, empty for
	// a stored one. Published because the mirror's job is explaining vault
	// state without the master key, and "this value is computed from these
	// other entries" is the part of that state a version hash cannot express.
	// Such a secret carries no VHash or VersionNo: it has no version, and any
	// it once had (before a --replace conversion) is abandoned, so reporting
	// one would present a number nothing reads as the current value.
	Derivation string `json:"derivation,omitempty"`
	// Unresolved carries why a derived secret cannot currently be computed —
	// a missing input, a cycle, a template that no longer parses. It has to be
	// its own field: a healthy derived secret also has no version hash, so the
	// absence of one cannot distinguish them, and a consumer would otherwise
	// read a broken entry as an ordinary computed value.
	Unresolved string       `json:"unresolved,omitempty"`
	Targets    []TargetView `json:"targets,omitempty"`
}

// ProjectView groups a project's secrets.
type ProjectView struct {
	Project string       `json:"project"`
	Secrets []SecretView `json:"secrets"`
	// Renders lists the project's rendered targets, which belong to the project
	// rather than to any one secret.
	//
	// They are published here as well as beside each secret they carry because
	// the most dangerous one carries nothing: a target managing no keys would
	// deliver an empty environment, and annotating secrets is the only way it
	// reached the mirror before — so the single state Switchyard most needed to
	// see was the one state that could never appear.
	Renders []TargetView `json:"renders,omitempty"`
}

// buildViews assembles the full blind mirror, computing sync state locally
// (no network calls — remote drift is refreshed by sync operations).
func (s *Server) buildViews() ([]ProjectView, error) {
	secrets, err := s.st.ListSecrets()
	if err != nil {
		return nil, err
	}
	byProject := map[string][]store.Secret{}
	var projects []string
	for _, sec := range secrets {
		if _, seen := byProject[sec.Project]; !seen {
			projects = append(projects, sec.Project)
		}
		byProject[sec.Project] = append(byProject[sec.Project], sec)
	}
	sort.Strings(projects)

	var out []ProjectView
	for _, project := range projects {
		pv := ProjectView{Project: project}
		secs := byProject[project]

		// Resolve current values once per project for drift checks. This goes
		// through resolve like every other reader: reading versions directly
		// here reported each derived secret as having no value, so the mirror —
		// the surface Switchyard watches — showed them permanently drifted, and
		// after a --replace conversion inverted to calling the file in sync
		// exactly when it was wrong.
		want := map[string]string{}
		current := map[string]*store.Version{}
		digests := map[string]string{}
		unresolved := map[string]string{}
		for i := range secs {
			name := secs[i].Name
			r, err := resolve.Current(s.st, s.key, &secs[i])
			switch {
			case errors.Is(err, resolve.ErrNoVersion):
				// Created but never written. Not a failure — every secret
				// passes through this state.
				current[name] = nil
			case err != nil:
				// One unresolvable derivation must not blank the whole mirror:
				// the other secrets are readable and their drift is still worth
				// serving. This secret carries its own failure, on the view, so
				// a consumer can tell it apart from a healthy derived secret —
				// both of which lack a version hash, which is why the absence of
				// one cannot be the signal.
				current[name] = nil
				unresolved[name] = err.Error()
			default:
				current[name] = r.Version
				want[name] = r.Value
				digests[name] = r.Digest
			}
		}

		fileTargets, err := s.st.FileTargetsForProject(project)
		if err != nil {
			return nil, err
		}
		type fileCheck struct {
			target store.Target
			cfg    store.FileConfig
			drift  syncpkg.FileDrift
		}
		var checks []fileCheck
		for _, ft := range fileTargets {
			cfg, err := ft.FileConfig()
			if err != nil {
				return nil, err
			}
			checks = append(checks, fileCheck{ft, cfg, syncpkg.CheckFile(cfg.Path, want, cfg.Keys, cfg.Retired)})
		}

		renderTargets, err := s.st.RenderTargetsForProject(project)
		if err != nil {
			return nil, err
		}
		type renderCheck struct {
			cfg      store.GHRenderConfig
			state    string
			dropping []string
		}
		var renders []renderCheck
		for i := range renderTargets {
			cfg, err := renderTargets[i].GHRenderConfig()
			if err != nil {
				return nil, err
			}
			// A key the vault cannot supply makes the next push a refusal, so
			// the whole blob reports as incomplete rather than as drift: drift
			// says the destination is behind, and this one is unreachable.
			//
			// A target with no keys at all is reported as its own state, not as
			// incomplete. Both are refused, but the fixes differ — one wants a
			// value set, the other wants keys attached — and the mirror is the
			// surface Switchyard reads, so it is the one that can least afford
			// to name the wrong one. The CLI draws the same distinction.
			var state string
			switch {
			case len(cfg.Keys) == 0:
				state = "empty"
			default:
				state = "incomplete"
				if content, rerr := syncpkg.RenderBlob(cfg, project, want); rerr == nil {
					state = renderTargets[i].GHState(nil, vault.ValueDigest(s.key, content))
				}
			}
			pushed, perr := renderTargets[i].PushedKeys()
			if perr != nil {
				return nil, perr
			}
			renders = append(renders, renderCheck{cfg, state, syncpkg.DroppedKeys(pushed, cfg.Keys)})
		}

		for i := range secs {
			sec := secs[i]
			sv := SecretView{
				Name: sec.Name, Scope: sec.Scope, Status: sec.Status,
				Generated: sec.Generated, ExpiresAt: sec.ExpiresAt, UpdatedAt: sec.UpdatedAt,
				Derivation: sec.Derivation, Unresolved: unresolved[sec.Name],
			}
			cur := current[sec.Name]
			if cur != nil {
				sv.VHash = cur.VHash
				sv.VersionNo = cur.VersionNo
			}
			ghTargets, err := s.st.TargetsForSecret(sec.ID)
			if err != nil {
				return nil, err
			}
			for _, t := range ghTargets {
				cfg, err := t.GHConfig()
				if err != nil {
					return nil, err
				}
				// Never GHState on a secret that could not be resolved: with
				// no version and no digest it answers "in sync", which is the
				// most confident possible claim about the one secret nobody can
				// currently compute.
				state := "unresolved"
				if _, bad := unresolved[sec.Name]; !bad {
					state = t.GHState(cur, digests[sec.Name])
				}
				sv.Targets = append(sv.Targets, TargetView{
					Kind: t.Kind, Repo: cfg.Repo, Environment: cfg.Environment, SecretName: cfg.SecretName,
					State:        state,
					LastPushedAt: t.LastPushedAt, LastError: t.LastError,
				})
			}
			for _, fc := range checks {
				if state, managed := keyState(fc.drift, sec.Name, fc.cfg.Keys); managed {
					sv.Targets = append(sv.Targets, TargetView{Kind: "file", Path: fc.cfg.Path, State: state})
				} else if state, retired := retiredState(fc.drift, sec.Name); retired {
					// No longer managed, but its line may still be in the file.
					sv.Targets = append(sv.Targets, TargetView{Kind: "file", Path: fc.cfg.Path, State: state})
				}
			}
			for i, rc := range renders {
				if !rc.cfg.Manages(sec.Name) {
					continue
				}
				sv.Targets = append(sv.Targets, TargetView{
					Kind: "gh-render", Repo: rc.cfg.Repo, Environment: rc.cfg.Environment,
					SecretName: rc.cfg.SecretName, State: rc.state, KeyCount: len(rc.cfg.Keys), PendingDrop: rc.dropping,
					LastPushedAt: renderTargets[i].LastPushedAt, LastError: renderTargets[i].LastError,
				})
			}
			pv.Secrets = append(pv.Secrets, sv)
		}
		for i, rc := range renders {
			pv.Renders = append(pv.Renders, TargetView{
				Kind: "gh-render", Repo: rc.cfg.Repo, Environment: rc.cfg.Environment,
				SecretName: rc.cfg.SecretName, State: rc.state, KeyCount: len(rc.cfg.Keys), PendingDrop: rc.dropping,
				LastPushedAt: renderTargets[i].LastPushedAt, LastError: renderTargets[i].LastError,
			})
		}
		out = append(out, pv)
	}
	return out, nil
}

// retiredState reports a key that left a file target (target rm-key) and is
// queued for removal from the file: retiring (render will remove it),
// retired-differs (render will keep it, because the file's value is not the
// vault's) or retired (already absent; the list awaits its next render).
func retiredState(d syncpkg.FileDrift, key string) (string, bool) {
	for _, r := range d.Retired {
		if r.Key != key {
			continue
		}
		switch r.State {
		case "pending":
			return "retiring", true
		case "differs":
			return "retired-differs", true
		}
		return "retired", true
	}
	return "", false
}

// keyState extracts one key's drift state from a file target's report.
func keyState(d syncpkg.FileDrift, key string, managed []string) (string, bool) {
	for _, m := range managed {
		if m != key {
			continue
		}
		if d.MissingFile {
			return "missing", true
		}
		for _, ks := range d.Keys {
			if ks.Key == key {
				if ks.State == "ok" {
					return "in sync", true
				}
				return ks.State, true
			}
		}
		return "missing", true
	}
	return "", false
}

// ---- handlers ---------------------------------------------------------------

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	views, err := s.buildViews()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "build mirror: %v", err)
		return
	}
	secretCount := 0
	states := map[string]int{}
	for _, pv := range views {
		secretCount += len(pv.Secrets)
		for _, sv := range pv.Secrets {
			for _, t := range sv.Targets {
				states[t.State]++
			}
		}
	}
	auditCount, err := s.st.CountAudit()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "count audit: %v", err)
		return
	}
	verified, _, _, err := s.st.VerifyAudit()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "verify audit: %v", err)
		return
	}
	// Healer activity is aggregated here rather than derived client-side: the
	// audit endpoint is paginated, so counting a 7-day window from a truncated
	// page would undercount. Empty until the healer phase lands.
	since := time.Now().UTC().AddDate(0, 0, -7).Format(time.RFC3339)
	healer, err := s.st.CountAuditKindSince(store.KindHealerAction, since)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "count healer actions: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secrets":           secretCount,
		"projects":          len(views),
		"target_states":     states,
		"audit_entries":     auditCount,
		"chain_verified":    verified,
		"healer_actions_7d": healer,
	})
}

func (s *Server) handleSecrets(w http.ResponseWriter, r *http.Request) {
	views, err := s.buildViews()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "build mirror: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": views})
}

func (s *Server) handleSecretDetail(w http.ResponseWriter, r *http.Request) {
	project, name := r.PathValue("project"), r.PathValue("name")
	sec, err := s.st.GetSecret(project, name)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}
	if sec == nil {
		writeErr(w, http.StatusNotFound, "no secret %s/%s", project, name)
		return
	}
	views, err := s.buildViews()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "build mirror: %v", err)
		return
	}
	var found *SecretView
	for _, pv := range views {
		if pv.Project != project {
			continue
		}
		for i := range pv.Secrets {
			if pv.Secrets[i].Name == name {
				found = &pv.Secrets[i]
			}
		}
	}
	audit, err := s.st.ListAudit(50, sec.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"project": project, "secret": found, "audit": audit})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if q := r.URL.Query().Get("limit"); q != "" {
		fmt.Sscanf(q, "%d", &limit)
	}
	entries, err := s.st.ListAudit(limit, "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}
	verified, badSeq, total, err := s.st.VerifyAudit()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": entries, "chain_verified": verified, "chain_length": total, "first_broken_seq": badSeq,
	})
}

type commandReq struct {
	Project string `json:"project"`
	Name    string `json:"name"`
}

func (s *Server) decodeCommand(w http.ResponseWriter, r *http.Request) (*store.Secret, bool) {
	var req commandReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Project == "" || req.Name == "" {
		writeErr(w, http.StatusBadRequest, "body must be {\"project\": ..., \"name\": ...}")
		return nil, false
	}
	sec, err := s.st.GetSecret(req.Project, req.Name)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return nil, false
	}
	if sec == nil {
		writeErr(w, http.StatusNotFound, "no secret %s/%s", req.Project, req.Name)
		return nil, false
	}
	return sec, true
}

func (s *Server) handleCommandSync(w http.ResponseWriter, r *http.Request) {
	role, ok := s.actorRole(w, r)
	if !ok {
		return
	}
	sec, ok := s.decodeCommand(w, r)
	if !ok {
		return
	}
	if s.gh == nil {
		// Named in full: serve reads SIGNET_PAT as readily as SIGNET_GITHUB_TOKEN,
		// so citing only the latter sends whoever configured the daemon to check
		// a variable they may never have used.
		writeErr(w, http.StatusServiceUnavailable, "gh-actions sync disabled: %s", ops.GHTokenEnvNone)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	results, err := s.pushSecretAndRenders(ctx, sec, s.actor(r), role, true)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

// pushSecretAndRenders delivers a secret to its own destinations and to every
// rendered target that carries it.
//
// Both commands that deliver a value go through here, because the half that is
// easy to forget is the half that fails silently: a secret carried inside a
// rendered blob has no target of its own to fan out to, so pushing only its own
// destinations leaves the environment serving the previous value with nothing
// reporting a problem. That is the drift this target kind exists to end, and
// rotate had already rediscovered it through its own door.
func (s *Server) pushSecretAndRenders(ctx context.Context, sec *store.Secret, actor string, role store.ActorRole, includeDropped bool) ([]syncpkg.PushResult, error) {
	results, err := syncpkg.PushSecret(ctx, s.st, s.key, s.gh, sec, actor, role)
	if err != nil {
		return nil, err
	}
	rendered, err := s.renderTargetsFor(sec, includeDropped)
	if err != nil {
		return nil, err
	}
	if len(rendered) == 0 {
		return results, nil
	}
	want, err := s.projectValues(sec.Project)
	if err != nil {
		return nil, err
	}
	for i := range rendered {
		res, err := syncpkg.PushRender(ctx, s.st, s.key, s.gh, &rendered[i], want,
			syncpkg.RenderPushOptions{}, actor, role)
		if err != nil {
			return nil, err
		}
		results = append(results, res)
	}
	return results, nil
}

// renderTargetsFor returns the project's rendered targets that deliver sec: those
// whose key set holds it and those whose last push did. The second
// is included only for a sync (includeDropped).
func (s *Server) renderTargetsFor(sec *store.Secret, includeDropped bool) ([]store.Target, error) {
	all, err := s.st.RenderTargetsForProject(sec.Project)
	if err != nil {
		return nil, err
	}
	// Shared with the CLI: two copies of this predicate is how one of them stops
	// selecting a target the other still pushes.
	carrying, err := store.RenderTargetsCarrying(all, sec.Project, sec.Name)
	if err != nil || includeDropped {
		return carrying, err
	}
	// A rotation delivers a NEW value, and a target whose key set no longer holds
	// the secret has nowhere to put it: pushing it could only be refused as a
	// shrink. `signet rotate` applies the same Manages test (renderCoverage), so the two
	// rotation paths agree. Only a sync, whose job is to settle what the
	// destination holds, selects by what the last push delivered.
	var out []store.Target
	for _, t := range carrying {
		cfg, err := t.GHRenderConfig()
		if err != nil {
			return nil, err
		}
		if cfg.Manages(sec.Name) {
			out = append(out, t)
		}
	}
	return out, nil
}

// projectValues resolves a project's current values, skipping the ones that
// cannot be resolved.
//
// Leniently, because the caller is a push that enforces its own completeness:
// PushRender refuses on any key its target manages that is absent here, so a
// strict resolve would only turn a broken secret the target does not even
// manage into a failure of the whole command.
func (s *Server) projectValues(project string) (map[string]string, error) {
	secrets, err := s.st.ListSecrets()
	if err != nil {
		return nil, err
	}
	want := map[string]string{}
	for i := range secrets {
		if secrets[i].Project != project {
			continue
		}
		r, err := resolve.Current(s.st, s.key, &secrets[i])
		if err != nil {
			continue
		}
		want[secrets[i].Name] = r.Value
	}
	return want, nil
}

func (s *Server) handleCommandRotate(w http.ResponseWriter, r *http.Request) {
	role, ok := s.actorRole(w, r)
	if !ok {
		return
	}
	sec, ok := s.decodeCommand(w, r)
	if !ok {
		return
	}
	// Shared with the CLI verb so the two surfaces refuse the same secret with
	// the same words; they had two copies and had already drifted.
	if err := ops.Rotatable(sec); err != nil {
		writeErr(w, http.StatusConflict, "%v", err)
		return
	}
	value, err := vault.RandomToken(32)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}
	nonce, ct, err := vault.Encrypt(s.key, []byte(value))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}
	v, _, err := store.MutateValue(s.st, func(m *store.Mutation) (*store.Version, store.AuditRecord, error) {
		// Re-read inside the transaction: the gate above ran against a snapshot
		// taken before it opened, and both facts it tests can change under a
		// concurrent write. The CLI does the same, for the same reason.
		fresh, err := m.GetSecretForUpdate(sec.ID)
		if err != nil {
			return nil, store.AuditRecord{}, err
		}
		if fresh == nil {
			return nil, store.AuditRecord{}, fmt.Errorf("secret %s/%s disappeared during rotation", sec.Project, sec.Name)
		}
		if err := ops.Rotatable(fresh); err != nil {
			return nil, store.AuditRecord{}, err
		}
		ver, err := m.AddVersion(sec.ID, nonce, ct, vault.VersionHash(nonce, ct), s.actor(r), store.Minted)
		if err != nil {
			return nil, store.AuditRecord{}, err
		}
		return ver, store.AuditRecord{
			Actor: s.actor(r), Action: "rotate", SecretID: sec.ID,
			Details:   fmt.Sprintf("rotated %s/%s → version %d #%s — fan-out queued", sec.Project, sec.Name, ver.VersionNo, ver.VHash),
			EventKind: store.KindRotation, ActorRole: role,
			Status: &store.AuditStatus{Outcome: store.OutcomeRotated},
		}, nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}

	resp := map[string]any{"rotated": true, "version_no": v.VersionNo, "vhash": v.VHash}
	if s.gh != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		// The rendered targets carrying this secret go out with the fan-out. A
		// rotation that updated only the secret's own destinations would leave
		// the environment file holding the credential the vault has already
		// replaced — and answer `{"rotated": true}` while it did.
		if results, err := s.pushSecretAndRenders(ctx, sec, s.actor(r), role, false); err == nil {
			resp["fan_out"] = results
		} else {
			resp["fan_out_error"] = err.Error()
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---- add-target / set-expiry ------------------------------------------------

// ghRepoRe matches a GitHub owner/name slug: two dot/dash/underscore/alnum
// segments separated by a single slash.
var ghRepoRe = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

// ghSecretRe matches a legal GitHub Actions secret name: alphanumerics and
// underscores, not starting with a digit. GITHUB_-prefixed names are rejected
// separately (GitHub reserves them).
var ghSecretRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func validGHSecretName(name string) bool {
	return ghSecretRe.MatchString(name) && !strings.HasPrefix(strings.ToUpper(name), "GITHUB_")
}

// addTargetPreflightTimeout bounds the grant probe on add-target. It is short
// on purpose: the target row is already committed by the time it runs, so the
// probe must never be the reason a client gives up on the response.
// A preflight is now up to three sequential round trips, not one: the sealing
// key, then the existence check that licenses the write probe, then the probe.
// The budget covers the sequence rather than a single call, because the deadline
// is meant to bound how slow this request can get — and a limit sized for one
// call would turn a healthy three-call probe into a reported "unknown", which
// reads as a problem with the destination rather than with the clock.
const addTargetPreflightTimeout = 12 * time.Second

// errTargetExists carries "this destination is already attached" out of the
// transaction that discovered it, so the handler can answer 409 rather than
// letting a conflict read as an internal error.
var errTargetExists = errors.New("target already exists")

type addTargetReq struct {
	Project    string `json:"project"`
	Name       string `json:"name"`
	Repo       string `json:"repo"`
	SecretName string `json:"secret_name"`
	// Environment scopes the destination to a deployment environment. Absent
	// means a repository secret, which is what every caller predating the field
	// means and what every existing target is.
	Environment string `json:"environment"`
}

// handleCommandAddTarget attaches a gh-actions fan-out destination to a secret.
// It validates the repo slug and destination Actions secret name, rejects a
// duplicate (same repo + secret name), and audits the change. It does not push
// — the caller issues a sync afterward.
func (s *Server) handleCommandAddTarget(w http.ResponseWriter, r *http.Request) {
	role, ok := s.actorRole(w, r)
	if !ok {
		return
	}
	var req addTargetReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Project == "" || req.Name == "" || req.Repo == "" {
		writeErr(w, http.StatusBadRequest, `body must be {"project": ..., "name": ..., "repo": "owner/name", "secret_name": ...(optional)}`)
		return
	}
	if !ghRepoRe.MatchString(req.Repo) {
		writeErr(w, http.StatusBadRequest, "repo %q must be of the form owner/name", req.Repo)
		return
	}
	dest := req.SecretName
	if dest == "" {
		dest = req.Name
	}
	if !validGHSecretName(dest) {
		writeErr(w, http.StatusBadRequest, "secret_name %q is not a valid GitHub Actions secret name (alphanumeric/underscore, not starting with a digit or GITHUB_)", dest)
		return
	}
	sec, err := s.st.GetSecret(req.Project, req.Name)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}
	if sec == nil {
		writeErr(w, http.StatusNotFound, "no secret %s/%s", req.Project, req.Name)
		return
	}
	// The duplicate check runs inside the transaction that inserts. Outside it,
	// (repo, secret_name) uniqueness is only advisory: two callers adding the
	// same destination both read no match and both insert, and nothing in the
	// schema catches it afterwards.
	cfg := store.GHConfig{Repo: req.Repo, SecretName: dest, Environment: req.Environment}
	t, _, err := store.MutateValue(s.st, func(m *store.Mutation) (*store.Target, store.AuditRecord, error) {
		dup, err := m.FindGHTarget(sec.ID, req.Repo, req.Environment, dest)
		if err != nil {
			return nil, store.AuditRecord{}, err
		}
		if dup != nil {
			return nil, store.AuditRecord{}, errTargetExists
		}
		created, err := m.AddGHTarget(sec.ID, req.Repo, req.Environment, dest)
		if err != nil {
			return nil, store.AuditRecord{}, err
		}
		return created, store.AuditRecord{
			Actor: s.actor(r), Action: "target.add", SecretID: sec.ID, TargetID: created.ID,
			Details:   fmt.Sprintf("%s/%s → %s · %s %s", req.Project, req.Name, req.Repo, cfg.Scope(), dest),
			EventKind: store.KindTargetConfig, ActorRole: role,
			Status: &store.AuditStatus{Outcome: store.OutcomeCreated},
		}, nil
	})
	if errors.Is(err, errTargetExists) {
		writeErr(w, http.StatusConflict, "target already exists: %s → %s (%s %s)", req.Repo, dest, cfg.Scope(), dest)
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}
	resp := map[string]any{
		"added":  true,
		"target": TargetView{Kind: t.Kind, Repo: req.Repo, Environment: req.Environment, SecretName: dest, State: "never"},
	}
	// Same preflight the CLI runs, for the same reason: the mirror can attach a
	// destination the root PAT was never granted, and without this the mistake
	// only surfaces at the next sync as a 403 against an unrelated secret. The
	// target is already added — this is a warning on a success, not a failure.
	//
	// The write has already committed, so every millisecond spent here is one in
	// which a client timeout would lose the confirmation for a target that does
	// in fact exist. Hence a deadline short enough that the probe cannot be what
	// makes this request slow: a preflight is worth having, not worth waiting
	// for, and a probe that misses it reports itself as unknown.
	if s.gh != nil {
		ctx, cancel := context.WithTimeout(r.Context(), addTargetPreflightTimeout)
		defer cancel()
		probe := s.gh.CheckRepoAccess(ctx, req.Repo, req.Environment)
		// Always reported, including "unknown". Sending a warning only when
		// signet can name a cause would leave the mirror unable to tell a probe
		// that passed from one that never completed — and it would show a target
		// as verified on the strength of a request that timed out.
		resp["preflight"] = string(probe.Access)
		if msg := probe.Message(); msg != "" {
			resp["warning"] = msg
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleCommandRemoveTarget detaches a gh-actions destination from a secret.
// It takes the same {project, name, repo, secret_name?} shape as add-target
// rather than a target id, because the mirror does not expose ids and
// (repo, secret_name) already identifies a destination uniquely.
//
// It detaches only: the Actions secret in the destination repo is deliberately
// left alone. Signet fans out credentials, and deleting one from a repo could
// break that repo's workflows — a decision that belongs to whoever owns it, not
// to a detach here.
func (s *Server) handleCommandRemoveTarget(w http.ResponseWriter, r *http.Request) {
	role, ok := s.actorRole(w, r)
	if !ok {
		return
	}
	var req addTargetReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Project == "" || req.Name == "" || req.Repo == "" {
		writeErr(w, http.StatusBadRequest, `body must be {"project": ..., "name": ..., "repo": "owner/name", "secret_name": ...(optional)}`)
		return
	}
	// Validated like add-target so a malformed slug is a 400 naming the
	// problem, rather than a 404 that reads as "no such target".
	if !ghRepoRe.MatchString(req.Repo) {
		writeErr(w, http.StatusBadRequest, "repo %q must be of the form owner/name", req.Repo)
		return
	}
	dest := req.SecretName
	if dest == "" {
		dest = req.Name
	}
	sec, err := s.st.GetSecret(req.Project, req.Name)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}
	if sec == nil {
		writeErr(w, http.StatusNotFound, "no secret %s/%s", req.Project, req.Name)
		return
	}
	cfg := store.GHConfig{Repo: req.Repo, SecretName: dest, Environment: req.Environment}
	t, err := s.st.FindGHTarget(sec.ID, req.Repo, req.Environment, dest)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}
	if t == nil {
		writeErr(w, http.StatusNotFound, "no target %s/%s → %s (%s %s)", req.Project, req.Name, req.Repo, cfg.Scope(), dest)
		return
	}
	if _, err := s.st.Mutate(func(m *store.Mutation) (store.AuditRecord, error) {
		if err := m.RemoveTarget(t.ID); err != nil {
			return store.AuditRecord{}, err
		}
		return store.AuditRecord{
			Actor: s.actor(r), Action: "target.rm", SecretID: sec.ID, TargetID: t.ID,
			Details:   fmt.Sprintf("%s/%s → %s · %s %s detached", req.Project, req.Name, req.Repo, cfg.Scope(), dest),
			EventKind: store.KindTargetConfig, ActorRole: role,
			Status: &store.AuditStatus{Outcome: store.OutcomeRemoved},
		}, nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"removed": true,
		"note":    fmt.Sprintf("%s %s in %s was left in place — signet has stopped updating it", cfg.Scope(), dest, req.Repo),
	})
}

type setExpiryReq struct {
	Project   string `json:"project"`
	Name      string `json:"name"`
	ExpiresAt string `json:"expires_at"` // YYYY-MM-DD, or "" to clear
}

// handleCommandSetExpiry sets or clears a secret's expiry date. An empty
// expires_at clears it; otherwise the value must be a YYYY-MM-DD date.
func (s *Server) handleCommandSetExpiry(w http.ResponseWriter, r *http.Request) {
	role, ok := s.actorRole(w, r)
	if !ok {
		return
	}
	var req setExpiryReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Project == "" || req.Name == "" {
		writeErr(w, http.StatusBadRequest, `body must be {"project": ..., "name": ..., "expires_at": "YYYY-MM-DD" (empty to clear)}`)
		return
	}
	if _, err := ops.SetExpiry(s.st, req.Project, req.Name, req.ExpiresAt, s.actor(r), role); err != nil {
		if errors.Is(err, ops.ErrBadDate) {
			writeErr(w, http.StatusBadRequest, "expires_at %v", err)
			return
		}
		if errors.Is(err, ops.ErrNoSecret) {
			writeErr(w, http.StatusNotFound, "no secret %s/%s", req.Project, req.Name)
			return
		}
		writeErr(w, http.StatusInternalServerError, "%v", err)
		return
	}
	// SetExpiry accepted the date, so this parse cannot fail.
	expiresAt, _ := ops.ParseExpiry(req.ExpiresAt)
	writeJSON(w, http.StatusOK, map[string]any{
		"project": req.Project, "name": req.Name, "expires_at": expiresAt,
	})
}

// Serve runs the API on every address in addrs until ctx is cancelled.
//
// Every address is bound before any of them starts serving, and one failure
// aborts the whole start. A daemon that came up on loopback but was refused on
// the docker bridge answers /healthz from the host while refusing every
// container — it looks healthy from the one place that isn't broken, which is
// the state this is shaped to prevent.
func Serve(ctx context.Context, addrs []string, s *Server) error {
	listeners, err := listenAll(addrs)
	if err != nil {
		return err
	}
	return serveListeners(ctx, listeners, s.Handler())
}

// listenAll binds every address, closing anything it has already opened if one
// fails, so a refused start leaves no port held behind it. Every address is
// checked before any port is taken.
func listenAll(addrs []string) ([]net.Listener, error) {
	if len(addrs) == 0 {
		return nil, fmt.Errorf("serve: no listen address configured (SIGNET_ADDR)")
	}
	for _, addr := range addrs {
		if err := checkAddr(addr); err != nil {
			return nil, err
		}
	}
	var listeners []net.Listener
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, open := range listeners {
				open.Close()
			}
			return nil, fmt.Errorf("serve: listen %s: %w", addr, err)
		}
		listeners = append(listeners, ln)
	}
	return listeners, nil
}

// checkAddr rejects the two spellings that would quietly defeat the guarantee
// listenAll exists to make.
//
// A hostname is refused because net.Listen resolves it and binds exactly one
// of the answers: `localhost:4010` on a dual-stack host listens on 127.0.0.1
// or on ::1, never both. "Every address bound, or none" would then hold
// vacuously while half the clients are refused — the half-listening state
// wearing the costume of a successful start. Writing the literals out is the
// fix, and it is what the operator meant anyway.
//
// An entry with no port is refused because net.Listen("tcp", "") binds the
// wildcard. A credential vault should not arrive on every interface the host
// has because a list entry was empty.
func checkAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("serve: listen address %q: %w", addr, err)
	}
	// An empty host is the explicit wildcard (":4010"), which is a choice
	// someone can only make deliberately. A non-empty one has to be a literal.
	if host != "" && net.ParseIP(host) == nil {
		return fmt.Errorf("serve: listen address %q: host must be an IP literal, not a hostname — "+
			"a name can resolve to several addresses and only one of them gets bound "+
			"(write 127.0.0.1:port, or [::1]:port, and list both if you want both)", addr)
	}
	return nil
}

// serveListeners runs one http.Server per listener over the same handler, so
// every address reaches the same store, the same token check and the same
// chain: a request is identical whichever address it arrived on.
func serveListeners(ctx context.Context, listeners []net.Listener, h http.Handler) error {
	servers := make([]*http.Server, 0, len(listeners))
	bound := make([]string, 0, len(listeners))
	errCh := make(chan error, len(listeners))
	for _, ln := range listeners {
		srv := &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			IdleTimeout:       120 * time.Second,
			// WriteTimeout is deliberately unset. The command handlers push to
			// GitHub, and how long that takes is the network's to decide; a write
			// deadline would cut the response to a push that had already landed,
			// leaving the caller unable to tell whether a secret moved. The read
			// and idle deadlines already bound an unattended connection, which is
			// the exposure that widening past loopback actually adds.
		}
		servers = append(servers, srv)
		// The address as bound rather than as configured: a port of 0 resolves to
		// the one actually taken, so the line answers "which interfaces am I on"
		// exactly, without anyone reaching for ss.
		bound = append(bound, ln.Addr().String())
		go func() { errCh <- srv.Serve(ln) }()
	}
	log.Printf("api listening on %s", strings.Join(bound, ", "))

	select {
	case <-ctx.Done():
		// A listener that died on its own outranks a clean stop. Without this,
		// a daemon that spent the last hour refusing an entire interface exits
		// 0 on SIGTERM and the unit records an ordinary shutdown — the
		// half-listening state not merely surviving but being signed off as
		// healthy on its way out.
		//
		// Shut down first, then hear from every listener. Peeking at what had
		// already arrived would miss one whose error is still in flight, so
		// waiting is strictly better — but it is not sufficient, and this is
		// not the place that decides the coinciding case. See awaitStopped:
		// once Shutdown begins, a loss arrives relabelled as an ordinary stop
		// and no amount of waiting recovers it.
		stopErr := shutdownAll(servers, bound)
		if lost := awaitStopped(errCh, len(servers)); lost != nil {
			return lost
		}
		if stopErr != nil {
			return stopErr
		}
		// The one exit that would otherwise be silent. Every other path back to
		// main returns an error, and main sends those to log.Fatal — so they
		// already announce themselves and exit non-zero. A clean stop is the
		// case that reached the journal as nothing at all, which is how two
		// multi-day outages went unnoticed (SGNT-19).
		//
		// It names the addresses rather than counting them so the line can be
		// read against the startup line above it. A count here could only ever
		// be len(servers), which is fixed at bind time and so would report what
		// was opened while claiming to describe what was closed.
		log.Printf("api stopped, released %s", strings.Join(bound, ", "))
		return nil
	case err := <-errCh:
		// One listener stopped on its own while the others keep accepting — the
		// half-listening state again, arrived at from the other direction. Take
		// them all down and report what actually happened.
		if stopErr := shutdownAll(servers, bound); stopErr != nil {
			log.Printf("api: draining the remaining listeners after %v: %v", err, stopErr)
		}
		return err
	}
}

// awaitStopped receives one result per listener and reports the first that is
// not the ordinary consequence of shutting down.
//
// It waits rather than peeks: a listener that failed shortly before the signal
// has not necessarily delivered its error yet, and peeking would report a clean
// stop for a daemon that had lost an interface. Waiting terminates because
// every Serve returns exactly once — Shutdown closes the listeners out from
// under the ones still accepting — and errCh is buffered per listener, so no
// send can block on a reader that has gone away.
//
// Waiting does not close that window completely, and the earlier version of
// this comment claimed it did. http.Server.Serve checks whether Shutdown has
// begun when Accept fails, and returns ErrServerClosed instead of the accept
// error — so a listener whose failure is still being processed when the signal
// arrives has its cause rewritten to something this function filters as
// ordinary. Recording the loss at the listener instead does not fix it either:
// whichever goroutine wins, the two events are microseconds apart and the
// observation is inherently racy.
//
// What remains true is the case that matters. A listener that dies while the
// daemon is running is reported immediately, by the errCh branch in
// serveListeners, without waiting for anything — see
// TestServeReportsALostListener. Only a loss that coincides with a shutdown
// already in progress can be missed, and such a daemon is stopping anyway.
func awaitStopped(errCh chan error, n int) error {
	var lost error
	for i := 0; i < n; i++ {
		err := <-errCh
		if lost == nil && err != nil && !errors.Is(err, http.ErrServerClosed) {
			lost = err
		}
	}
	return lost
}

// shutdownAll drains every server concurrently and reports every failure
// rather than the first: each one is a listener that did not finish cleanly,
// and keeping only one would hide the others behind it. Sequentially, the
// first server could spend the entire grace period and leave the rest none,
// cutting the connections the deadline exists to protect.
// bound[i] names servers[i], so a failure says which listener did not drain.
// Without it the operator gets a bare "context deadline exceeded" for a daemon
// that may have several addresses — naming neither the interface that hung nor
// what was being attempted, on the one path where that is the whole question.
func shutdownAll(servers []*http.Server, bound []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i, srv := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Shutdown(ctx); err != nil {
				errs[i] = fmt.Errorf("serve: draining %s: %w", bound[i], err)
			}
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

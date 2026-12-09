package kvstore

// DAAISA ledger application (ADR 0016). Compiled into CometBFT v0.38.12 next
// to the kvstore example (same package, so it reuses kvstore's validator
// bookkeeping and key layout) and selected with --proxy_app=daaisa.
//
// Rules, enforced identically in CheckTx, PrepareProposal, ProcessProposal
// and FinalizeBlock:
//   - a "val=" transaction is refused: the validator set changes only by
//     genesis or a coordinated chain upgrade, and by evidence punishment;
//   - every write is a JSON envelope {key, value, writer_pubkey, sig} in its
//     canonical encoding (sorted keys, no whitespace, nothing after it); sig is
//     Ed25519 over SigningMessage(chain_id, key, value). An envelope may also
//     carry {authority_pubkey, authority_sig}: a co-signature by a record
//     authority (policy or model authority) over
//     AuthoritySigningMessage(chain_id, key, value, writer_pubkey);
//   - writer_pubkey must be on the allowlist fixed at InitChain (genesis
//     app_state "daaisa_ledger", else the file named by DAAISA_LEDGER_ALLOWLIST),
//     and key must match one of that writer's scopes. A scope segment may be
//     an identity token: {self} is the writer's own public key (hex),
//     {site} the site the allowlist entry declares, {authority} the public
//     key of a verified co-signing authority. The audit, model and policy
//     namespaces must be bound to an identity this way, so no writer can
//     occupy another writer's or authority's key;
//   - keys are write-once: a key that is committed, or written earlier in the
//     same block, is refused;
//   - ProcessProposal rejects a block holding any transaction that breaks a
//     rule, so a byzantine proposer cannot get one committed;
//   - a write under decide.<site>.<id> is a decision request: the app
//     evaluates the site's policy and the verdict is committed with it under
//     decision.<site>.<id>, a namespace no writer can reach (ADR 0019,
//     daaisa_decide.go).
// Queries are kvstore's: abci_query with the key returns the stored value.
// The signer's provenance is stored under the reserved key "_w.<key>", and
// path "/daaisa/allowlist" returns the allowlist.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	dbm "github.com/cometbft/cometbft-db"

	"github.com/cometbft/cometbft/abci/types"
	cryptoencoding "github.com/cometbft/cometbft/crypto/encoding"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/version"
)

const (
	DAAISACodeValidatorTxRefused uint32 = 7
	DAAISACodeReservedKey        uint32 = 8
	DAAISACodeOutOfScope         uint32 = 9
	DAAISACodeDuplicateInBlock   uint32 = 10
	DAAISACodeKeyExists          uint32 = 6
	DAAISACodeBadSignature       uint32 = 4

	DAAISASignDomain       = "DAAISA-LEDGER-WRITE-v1"
	DAAISAAuthorityDomain  = "DAAISA-LEDGER-AUTHORITY-v1"
	DAAISAProvenancePrefix = "_w."
	DAAISAMaxTxBytes       = 1 << 20
	DAAISAAllowlistEnv     = "DAAISA_LEDGER_ALLOWLIST"
)

var (
	daaisaStateKey     = []byte("daaisa:state")
	daaisaAllowlistKey = []byte("daaisa:allowlist")
	daaisaKeyRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$`)
	daaisaSiteRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	daaisaLiteralRe    = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	// first segments whose keys name an identity: a scope there must bind
	// the identity segment to a token (ParseDAAISAAllowlist)
	daaisaBoundNamespaces = []string{"audit", "model", "policy", DAAISADecideNamespace, DAAISADecisionNamespace}
)

const (
	tokenSelf      = "{self}"
	tokenSite      = "{site}"
	tokenAuthority = "{authority}"
)

type DAAISAWriter struct {
	Name   string   `json:"name"`
	Pubkey string   `json:"pubkey"`
	Site   string   `json:"site,omitempty"`
	Scopes []string `json:"scopes"`
}

type DAAISAAllowlist struct {
	Version int            `json:"version"`
	Writers []DAAISAWriter `json:"writers"`
}

type daaisaEnvelope struct {
	Key             string `json:"key"`
	Value           string `json:"value"`
	WriterPubkey    string `json:"writer_pubkey"`
	Sig             string `json:"sig"`
	AuthorityPubkey string `json:"authority_pubkey,omitempty"`
	AuthoritySig    string `json:"authority_sig,omitempty"`
}

// canonical is the only accepted encoding of an envelope: a JSON object
// with sorted keys, no whitespace, no HTML escaping and nothing after it
// (agents/core/ledger.py build_tx). Any other encoding of the same fields,
// or trailing bytes, is refused, so one write has exactly one transaction.
func (e *daaisaEnvelope) canonical() []byte {
	m := map[string]string{"key": e.Key, "value": e.Value, "writer_pubkey": e.WriterPubkey, "sig": e.Sig}
	if e.AuthorityPubkey != "" {
		m["authority_pubkey"] = e.AuthorityPubkey
	}
	if e.AuthoritySig != "" {
		m["authority_sig"] = e.AuthoritySig
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// scopeCtx: the identities a scope token may stand for in one write.
type scopeCtx struct {
	self, site, authority string
}

type daaisaState struct {
	Height  int64  `json:"height"`
	AppHash []byte `json:"app_hash"`
	ChainID string `json:"chain_id"`
	Writes  int64  `json:"writes"`
}

type daaisaWrite struct {
	key, value []byte
	provenance []byte
}

// DAAISAApplication embeds the kvstore Application for its validator set
// handling and storage; every transaction path is its own.
type DAAISAApplication struct {
	*Application
	dstate    daaisaState
	allowlist DAAISAAllowlist
	writers   map[string]DAAISAWriter // pubkey hex -> writer
	staged    []daaisaWrite
	decider   *daaisaDecider // ADR 0019
}

var _ types.Application = (*DAAISAApplication)(nil)

func NewDAAISAApplication(db dbm.DB) *DAAISAApplication {
	app := &DAAISAApplication{Application: NewApplication(db), writers: map[string]DAAISAWriter{}}
	if b, err := db.Get(daaisaStateKey); err == nil && len(b) > 0 {
		if err := json.Unmarshal(b, &app.dstate); err != nil {
			panic(fmt.Errorf("daaisa state unreadable: %w", err))
		}
	}
	if b, err := db.Get(daaisaAllowlistKey); err == nil && len(b) > 0 {
		al, err := ParseDAAISAAllowlist(b)
		if err != nil {
			panic(fmt.Errorf("stored allowlist invalid: %w", err))
		}
		app.setAllowlist(al)
	}
	raw, err := db.Get(daaisaDecisionsKey)
	if err != nil {
		panic(err)
	}
	if err := app.setDecisions(raw); err != nil {
		panic(fmt.Errorf("stored decisions invalid: %w", err))
	}
	return app
}

func NewPersistentDAAISAApplication(dbDir string) *DAAISAApplication {
	db, err := dbm.NewGoLevelDB("daaisa", dbDir)
	if err != nil {
		panic(fmt.Errorf("failed to create persistent daaisa app at %s: %w", dbDir, err))
	}
	return NewDAAISAApplication(db)
}

func NewInMemoryDAAISAApplication() *DAAISAApplication {
	return NewDAAISAApplication(dbm.NewMemDB())
}

func (app *DAAISAApplication) SetLogger(l log.Logger) { app.logger = l }

// --- allowlist ----------------------------------------------------------------

// ScopeMatches: dot-separated tokens; "*" is one segment, "abc*" one segment
// starting with abc, a final ">" one or more remaining segments. Identity
// tokens never match here (no identity is known); see scopeMatchesFor.
func ScopeMatches(pattern, key string) bool {
	return scopeMatchesFor(pattern, key, scopeCtx{})
}

// scopeMatchesFor also expands {self}, {site} and {authority} to the
// identities of this write; a token whose identity is unknown matches nothing.
func scopeMatchesFor(pattern, key string, ctx scopeCtx) bool {
	pt, kt := strings.Split(pattern, "."), strings.Split(key, ".")
	for i, p := range pt {
		if p == ">" {
			return i == len(pt)-1 && len(kt) > i
		}
		if i >= len(kt) {
			return false
		}
		switch {
		case p == tokenSelf:
			if ctx.self == "" || kt[i] != ctx.self {
				return false
			}
		case p == tokenSite:
			if ctx.site == "" || kt[i] != ctx.site {
				return false
			}
		case p == tokenAuthority:
			if ctx.authority == "" || kt[i] != ctx.authority {
				return false
			}
		case p == "*":
		case strings.HasSuffix(p, "*"):
			if !strings.HasPrefix(kt[i], strings.TrimSuffix(p, "*")) {
				return false
			}
		default:
			if p != kt[i] {
				return false
			}
		}
	}
	return len(pt) == len(kt)
}

func isIdentityToken(seg string) bool {
	return seg == tokenSelf || seg == tokenSite || seg == tokenAuthority
}

// checkScope refuses patterns that can reach keys outside a namespace the
// writer owns: a first segment that is a wildcard or a token (the whole key
// space: "*", "*.>", ">"), a prefix wildcard that covers a bound namespace,
// malformed segments, and audit, model or policy scopes whose identity
// segment is not bound to the writer ({site}/{self} for audit,
// {self}/{authority} for model and policy). A decision request scope is
// decide.{site}.> (a site's signer asks only for its own site), and the
// decision namespace holds the app's verdicts: no scope may name it.
func checkScope(s, site string) error {
	if s == "" || strings.HasPrefix(s, "_") {
		return fmt.Errorf("scope %q not allowed", s)
	}
	segs := strings.Split(s, ".")
	for i, seg := range segs {
		switch {
		case seg == ">":
			if i != len(segs)-1 {
				return fmt.Errorf("'>' only as the last token in %q", s)
			}
		case isIdentityToken(seg):
			if seg == tokenSite && site == "" {
				return fmt.Errorf("scope %q uses {site} but the writer declares no site", s)
			}
		case seg == "*":
		case strings.HasSuffix(seg, "*"):
			if !daaisaLiteralRe.MatchString(strings.TrimSuffix(seg, "*")) {
				return fmt.Errorf("segment %q in %q is not a literal prefix", seg, s)
			}
		default:
			if !daaisaLiteralRe.MatchString(seg) {
				return fmt.Errorf("segment %q in %q is not a literal", seg, s)
			}
		}
	}
	first := segs[0]
	if first == "*" || first == ">" || isIdentityToken(first) {
		return fmt.Errorf("scope %q starts with a wildcard (whole key space)", s)
	}
	if strings.HasSuffix(first, "*") {
		prefix := strings.TrimSuffix(first, "*")
		if len(prefix) < 3 {
			return fmt.Errorf("scope %q: a first-segment prefix needs at least 3 characters", s)
		}
		for _, ns := range daaisaBoundNamespaces {
			if strings.HasPrefix(ns, prefix) {
				return fmt.Errorf("scope %q covers the %s namespace without binding an identity", s, ns)
			}
		}
		return nil
	}
	bound := func(seg string, allowed ...string) bool {
		for _, a := range allowed {
			if seg == a {
				return true
			}
		}
		return false
	}
	switch first {
	case DAAISADecisionNamespace:
		return fmt.Errorf("scope %q: the decision namespace is written by the ledger app only", s)
	case DAAISADecideNamespace:
		if len(segs) != 3 || segs[1] != tokenSite || segs[2] != ">" {
			return fmt.Errorf("decision request scope %q must be decide.{site}.>", s)
		}
	case "audit":
		if len(segs) < 3 || !(bound(segs[1], tokenSite, tokenSelf) || (site != "" && segs[1] == site)) {
			return fmt.Errorf("audit scope %q must be audit.{site}.<...> or audit.{self}.<...>", s)
		}
	case "model":
		if len(segs) < 3 || !bound(segs[1], tokenSelf, tokenAuthority) {
			return fmt.Errorf("model scope %q must be model.{authority}.<...> or model.{self}.<...>", s)
		}
	case "policy":
		ok := len(segs) >= 3 && bound(segs[1], tokenSelf, tokenAuthority)
		ok = ok || (len(segs) >= 4 && segs[1] == "revoked" && bound(segs[2], tokenSelf, tokenAuthority))
		if !ok {
			return fmt.Errorf("policy scope %q must be policy.{authority}.<...> or policy.revoked.{authority}.<...> "+
				"({self} in place of {authority})", s)
		}
	}
	return nil
}

func ParseDAAISAAllowlist(b []byte) (DAAISAAllowlist, error) {
	var al DAAISAAllowlist
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&al); err != nil {
		return al, fmt.Errorf("allowlist JSON: %w", err)
	}
	if al.Version != 1 {
		return al, fmt.Errorf("allowlist version %d, want 1", al.Version)
	}
	if dec.More() {
		return al, fmt.Errorf("allowlist JSON: trailing data")
	}
	seen := map[string]bool{}
	for _, w := range al.Writers {
		pk, err := hex.DecodeString(w.Pubkey)
		if err != nil || len(pk) != ed25519.PublicKeySize {
			return al, fmt.Errorf("writer %q: pubkey must be 32 bytes hex", w.Name)
		}
		// lookups lowercase the pubkey, so must the duplicate check
		lower := strings.ToLower(w.Pubkey)
		if seen[lower] {
			return al, fmt.Errorf("writer %q: pubkey listed twice", w.Name)
		}
		seen[lower] = true
		if w.Name == "" || len(w.Scopes) == 0 {
			return al, fmt.Errorf("writer %q: needs a name and at least one scope", w.Name)
		}
		if w.Site != "" && !daaisaSiteRe.MatchString(w.Site) {
			return al, fmt.Errorf("writer %q: site %q must match [A-Za-z0-9][A-Za-z0-9_-]{0,63}", w.Name, w.Site)
		}
		for _, s := range w.Scopes {
			if err := checkScope(s, w.Site); err != nil {
				return al, fmt.Errorf("writer %q: %w", w.Name, err)
			}
		}
	}
	return al, nil
}

func (app *DAAISAApplication) setAllowlist(al DAAISAAllowlist) {
	app.allowlist = al
	app.writers = make(map[string]DAAISAWriter, len(al.Writers))
	for _, w := range al.Writers {
		app.writers[strings.ToLower(w.Pubkey)] = w
	}
}

// allowlistFromGenesis: app_state {"daaisa_ledger": {...}} wins; else the
// file in DAAISA_LEDGER_ALLOWLIST; else none (every write is refused).
func allowlistFromGenesis(appState []byte) ([]byte, string, error) {
	if len(bytes.TrimSpace(appState)) > 0 {
		var st map[string]json.RawMessage
		if err := json.Unmarshal(appState, &st); err != nil {
			return nil, "", fmt.Errorf("genesis app_state is not a JSON object: %w", err)
		}
		if raw, ok := st["daaisa_ledger"]; ok {
			return raw, "genesis app_state", nil
		}
	}
	if path := os.Getenv(DAAISAAllowlistEnv); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, "", fmt.Errorf("%s=%s: %w", DAAISAAllowlistEnv, path, err)
		}
		return b, "file " + path, nil
	}
	return []byte(`{"version":1,"writers":[]}`), "none (every write refused)", nil
}

// --- ABCI ---------------------------------------------------------------------

func (app *DAAISAApplication) Info(ctx context.Context, req *types.RequestInfo) (*types.ResponseInfo, error) {
	if len(app.valAddrToPubKeyMap) == 0 && app.dstate.Height > 0 {
		for _, v := range app.getValidators() {
			pubkey, err := cryptoencoding.PubKeyFromProto(v.PubKey)
			if err != nil {
				panic(fmt.Errorf("can't decode public key: %w", err))
			}
			app.valAddrToPubKeyMap[string(pubkey.Address())] = v.PubKey
		}
	}
	return &types.ResponseInfo{
		Data:             fmt.Sprintf("{\"writes\":%d,\"writers\":%d}", app.dstate.Writes, len(app.writers)),
		Version:          version.ABCIVersion,
		AppVersion:       AppVersion,
		LastBlockHeight:  app.dstate.Height,
		LastBlockAppHash: app.dstate.AppHash,
	}, nil
}

func (app *DAAISAApplication) InitChain(_ context.Context, req *types.RequestInitChain) (*types.ResponseInitChain, error) {
	raw, source, err := allowlistFromGenesis(req.AppStateBytes)
	if err != nil {
		return nil, err
	}
	al, err := ParseDAAISAAllowlist(raw)
	if err != nil {
		return nil, fmt.Errorf("daaisa allowlist from %s: %w", source, err)
	}
	canon, _ := json.Marshal(al)
	for _, v := range req.Validators {
		app.updateValidator(v)
	}
	app.setAllowlist(al)
	h := sha256.New()
	h.Write([]byte(DAAISASignDomain + "|init|" + req.ChainId + "|"))
	h.Write(canon)
	// ADR 0019: the policies the validators evaluate; part of the initial
	// app hash when present (a chain without them hashes as before)
	draw, dsource, err := decisionsFromGenesis(req.AppStateBytes)
	if err != nil {
		return nil, err
	}
	if err := app.setDecisions(draw); err != nil {
		return nil, fmt.Errorf("daaisa decisions from %s: %w", dsource, err)
	}
	if len(draw) > 0 {
		h.Write([]byte("|decisions|"))
		h.Write(draw)
		if err := app.state.db.Set(daaisaDecisionsKey, draw); err != nil {
			panic(err)
		}
	}
	app.dstate = daaisaState{Height: 0, AppHash: h.Sum(nil), ChainID: req.ChainId}
	if err := app.state.db.Set(daaisaAllowlistKey, canon); err != nil {
		panic(err)
	}
	app.saveDState()
	app.logger.Info("DAAISA ledger allowlist loaded", "source", source, "writers", len(al.Writers))
	app.logger.Info("DAAISA ledger decisions loaded", "source", dsource, "sites", len(app.decider.cfg.Sites))
	return &types.ResponseInitChain{AppHash: app.dstate.AppHash}, nil
}

// SigningMessage is what a writer signs (agents/core/ledger.py signing_message).
func SigningMessage(chainID, key, value string) []byte {
	var b bytes.Buffer
	b.WriteString(DAAISASignDomain)
	for _, p := range []string{chainID, key, value} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		b.Write(n[:])
		b.WriteString(p)
	}
	return b.Bytes()
}

// AuthoritySigningMessage is what a co-signing record authority signs
// (agents/core/ledger.py authority_signing_message). It names the writer, so
// a co-signature copied from the mempool cannot be submitted by another writer.
func AuthoritySigningMessage(chainID, key, value, writerPubkey string) []byte {
	var b bytes.Buffer
	b.WriteString(DAAISAAuthorityDomain)
	for _, p := range []string{chainID, key, value, strings.ToLower(writerPubkey)} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		b.Write(n[:])
		b.WriteString(p)
	}
	return b.Bytes()
}

// validate applies every rule; inBlock holds keys written earlier in the
// block being built or executed (nil in CheckTx). The last value is the
// parsed request when the write is a decision request (ADR 0019).
func (app *DAAISAApplication) validate(tx []byte, inBlock map[string]bool) (uint32, string, *daaisaEnvelope, *DAAISAWriter, *daaisaDecideRequest) {
	code, logMsg, env, w := app.validateWrite(tx, inBlock)
	if code != CodeTypeOK || !isDecideKey(env.Key) {
		return code, logMsg, env, w, nil
	}
	req, problem := app.parseDecide(env, w)
	if req == nil {
		return DAAISACodeDecideRefused, problem, nil, nil, nil
	}
	return CodeTypeOK, "", env, w, req
}

func (app *DAAISAApplication) validateWrite(tx []byte, inBlock map[string]bool) (uint32, string, *daaisaEnvelope, *DAAISAWriter) {
	if isVerdictTx(tx) {
		return DAAISACodeReservedKey, "a verdict is added by the proposer, directly after its request (ADR 0019)", nil, nil
	}
	if bytes.HasPrefix(tx, []byte(ValidatorPrefix)) {
		return DAAISACodeValidatorTxRefused, "validator transactions are refused (ADR 0016)", nil, nil
	}
	if len(tx) > DAAISAMaxTxBytes {
		return CodeTypeInvalidTxFormat, "transaction too large", nil, nil
	}
	var env daaisaEnvelope
	dec := json.NewDecoder(bytes.NewReader(tx))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return CodeTypeInvalidTxFormat, "not a signed write envelope", nil, nil
	}
	if env.Key == "" || env.Value == "" || env.WriterPubkey == "" || env.Sig == "" {
		return CodeTypeInvalidTxFormat, "envelope needs key, value, writer_pubkey and sig", nil, nil
	}
	if (env.AuthorityPubkey == "") != (env.AuthoritySig == "") {
		return CodeTypeInvalidTxFormat, "authority_pubkey and authority_sig go together", nil, nil
	}
	if !bytes.Equal(tx, env.canonical()) {
		return CodeTypeInvalidTxFormat, "envelope not in canonical encoding (sorted keys, no whitespace, no trailing data)", nil, nil
	}
	if strings.HasPrefix(env.Key, "_") || env.Key == DAAISADecisionNamespace ||
		strings.HasPrefix(env.Key, DAAISADecisionNamespace+".") {
		return DAAISACodeReservedKey, "reserved key", nil, nil
	}
	if !daaisaKeyRe.MatchString(env.Key) {
		return CodeTypeInvalidTxFormat, "key must match [A-Za-z0-9][A-Za-z0-9._-]{0,255}", nil, nil
	}
	w, ok := app.writers[strings.ToLower(env.WriterPubkey)]
	if !ok {
		return CodeTypeUnauthorized, "writer not on the allowlist", nil, nil
	}
	pk, err1 := hex.DecodeString(env.WriterPubkey)
	sig, err2 := hex.DecodeString(env.Sig)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize ||
		!ed25519.Verify(ed25519.PublicKey(pk), SigningMessage(app.dstate.ChainID, env.Key, env.Value), sig) {
		return DAAISACodeBadSignature, "bad signature", nil, nil
	}
	ctx := scopeCtx{self: strings.ToLower(env.WriterPubkey), site: w.Site}
	if env.AuthorityPubkey != "" {
		apk, e1 := hex.DecodeString(env.AuthorityPubkey)
		asig, e2 := hex.DecodeString(env.AuthoritySig)
		if e1 != nil || e2 != nil || len(apk) != ed25519.PublicKeySize || len(asig) != ed25519.SignatureSize ||
			!ed25519.Verify(ed25519.PublicKey(apk),
				AuthoritySigningMessage(app.dstate.ChainID, env.Key, env.Value, env.WriterPubkey), asig) {
			return DAAISACodeBadSignature, "bad authority signature", nil, nil
		}
		ctx.authority = strings.ToLower(env.AuthorityPubkey)
	}
	inScope := false
	for _, s := range w.Scopes {
		if scopeMatchesFor(s, env.Key, ctx) {
			inScope = true
			break
		}
	}
	if !inScope {
		return DAAISACodeOutOfScope, fmt.Sprintf("key outside the scopes of writer %q", w.Name), nil, nil
	}
	if inBlock != nil && inBlock[env.Key] {
		return DAAISACodeDuplicateInBlock, "key already written in this block (write-once)", nil, nil
	}
	has, err := app.state.db.Has(prefixKey([]byte(env.Key)))
	if err != nil {
		panic(err)
	}
	if has {
		return DAAISACodeKeyExists, "key exists (write-once)", nil, nil
	}
	return CodeTypeOK, "", &env, &w
}

func (app *DAAISAApplication) CheckTx(_ context.Context, req *types.RequestCheckTx) (*types.ResponseCheckTx, error) {
	code, logMsg, env, _, dreq := app.validate(req.Tx, nil)
	if code != CodeTypeOK {
		return &types.ResponseCheckTx{Code: code, Log: logMsg}, nil
	}
	if dreq != nil && app.decider.failed[env.Key] >= DAAISADecideMaxFailures {
		return &types.ResponseCheckTx{Code: DAAISACodeNoAgreement,
			Log: "no block with this request was agreed; it is dropped (the decision escalates)"}, nil
	}
	return &types.ResponseCheckTx{Code: CodeTypeOK, GasWanted: 1}, nil
}

// PrepareProposal adds the verdict after each decision request. A request is
// left for a later height when a proposal at this height already failed or
// the request itself keeps failing, so a contested request costs one round
// and cannot hold up other writes.
func (app *DAAISAApplication) PrepareProposal(_ context.Context, req *types.RequestPrepareProposal) (*types.ResponsePrepareProposal, error) {
	txs := make([][]byte, 0, len(req.Txs))
	inBlock := map[string]bool{}
	d := app.decider
	deferRequests := d.proposalsAt == req.Height && d.proposalsSeen > 0
	type picked struct {
		tx, verdict []byte
		key         string
	}
	var picks []picked
	requests := 0
	var size int64
	for _, tx := range req.Txs {
		code, _, env, _, dreq := app.validate(tx, inBlock)
		if code != CodeTypeOK {
			continue
		}
		p := picked{tx: tx, key: env.Key}
		if dreq != nil {
			if deferRequests || d.failed[env.Key] >= DAAISADecideMaxFailures {
				continue
			}
			p.verdict = app.verdictTx(dreq, false)
		}
		if req.MaxTxBytes > 0 && size+int64(len(tx)+len(p.verdict)) > req.MaxTxBytes {
			break
		}
		size += int64(len(tx) + len(p.verdict))
		inBlock[env.Key] = true
		picks = append(picks, p)
		if dreq != nil {
			requests++
		}
	}
	drop := requests > 0 && daaisaBlockHook != nil && daaisaBlockHook("prepare", requests)
	var keys []string
	for _, p := range picks {
		if p.verdict == nil {
			txs = append(txs, p.tx)
		} else if !drop {
			txs = append(txs, p.tx, p.verdict)
			keys = append(keys, p.key)
		}
	}
	d.noteProposal(req.Height, keys)
	return &types.ResponsePrepareProposal{Txs: txs}, nil
}

// ProcessProposal: every transaction passes the write rules, every decision
// request is followed by the verdict this validator computes itself, and no
// verdict stands without its request.
func (app *DAAISAApplication) ProcessProposal(_ context.Context, req *types.RequestProcessProposal) (*types.ResponseProcessProposal, error) {
	inBlock := map[string]bool{}
	var keys []string
	defer func() { app.decider.noteProposal(req.Height, keys) }()
	reject := &types.ResponseProcessProposal{Status: types.ResponseProcessProposal_REJECT}
	var pending *daaisaDecideRequest
	for _, tx := range req.Txs {
		if isVerdictTx(tx) {
			if pending == nil || !bytes.Equal(tx, app.verdictTx(pending, false)) {
				return reject, nil
			}
			pending = nil
			continue
		}
		if pending != nil {
			return reject, nil
		}
		code, _, env, _, dreq := app.validate(tx, inBlock)
		if code != CodeTypeOK {
			return reject, nil
		}
		inBlock[env.Key] = true
		if dreq != nil {
			pending = dreq
			keys = append(keys, env.Key)
		}
	}
	if pending != nil {
		return reject, nil
	}
	if len(keys) > 0 && daaisaBlockHook != nil && daaisaBlockHook("process", len(keys)) {
		return reject, nil
	}
	return &types.ResponseProcessProposal{Status: types.ResponseProcessProposal_ACCEPT}, nil
}

func (app *DAAISAApplication) FinalizeBlock(_ context.Context, req *types.RequestFinalizeBlock) (*types.ResponseFinalizeBlock, error) {
	app.valUpdates = make([]types.ValidatorUpdate, 0)
	app.staged = app.staged[:0]

	// Equivocation punishment, with the ADR 0015 fixes: one update per
	// validator per block, and evidence for a removed validator is skipped.
	punished := make(map[string]bool)
	for _, ev := range req.Misbehavior {
		if ev.Type != types.MisbehaviorType_DUPLICATE_VOTE {
			continue
		}
		addr := string(ev.Validator.Address)
		if punished[addr] {
			continue
		}
		punished[addr] = true
		if pubKey, ok := app.valAddrToPubKeyMap[addr]; ok {
			app.valUpdates = append(app.valUpdates, types.ValidatorUpdate{PubKey: pubKey, Power: ev.Validator.Power - 1})
			app.logger.Info("Decreased val power by 1 because of the equivocation", "val", addr)
		} else {
			app.logger.Info("Evidence for a validator no longer in the set; already punished", "val", addr)
		}
	}

	h := sha256.New()
	h.Write(app.dstate.AppHash)
	var hb [8]byte
	binary.BigEndian.PutUint64(hb[:], uint64(req.Height))
	h.Write(hb[:])

	inBlock := map[string]bool{}
	results := make([]*types.ExecTxResult, len(req.Txs))
	// ADR 0019: verdictFor[i] is the request whose verdict transaction i is,
	// once the request before it was accepted with exactly that verdict
	verdictFor := map[int]*daaisaDecideRequest{}
	committedRequests := map[string]bool{}
	for i, tx := range req.Txs {
		var code uint32
		var logMsg string
		var env *daaisaEnvelope
		var w *DAAISAWriter
		var dreq *daaisaDecideRequest
		if isVerdictTx(tx) {
			if verdictFor[i] == nil {
				code, logMsg = DAAISACodeVerdictMismatch, "verdict without its request, or not the verdict of this validator"
			}
		} else {
			code, logMsg, env, w, dreq = app.validate(tx, inBlock)
			if code == CodeTypeOK && dreq != nil {
				if i+1 < len(req.Txs) && bytes.Equal(req.Txs[i+1], app.verdictTx(dreq, true)) {
					verdictFor[i+1] = dreq
				} else {
					code, logMsg = DAAISACodeVerdictMismatch, "request without the verdict of this validator"
				}
			}
		}
		var cb [4]byte
		binary.BigEndian.PutUint32(cb[:], code)
		th := sha256.Sum256(tx)
		h.Write(cb[:])
		h.Write(th[:])
		if code != CodeTypeOK {
			results[i] = &types.ExecTxResult{Code: code, Log: logMsg}
			continue
		}
		if vreq := verdictFor[i]; vreq != nil {
			key := decisionKey(vreq)
			prov, _ := json.Marshal(map[string]any{"writer": "ledger-app", "site": vreq.Site, "height": req.Height,
				"request": DAAISADecideNamespace + "." + vreq.Site + "." + vreq.DecisionID})
			app.staged = append(app.staged, daaisaWrite{key: []byte(key),
				value: tx[len(DAAISAVerdictPrefix):], provenance: prov})
			results[i] = &types.ExecTxResult{Code: CodeTypeOK, Events: []types.Event{{
				Type: "daaisa",
				Attributes: []types.EventAttribute{
					{Key: "key", Value: key, Index: true},
					{Key: "writer", Value: "ledger-app", Index: true},
				},
			}}}
			continue
		}
		inBlock[env.Key] = true
		if dreq != nil {
			committedRequests[env.Key] = true
		}
		pm := map[string]any{"writer": w.Name, "writer_pubkey": strings.ToLower(env.WriterPubkey),
			"sig": strings.ToLower(env.Sig), "height": req.Height}
		if w.Site != "" {
			pm["site"] = w.Site
		}
		if env.AuthorityPubkey != "" {
			pm["authority_pubkey"] = strings.ToLower(env.AuthorityPubkey)
			pm["authority_sig"] = strings.ToLower(env.AuthoritySig)
		}
		prov, _ := json.Marshal(pm)
		app.staged = append(app.staged, daaisaWrite{key: []byte(env.Key), value: []byte(env.Value), provenance: prov})
		results[i] = &types.ExecTxResult{Code: CodeTypeOK, Events: []types.Event{{
			Type: "daaisa",
			Attributes: []types.EventAttribute{
				{Key: "key", Value: env.Key, Index: true},
				{Key: "writer", Value: w.Name, Index: true},
			},
		}}}
	}
	app.decider.noteFinalized(committedRequests)
	app.dstate.Height = req.Height
	app.dstate.AppHash = h.Sum(nil)
	return &types.ResponseFinalizeBlock{TxResults: results, ValidatorUpdates: app.valUpdates, AppHash: app.dstate.AppHash}, nil
}

func (app *DAAISAApplication) Commit(context.Context, *types.RequestCommit) (*types.ResponseCommit, error) {
	for _, vu := range app.valUpdates {
		app.updateValidator(vu)
	}
	batch := app.state.db.NewBatch()
	defer batch.Close()
	for _, w := range app.staged {
		if err := batch.Set(prefixKey(w.key), w.value); err != nil {
			panic(err)
		}
		if err := batch.Set(prefixKey(append([]byte(DAAISAProvenancePrefix), w.key...)), w.provenance); err != nil {
			panic(err)
		}
		app.dstate.Writes++
	}
	b, _ := json.Marshal(app.dstate)
	if err := batch.Set(daaisaStateKey, b); err != nil {
		panic(err)
	}
	if err := batch.WriteSync(); err != nil {
		panic(err)
	}
	app.staged = app.staged[:0]
	app.state.Height = app.dstate.Height
	resp := &types.ResponseCommit{}
	if app.RetainBlocks > 0 && app.dstate.Height >= app.RetainBlocks {
		resp.RetainHeight = app.dstate.Height - app.RetainBlocks + 1
	}
	return resp, nil
}

func (app *DAAISAApplication) Query(ctx context.Context, req *types.RequestQuery) (*types.ResponseQuery, error) {
	if req.Path == "/daaisa/allowlist" {
		b, _ := json.Marshal(app.allowlist)
		return &types.ResponseQuery{Value: b, Height: app.dstate.Height}, nil
	}
	if req.Path == "/val" {
		return app.Application.Query(ctx, req)
	}
	value, err := app.state.db.Get(prefixKey(req.Data))
	if err != nil {
		panic(err)
	}
	resp := &types.ResponseQuery{Key: req.Data, Value: value, Height: app.dstate.Height, Log: "exists"}
	if value == nil {
		resp.Log = "does not exist"
	}
	if req.Prove {
		resp.Index = -1
	}
	return resp, nil
}

func (app *DAAISAApplication) saveDState() {
	b, err := json.Marshal(app.dstate)
	if err != nil {
		panic(err)
	}
	if err := app.state.db.Set(daaisaStateKey, b); err != nil {
		panic(err)
	}
}

package kvstore

// DAAISA ledger app rules (ADR 0016): validator transactions refused, signed
// writes from allowlisted writers inside their scopes only, write-once keys,
// ProcessProposal consistent with CheckTx, the ADR 0015 evidence fixes kept.

import (
	"context"
	stded25519 "crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	dbm "github.com/cometbft/cometbft-db"

	"github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cryptoenc "github.com/cometbft/cometbft/crypto/encoding"
)

const testChain = "daaisa-test"

type testWriter struct {
	name string
	priv stded25519.PrivateKey
}

func newTestWriter(name string, seed byte) *testWriter {
	s := make([]byte, stded25519.SeedSize)
	for i := range s {
		s[i] = seed
	}
	return &testWriter{name, stded25519.NewKeyFromSeed(s)}
}

func (w testWriter) pubHex() string { return hex.EncodeToString(w.priv.Public().(stded25519.PublicKey)) }

func (w testWriter) tx(chain, key, value string) []byte {
	sig := stded25519.Sign(w.priv, SigningMessage(chain, key, value))
	b, _ := json.Marshal(map[string]string{"key": key, "value": value, "writer_pubkey": w.pubHex(),
		"sig": hex.EncodeToString(sig)})
	return b
}

// cosigned: a write by w co-signed by the record authority a.
func (w testWriter) cosigned(a *testWriter, chain, key, value string) []byte {
	sig := stded25519.Sign(w.priv, SigningMessage(chain, key, value))
	asig := stded25519.Sign(a.priv, AuthoritySigningMessage(chain, key, value, w.pubHex()))
	b, _ := json.Marshal(map[string]string{"key": key, "value": value, "writer_pubkey": w.pubHex(),
		"sig": hex.EncodeToString(sig), "authority_pubkey": a.pubHex(), "authority_sig": hex.EncodeToString(asig)})
	return b
}

// sites declared by allowlist entries in these tests
var testSites = map[string]string{"site-audit": "site-a", "site-b-audit": "site-b"}

func allowlistJSON(entries map[*testWriter][]string) []byte {
	al := DAAISAAllowlist{Version: 1}
	for w, scopes := range entries {
		al.Writers = append(al.Writers, DAAISAWriter{Name: w.name, Pubkey: w.pubHex(), Site: testSites[w.name], Scopes: scopes})
	}
	sort.Slice(al.Writers, func(i, j int) bool { return al.Writers[i].Name < al.Writers[j].Name })
	b, _ := json.Marshal(al)
	return b
}

var (
	audit  = newTestWriter("site-audit", 1)
	model  = newTestWriter("model-authority", 2)
	fl     = newTestWriter("fl-site-a", 3)
	other  = newTestWriter("not-listed", 4)
	policy = newTestWriter("policy-writer", 5)
	auditB = newTestWriter("site-b-audit", 6)
	authA  = newTestWriter("authority-a", 7) // record authorities, not on the allowlist
	authB  = newTestWriter("authority-b", 8)
)

func newTestApp(t *testing.T, db dbm.DB) *DAAISAApplication {
	t.Helper()
	app := NewDAAISAApplication(db)
	st, _ := json.Marshal(map[string]json.RawMessage{"daaisa_ledger": allowlistJSON(map[*testWriter][]string{
		audit: {"audit.{site}.>"}, auditB: {"audit.{site}.>"}, model: {"model.{self}.*"},
		fl: {"fl.*.*.site-a", "req12fed*"},
		policy: {"policy.{authority}.*", "policy.revoked.{authority}.*"}})})
	if _, err := app.InitChain(context.Background(), &types.RequestInitChain{ChainId: testChain, AppStateBytes: st}); err != nil {
		t.Fatal(err)
	}
	return app
}

func checkCode(t *testing.T, app *DAAISAApplication, tx []byte) uint32 {
	t.Helper()
	res, err := app.CheckTx(context.Background(), &types.RequestCheckTx{Tx: tx})
	if err != nil {
		t.Fatal(err)
	}
	return res.Code
}

func finalize(t *testing.T, app *DAAISAApplication, h int64, txs ...[]byte) *types.ResponseFinalizeBlock {
	t.Helper()
	res, err := app.FinalizeBlock(context.Background(), &types.RequestFinalizeBlock{Height: h, Txs: txs})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.Commit(context.Background(), &types.RequestCommit{}); err != nil {
		t.Fatal(err)
	}
	return res
}

func accepted(t *testing.T, app *DAAISAApplication, txs ...[]byte) bool {
	t.Helper()
	res, err := app.ProcessProposal(context.Background(), &types.RequestProcessProposal{Txs: txs})
	if err != nil {
		t.Fatal(err)
	}
	return res.Status == types.ResponseProcessProposal_ACCEPT
}

func TestCrossLanguageSigningVector(t *testing.T) {
	// agents/core/ledger.py with seed 0x01*32 (agents/core/test_ledger_app.py has the same vector)
	w := newTestWriter("v", 1)
	if w.pubHex() != "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c" {
		t.Fatalf("pubkey %s", w.pubHex())
	}
	sig := hex.EncodeToString(stded25519.Sign(w.priv, SigningMessage("daaisa-test", "audit.reflex.x", "eyJhIjogMX0")))
	want := "4bc61e8406daa6e79e8357eaf33d0cb2001bf3eb275ef8f9804bca1b60baa519ddffd74e16b309b9d2e7cd2d1efa66833dd44e9ff3ac96386ad00ffab35a9f0a"
	if sig != want {
		t.Fatalf("signature %s, want %s", sig, want)
	}
}

func TestValidatorTxRefused(t *testing.T) {
	app := newTestApp(t, dbm.NewMemDB())
	pk := ed25519.GenPrivKey().PubKey()
	tx := []byte(fmt.Sprintf("val=ed25519!%s!10", base64.StdEncoding.EncodeToString(pk.Bytes())))
	if c := checkCode(t, app, tx); c != DAAISACodeValidatorTxRefused {
		t.Fatalf("CheckTx code %d", c)
	}
	if accepted(t, app, tx) {
		t.Fatal("ProcessProposal accepted a validator tx")
	}
	res := finalize(t, app, 1, tx)
	if len(res.ValidatorUpdates) != 0 || res.TxResults[0].Code != DAAISACodeValidatorTxRefused {
		t.Fatalf("FinalizeBlock applied a validator tx: %v", res)
	}
}

func TestUnsignedAndForgedWritesRefused(t *testing.T) {
	app := newTestApp(t, dbm.NewMemDB())
	for name, tx := range map[string][]byte{
		"kvstore form": []byte("audit.site-a.x=dmFs"),
		"colon form":   []byte("audit.site-a.x:dmFs"),
		"empty sig":    []byte(`{"key":"audit.site-a.x","value":"dmFs","writer_pubkey":"` + audit.pubHex() + `","sig":""}`),
		"extra field":  []byte(`{"key":"audit.site-a.x","value":"dmFs","writer_pubkey":"aa","sig":"bb","x":1}`),
	} {
		if c := checkCode(t, app, tx); c != CodeTypeInvalidTxFormat {
			t.Errorf("%s: code %d", name, c)
		}
	}
	if c := checkCode(t, app, other.tx(testChain, "audit.site-a.x", "dmFs")); c != CodeTypeUnauthorized {
		t.Errorf("unlisted writer: code %d", c)
	}
	// listed pubkey, signature by another key
	forged := other.tx(testChain, "audit.site-a.x", "dmFs")
	var env map[string]string
	_ = json.Unmarshal(forged, &env)
	env["writer_pubkey"] = audit.pubHex()
	forged, _ = json.Marshal(env)
	if c := checkCode(t, app, forged); c != DAAISACodeBadSignature {
		t.Errorf("forged signature: code %d", c)
	}
	// signature for another chain (replay)
	if c := checkCode(t, app, audit.tx("other-chain", "audit.site-a.x", "dmFs")); c != DAAISACodeBadSignature {
		t.Errorf("cross-chain replay: code %d", c)
	}
	// signature over another value
	tampered := audit.tx(testChain, "audit.site-a.x", "dmFs")
	_ = json.Unmarshal(tampered, &env)
	env["value"] = "ZXZpbA"
	tampered, _ = json.Marshal(env)
	if c := checkCode(t, app, tampered); c != DAAISACodeBadSignature {
		t.Errorf("tampered value: code %d", c)
	}
	if c := checkCode(t, app, audit.tx(testChain, "audit.site-a.x", "dmFs")); c != CodeTypeOK {
		t.Errorf("valid write: code %d", c)
	}
}

func TestScopes(t *testing.T) {
	app := newTestApp(t, dbm.NewMemDB())
	cases := []struct {
		w    *testWriter
		key  string
		code uint32
	}{
		{audit, "audit.site-a.reflex.abc", CodeTypeOK},
		{audit, "audit.site-b.reflex.abc", DAAISACodeOutOfScope}, // another site's namespace
		{auditB, "audit.site-a.reflex.abc", DAAISACodeOutOfScope},
		{audit, "audit.reflex.abc", DAAISACodeOutOfScope},
		{audit, "model.abc", DAAISACodeOutOfScope},
		{audit, "audit.site-a", DAAISACodeOutOfScope}, // ">" needs one more segment
		{model, "model." + model.pubHex() + ".abc", CodeTypeOK},
		{model, "model." + audit.pubHex() + ".abc", DAAISACodeOutOfScope}, // {self} is the writer
		{model, "model.abc", DAAISACodeOutOfScope},
		{model, "policy.v1", DAAISACodeOutOfScope},
		{policy, "policy." + authA.pubHex() + ".v1", DAAISACodeOutOfScope}, // {authority} needs a co-signature
		{fl, "fl.run1.3.site-a", CodeTypeOK},
		{fl, "fl.run1.3.site-b", DAAISACodeOutOfScope},
		{fl, "fl.run1.3.site-a.extra", DAAISACodeOutOfScope},
		{fl, "fl.run1.site-a", DAAISACodeOutOfScope},
		{fl, "req12fed_prod_s7_c0_r1", CodeTypeOK},
		{audit, "_w.audit.x", DAAISACodeReservedKey},
		{audit, "audit.bad key", CodeTypeInvalidTxFormat},
	}
	for _, c := range cases {
		if got := checkCode(t, app, c.w.tx(testChain, c.key, "dmFs")); got != c.code {
			t.Errorf("%s writes %q: code %d, want %d", c.w.name, c.key, got, c.code)
		}
	}
	for _, m := range []struct {
		p, k string
		ok   bool
	}{{"a.>", "a.b.c", true}, {"a.>", "a", false}, {"a.*", "a.b", true}, {"a.*", "a.b.c", false},
		{"a.b*", "a.bc", true}, {"a.b*", "a.cb", false}, {"a.b", "a.b", true}, {"a.b", "a.b.c", false}} {
		if ScopeMatches(m.p, m.k) != m.ok {
			t.Errorf("ScopeMatches(%q, %q) != %v", m.p, m.k, m.ok)
		}
	}
}

func TestWriteOnce(t *testing.T) {
	app := newTestApp(t, dbm.NewMemDB())
	first := audit.tx(testChain, "audit.site-a.reflex.1", "dmFs")
	second := audit.tx(testChain, "audit.site-a.reflex.1", "ZXZpbA")
	// two writes to one key in one block: proposal rejected, second refused in FinalizeBlock
	if accepted(t, app, first, second) {
		t.Fatal("ProcessProposal accepted two writes to one key")
	}
	prep, err := app.PrepareProposal(context.Background(), &types.RequestPrepareProposal{Txs: [][]byte{first, second}})
	if err != nil || len(prep.Txs) != 1 {
		t.Fatalf("PrepareProposal kept %d txs", len(prep.Txs))
	}
	res := finalize(t, app, 1, first, second)
	if res.TxResults[0].Code != CodeTypeOK || res.TxResults[1].Code != DAAISACodeDuplicateInBlock {
		t.Fatalf("in-block duplicate: codes %d %d", res.TxResults[0].Code, res.TxResults[1].Code)
	}
	if c := checkCode(t, app, second); c != DAAISACodeKeyExists {
		t.Fatalf("overwrite after commit: CheckTx code %d", c)
	}
	if accepted(t, app, second) {
		t.Fatal("ProcessProposal accepted an overwrite")
	}
	res = finalize(t, app, 2, second)
	if res.TxResults[0].Code != DAAISACodeKeyExists {
		t.Fatalf("overwrite in FinalizeBlock: code %d", res.TxResults[0].Code)
	}
	q, _ := app.Query(context.Background(), &types.RequestQuery{Data: []byte("audit.site-a.reflex.1")})
	if string(q.Value) != "dmFs" {
		t.Fatalf("value overwritten: %q", q.Value)
	}
}

func TestQueryAndProvenance(t *testing.T) {
	app := newTestApp(t, dbm.NewMemDB())
	mkey := "model." + model.pubHex() + ".abc"
	finalize(t, app, 1, model.tx(testChain, mkey, "eyJhIjogMX0"))
	q, _ := app.Query(context.Background(), &types.RequestQuery{Data: []byte(mkey)})
	if string(q.Value) != "eyJhIjogMX0" || q.Log != "exists" {
		t.Fatalf("query: %q %q", q.Value, q.Log)
	}
	p, _ := app.Query(context.Background(), &types.RequestQuery{Data: []byte("_w." + mkey)})
	var prov map[string]any
	if err := json.Unmarshal(p.Value, &prov); err != nil || prov["writer"] != "model-authority" ||
		prov["writer_pubkey"] != model.pubHex() || prov["height"].(float64) != 1 {
		t.Fatalf("provenance: %s", p.Value)
	}
	a, _ := app.Query(context.Background(), &types.RequestQuery{Path: "/daaisa/allowlist"})
	var al DAAISAAllowlist
	if err := json.Unmarshal(a.Value, &al); err != nil || len(al.Writers) != 5 {
		t.Fatalf("allowlist query: %s", a.Value)
	}
	missing, _ := app.Query(context.Background(), &types.RequestQuery{Data: []byte("model.none")})
	if missing.Value != nil || missing.Log != "does not exist" {
		t.Fatalf("missing key: %v", missing)
	}
}

func TestByzantineProposalRejected(t *testing.T) {
	app := newTestApp(t, dbm.NewMemDB())
	good := audit.tx(testChain, "audit.site-a.a", "dmFs")
	for name, bad := range map[string][]byte{
		"unsigned":     []byte("audit.site-a.b=dmFs"),
		"unlisted":     other.tx(testChain, "audit.site-a.b", "dmFs"),
		"out of scope": audit.tx(testChain, "model.b", "dmFs"),
		"squat":        auditB.tx(testChain, "audit.site-a.c", "dmFs"),
	} {
		if accepted(t, app, good, bad) {
			t.Errorf("ProcessProposal accepted a block with a %s write", name)
		}
	}
	if !accepted(t, app, good) {
		t.Fatal("ProcessProposal rejected a valid block")
	}
}

func TestAppHashDependsOnContentAndAllowlist(t *testing.T) {
	a, b := newTestApp(t, dbm.NewMemDB()), newTestApp(t, dbm.NewMemDB())
	ra := finalize(t, a, 1, audit.tx(testChain, "audit.site-a.a", "dmFs"))
	if string(a.dstate.AppHash) == "" {
		t.Fatal("no app hash")
	}
	same := newTestApp(t, dbm.NewMemDB())
	if rs := finalize(t, same, 1, audit.tx(testChain, "audit.site-a.a", "dmFs")); string(rs.AppHash) != string(ra.AppHash) {
		t.Fatal("app hash not deterministic")
	}
	rb := finalize(t, b, 1, audit.tx(testChain, "audit.site-a.a", "ZXZpbA"))
	if string(ra.AppHash) == string(rb.AppHash) {
		t.Fatal("app hash ignores the written value")
	}
	c := NewInMemoryDAAISAApplication()
	st, _ := json.Marshal(map[string]json.RawMessage{"daaisa_ledger": allowlistJSON(map[*testWriter][]string{audit: {"audit.{site}.>"}})})
	ic, _ := c.InitChain(context.Background(), &types.RequestInitChain{ChainId: testChain, AppStateBytes: st})
	if string(ic.AppHash) == string(a.dstate.AppHash) {
		t.Fatal("initial app hash ignores the allowlist")
	}
}

func TestAllowlistSources(t *testing.T) {
	// no allowlist anywhere: every write refused
	t.Setenv(DAAISAAllowlistEnv, "")
	app := NewInMemoryDAAISAApplication()
	if _, err := app.InitChain(context.Background(), &types.RequestInitChain{ChainId: testChain}); err != nil {
		t.Fatal(err)
	}
	if c := checkCode(t, app, audit.tx(testChain, "audit.site-a.x", "dmFs")); c != CodeTypeUnauthorized {
		t.Fatalf("no allowlist: code %d", c)
	}
	// from the file named by DAAISA_LEDGER_ALLOWLIST
	path := filepath.Join(t.TempDir(), "allowlist.json")
	if err := os.WriteFile(path, allowlistJSON(map[*testWriter][]string{audit: {"audit.{site}.>"}}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(DAAISAAllowlistEnv, path)
	app = NewInMemoryDAAISAApplication()
	if _, err := app.InitChain(context.Background(), &types.RequestInitChain{ChainId: testChain}); err != nil {
		t.Fatal(err)
	}
	if c := checkCode(t, app, audit.tx(testChain, "audit.site-a.x", "dmFs")); c != CodeTypeOK {
		t.Fatalf("file allowlist: code %d", c)
	}
	// invalid allowlist: InitChain fails (node does not start)
	for _, bad := range []string{`{"version":2,"writers":[]}`, `{"version":1,"writers":[{"name":"x","pubkey":"00","scopes":["a.>"]}]}`,
		`{"version":1,"writers":[{"name":"x","pubkey":"` + audit.pubHex() + `","scopes":[">"]}]}`} {
		st, _ := json.Marshal(map[string]json.RawMessage{"daaisa_ledger": json.RawMessage(bad)})
		if _, err := NewInMemoryDAAISAApplication().InitChain(context.Background(),
			&types.RequestInitChain{ChainId: testChain, AppStateBytes: st}); err == nil {
			t.Errorf("InitChain accepted allowlist %s", bad)
		}
	}
}

func TestRestartKeepsStateAndAllowlist(t *testing.T) {
	db := dbm.NewMemDB()
	app := newTestApp(t, db)
	finalize(t, app, 1, audit.tx(testChain, "audit.site-a.a", "dmFs"))
	hash := app.dstate.AppHash
	app2 := NewDAAISAApplication(db) // a restart over the same database
	info, err := app2.Info(context.Background(), &types.RequestInfo{})
	if err != nil || info.LastBlockHeight != 1 || string(info.LastBlockAppHash) != string(hash) {
		t.Fatalf("Info after restart: %v %v", info, err)
	}
	if c := checkCode(t, app2, audit.tx(testChain, "audit.site-a.a", "ZXZpbA")); c != DAAISACodeKeyExists {
		t.Fatalf("overwrite after restart: code %d", c)
	}
	if c := checkCode(t, app2, audit.tx(testChain, "audit.site-a.b", "dmFs")); c != CodeTypeOK {
		t.Fatalf("allowlist lost on restart: code %d", c)
	}
}

func TestDAAISADuplicateEvidenceGivesOneUpdate(t *testing.T) {
	app := newTestApp(t, dbm.NewMemDB())
	pk := ed25519.GenPrivKey().PubKey()
	pbk, _ := cryptoenc.PubKeyToProto(pk)
	app.updateValidator(types.ValidatorUpdate{PubKey: pbk, Power: 10})
	val := types.Validator{Address: pk.Address(), Power: 10}
	mis := []types.Misbehavior{
		{Type: types.MisbehaviorType_DUPLICATE_VOTE, Validator: val, Height: 1},
		{Type: types.MisbehaviorType_DUPLICATE_VOTE, Validator: val, Height: 1},
	}
	res, err := app.FinalizeBlock(context.Background(), &types.RequestFinalizeBlock{Height: 2, Misbehavior: mis})
	if err != nil || len(res.ValidatorUpdates) != 1 {
		t.Fatalf("want 1 update, got %d (%v)", len(res.ValidatorUpdates), err)
	}
}

func TestDAAISAEvidenceForRemovedValidatorDoesNotPanic(t *testing.T) {
	app := newTestApp(t, dbm.NewMemDB())
	pk := ed25519.GenPrivKey().PubKey()
	pbk, _ := cryptoenc.PubKeyToProto(pk)
	app.updateValidator(types.ValidatorUpdate{PubKey: pbk, Power: 1})
	val := types.Validator{Address: pk.Address(), Power: 1}
	mis := []types.Misbehavior{{Type: types.MisbehaviorType_DUPLICATE_VOTE, Validator: val, Height: 1}}
	for h := int64(2); h <= 3; h++ {
		if _, err := app.FinalizeBlock(context.Background(), &types.RequestFinalizeBlock{Height: h, Misbehavior: mis}); err != nil {
			t.Fatal(err)
		}
		if _, err := app.Commit(context.Background(), &types.RequestCommit{}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAllowlistRefusesWholeKeyspaceAndUnboundScopes(t *testing.T) {
	pk := audit.pubHex()
	entry := func(site string, scopes ...string) []byte {
		b, _ := json.Marshal(DAAISAAllowlist{Version: 1, Writers: []DAAISAWriter{{Name: "w", Pubkey: pk, Site: site, Scopes: scopes}}})
		return b
	}
	for _, bad := range [][]byte{
		entry("", "*"), entry("", "*.*"), entry("", "*.>"), entry("", ">"), entry("", "{self}.>"),
		entry("", "a*"), entry("", "aud*"), entry("", "mo*.>"), entry("", "pol*"),
		entry("", "audit.>"), entry("", "audit.*.>"), entry("", "audit.{site}.>"), // {site} with no site
		entry("site-a", "audit.site-b.>"), entry("", "model.>"), entry("", "model.*.*"), entry("", "policy.>"),
		entry("", "policy.revoked.>"), entry("", "policy.revoked.*.*"), entry("", "a.b>"), entry("", "a.>.b"),
		entry("", "_w.x"), entry("", ""), entry("", "a..b"), entry("", "a.{bad}"), entry("bad.site", "e6.>"),
	} {
		if _, err := ParseDAAISAAllowlist(bad); err == nil {
			t.Errorf("allowlist accepted: %s", bad)
		}
	}
	for _, good := range [][]byte{
		entry("site-a", "audit.{site}.>"), entry("site-a", "audit.site-a.>"), entry("", "audit.{self}.>"),
		entry("", "model.{self}.*"), entry("", "model.{authority}.*"), entry("", "policy.{authority}.*", "policy.revoked.{authority}.*"),
		entry("", "e6.>", "bench.>"), entry("", "req12fed*"), entry("", "fl.*.*.site-a"), entry("site-a", "decoy.{site}.>"),
	} {
		if _, err := ParseDAAISAAllowlist(good); err != nil {
			t.Errorf("allowlist refused %s: %v", good, err)
		}
	}
	// trailing data after the allowlist object
	if _, err := ParseDAAISAAllowlist(append(entry("", "e6.>"), []byte(` {}`)...)); err == nil {
		t.Error("allowlist with trailing data accepted")
	}
}

func TestDuplicatePubkeyIsCaseInsensitive(t *testing.T) {
	al := DAAISAAllowlist{Version: 1, Writers: []DAAISAWriter{
		{Name: "a", Pubkey: audit.pubHex(), Scopes: []string{"e6.>"}},
		{Name: "b", Pubkey: strings.ToUpper(audit.pubHex()), Scopes: []string{"bench.>"}},
	}}
	b, _ := json.Marshal(al)
	if _, err := ParseDAAISAAllowlist(b); err == nil {
		t.Fatal("the same pubkey in two cases was accepted twice")
	}
}

func TestIdentityTokens(t *testing.T) {
	app := newTestApp(t, dbm.NewMemDB())
	reg := "policy." + authA.pubHex() + ".v1"
	rev := "policy.revoked." + authA.pubHex() + ".v1"
	// a co-signature by authority A opens A's keys to the policy writer, and only A's
	if c := checkCode(t, app, policy.cosigned(authA, testChain, reg, "dmFs")); c != CodeTypeOK {
		t.Fatalf("co-signed registration: code %d", c)
	}
	if c := checkCode(t, app, policy.cosigned(authB, testChain, reg, "dmFs")); c != DAAISACodeOutOfScope {
		t.Fatalf("B co-signing A's key: code %d", c)
	}
	if c := checkCode(t, app, policy.tx(testChain, rev, "dmFs")); c != DAAISACodeOutOfScope {
		t.Fatalf("revocation without co-signature: code %d", c)
	}
	// a co-signature names the writer: copied to another writer's envelope it fails
	var env map[string]string
	_ = json.Unmarshal(policy.cosigned(authA, testChain, rev, "dmFs"), &env)
	sig := stded25519.Sign(model.priv, SigningMessage(testChain, rev, "dmFs"))
	env["writer_pubkey"], env["sig"] = model.pubHex(), hex.EncodeToString(sig)
	moved, _ := json.Marshal(env)
	if c := checkCode(t, app, moved); c != DAAISACodeBadSignature {
		t.Fatalf("authority signature reused by another writer: code %d", c)
	}
	// a bad authority signature
	_ = json.Unmarshal(policy.cosigned(authA, testChain, rev, "dmFs"), &env)
	env["authority_sig"] = "00" + env["authority_sig"][2:]
	bad, _ := json.Marshal(env)
	if c := checkCode(t, app, bad); c != DAAISACodeBadSignature {
		t.Fatalf("bad authority signature: code %d", c)
	}
	// only one of the two authority fields
	_ = json.Unmarshal(policy.cosigned(authA, testChain, rev, "dmFs"), &env)
	delete(env, "authority_sig")
	half, _ := json.Marshal(env)
	if c := checkCode(t, app, half); c != CodeTypeInvalidTxFormat {
		t.Fatalf("authority_pubkey without authority_sig: code %d", c)
	}
	// committed: provenance names the authority
	finalize(t, app, 1, policy.cosigned(authA, testChain, reg, "dmFs"))
	p, _ := app.Query(context.Background(), &types.RequestQuery{Data: []byte("_w." + reg)})
	var prov map[string]any
	if err := json.Unmarshal(p.Value, &prov); err != nil || prov["authority_pubkey"] != authA.pubHex() ||
		prov["writer_pubkey"] != policy.pubHex() {
		t.Fatalf("provenance: %s", p.Value)
	}
	ap, _ := app.Query(context.Background(), &types.RequestQuery{Data: []byte("_w.audit.site-a.none")})
	if ap.Value != nil {
		t.Fatal("provenance for a missing key")
	}
	if !scopeMatchesFor("audit.{site}.>", "audit.site-a.x", scopeCtx{site: "site-a"}) ||
		scopeMatchesFor("audit.{site}.>", "audit.site-a.x", scopeCtx{}) ||
		!scopeMatchesFor("model.{self}.*", "model.ab.x", scopeCtx{self: "ab"}) ||
		scopeMatchesFor("model.{authority}.*", "model.ab.x", scopeCtx{self: "ab"}) {
		t.Fatal("token expansion")
	}
}

func TestEnvelopeMustBeCanonical(t *testing.T) {
	app := newTestApp(t, dbm.NewMemDB())
	good := audit.tx(testChain, "audit.site-a.canon", "dmFs")
	if c := checkCode(t, app, good); c != CodeTypeOK {
		t.Fatalf("canonical envelope: code %d", c)
	}
	var env map[string]string
	_ = json.Unmarshal(good, &env)
	reordered := []byte(fmt.Sprintf(`{"value":%q,"key":%q,"writer_pubkey":%q,"sig":%q}`,
		env["value"], env["key"], env["writer_pubkey"], env["sig"]))
	spaced := []byte(strings.Replace(string(good), `":"`, `": "`, 1))
	for name, tx := range map[string][]byte{
		"trailing object":  append(append([]byte{}, good...), []byte(`{"key":"audit.site-a.y"}`)...),
		"trailing space":   append(append([]byte{}, good...), ' '),
		"trailing newline": append(append([]byte{}, good...), '\n'),
		"leading space":    append([]byte(" "), good...),
		"reordered keys":   reordered,
		"inner whitespace": spaced,
		"escaped char":     []byte(strings.Replace(string(good), `"key"`, `"\u006bey"`, 1)),
	} {
		if c := checkCode(t, app, tx); c != CodeTypeInvalidTxFormat {
			t.Errorf("%s: code %d", name, c)
		}
		if accepted(t, app, tx) {
			t.Errorf("%s: ProcessProposal accepted it", name)
		}
	}
}

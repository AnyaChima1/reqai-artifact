package kvstore

// Ledger-path decisions (ADR 0019): the app's verdict equals the independent
// reference on every vector and is the same on every evaluation and every
// validator; a block with a wrong, missing or stray verdict is rejected; the
// decision namespace is closed to writers; a nondeterministic policy does
// not load.

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	dbm "github.com/cometbft/cometbft-db"

	"github.com/cometbft/cometbft/abci/types"
)

type decideVectors struct {
	Policy        string `json:"policy"`
	PolicyVersion string `json:"policy_version"`
	Cases         []struct {
		Action           string          `json:"action"`
		Criticality      string          `json:"criticality"`
		ThreatConfidence json.Number     `json:"threat_confidence"`
		Command          json.RawMessage `json:"command"`
		Verdict          string          `json:"verdict"`
		Tier             string          `json:"tier"`
	} `json:"cases"`
}

func loadVectors(t *testing.T) decideVectors {
	t.Helper()
	b, err := os.ReadFile("testdata/reqai_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v decideVectors
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

const decideSite = "site-a"
const decideManifest = "mh-1"

var signerA = newTestWriter("site-signer", 9)
var signerB = newTestWriter("site-b-signer", 10)

func init() {
	testSites["site-signer"] = "site-a"
	testSites["site-b-signer"] = "site-b"
}

func decideConfig(v decideVectors, actions []string) []byte {
	site := DAAISADecisionSite{ManifestHash: decideManifest, PolicyVersion: v.PolicyVersion, Policy: v.Policy,
		Actions: actions, Criticality: map[string]string{"n-normal": "normal", "n-high": "high",
			"n-life_safety": "life_safety", "n-undeclared-tier": "undeclared-tier"}}
	b, _ := json.Marshal(DAAISADecisions{Version: 1, Sites: map[string]DAAISADecisionSite{decideSite: site}})
	return b
}

var allDecideActions = []string{"isolate_node", "reintegrate_node", "set_regulator_tap", "change_protection_setting", "open_breaker"}

func newDecideApp(t *testing.T, v decideVectors, actions []string) *DAAISAApplication {
	t.Helper()
	app := NewDAAISAApplication(dbm.NewMemDB())
	st, _ := json.Marshal(map[string]json.RawMessage{
		"daaisa_ledger": allowlistJSON(map[*testWriter][]string{signerA: {"decide.{site}.>", "audit.{site}.>"},
			signerB: {"decide.{site}.>"}}),
		"daaisa_decisions": decideConfig(v, actions)})
	if _, err := app.InitChain(context.Background(), &types.RequestInitChain{ChainId: testChain, AppStateBytes: st}); err != nil {
		t.Fatal(err)
	}
	return app
}

func decideValue(v decideVectors, id, node, action, command, conf string) string {
	m := map[string]any{"action": action, "command": json.RawMessage(command), "decision_id": id,
		"manifest_hash": decideManifest, "node_id": node, "policy_version": v.PolicyVersion, "site": decideSite,
		"threat_confidence": json.Number(conf)}
	return string(jsonCanonical(m))
}

func decideTx(v decideVectors, id, node, action, command string) []byte {
	return signerA.tx(testChain, "decide."+decideSite+"."+id, decideValue(v, id, node, action, command, "0.5"))
}

const releaseAuto = `{"form":"release_auto","max_tap":1.1,"min_tap":0.9}`
const tapOutOfRange = `{"form":"set_tap","tap":1.2}`

func prepare(t *testing.T, app *DAAISAApplication, h int64, txs ...[]byte) [][]byte {
	t.Helper()
	res, err := app.PrepareProposal(context.Background(), &types.RequestPrepareProposal{Height: h, Txs: txs})
	if err != nil {
		t.Fatal(err)
	}
	return res.Txs
}

func stored(t *testing.T, app *DAAISAApplication, key string) []byte {
	t.Helper()
	res, err := app.Query(context.Background(), &types.RequestQuery{Data: []byte(key)})
	if err != nil {
		t.Fatal(err)
	}
	return res.Value
}

// C1: the verdict of the policy inside the app is the reference's on every
// vector, and repeated evaluations on separate app instances are identical.
func TestDecideMatchesReferenceAndIsDeterministic(t *testing.T) {
	v := loadVectors(t)
	a, b := newDecideApp(t, v, allDecideActions), newDecideApp(t, v, allDecideActions)
	if len(v.Cases) < 1000 {
		t.Fatalf("only %d vectors", len(v.Cases))
	}
	for i, c := range v.Cases {
		req := &daaisaDecideRequest{Action: c.Action, Command: c.Command, DecisionID: "d", ManifestHash: decideManifest,
			NodeID: "n-" + c.Criticality, PolicyVersion: v.PolicyVersion, Site: decideSite, ThreatConfidence: c.ThreatConfidence}
		verdict, tier := a.decide(req)
		if verdict != c.Verdict || tier != c.Tier {
			t.Fatalf("case %d %+v: app says %s/%s, reference %s/%s", i, c, verdict, tier, c.Verdict, c.Tier)
		}
		first := a.verdictTx(req, true)
		for r := 0; r < 3; r++ {
			if !bytes.Equal(first, a.verdictTx(req, true)) || !bytes.Equal(first, b.verdictTx(req, true)) {
				t.Fatalf("case %d: verdict differs between evaluations", i)
			}
		}
	}
}

func TestDecisionCommitsWithItsRequest(t *testing.T) {
	v := loadVectors(t)
	app := newDecideApp(t, v, []string{"reintegrate_node", "set_regulator_tap"})
	allow, deny := decideTx(v, "d1", "n-normal", "set_regulator_tap", releaseAuto), decideTx(v, "d2", "n-normal", "set_regulator_tap", tapOutOfRange)
	plain := signerA.tx(testChain, "audit.site-a.x", "v")
	block := prepare(t, app, 1, allow, plain, deny)
	if len(block) != 5 || !isVerdictTx(block[1]) || !isVerdictTx(block[4]) {
		t.Fatalf("proposal is %d txs", len(block))
	}
	if !accepted(t, app, block...) {
		t.Fatal("own proposal rejected")
	}
	res := finalize(t, app, 1, block...)
	for i, r := range res.TxResults {
		if r.Code != CodeTypeOK {
			t.Fatalf("tx %d code %d %s", i, r.Code, r.Log)
		}
	}
	var rec daaisaDecisionRecord
	for id, want := range map[string]string{"d1": "allow", "d2": "deny"} {
		if err := json.Unmarshal(stored(t, app, "decision.site-a."+id), &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Verdict != want || rec.DecisionID != id || rec.PolicyVersion != v.PolicyVersion || rec.NodeID != "n-normal" ||
			rec.Action != "set_regulator_tap" || rec.ManifestHash != decideManifest || rec.Placement != "ledger" {
			t.Fatalf("%s: record %+v", id, rec)
		}
	}
	if stored(t, app, "decide.site-a.d1") == nil {
		t.Fatal("request not stored")
	}
	// write-once: the same request again is refused, so is its verdict
	if c := checkCode(t, app, allow); c != DAAISACodeKeyExists {
		t.Fatalf("second request: code %d", c)
	}
	if accepted(t, app, block[0], block[1]) {
		t.Fatal("a committed decision was accepted again")
	}
}

// C3 at the app: a proposer's wrong verdict, a missing verdict and a stray
// verdict each get the block rejected; an honest node that is handed such a
// block anyway stores nothing for the request.
func TestWrongVerdictRejected(t *testing.T) {
	v := loadVectors(t)
	app := newDecideApp(t, v, []string{"reintegrate_node", "set_regulator_tap"})
	reqTx := decideTx(v, "d1", "n-normal", "set_regulator_tap", tapOutOfRange)
	block := prepare(t, app, 1, reqTx)
	right := block[1]
	wrong := []byte(strings.Replace(string(right), `"verdict":"deny"`, `"verdict":"allow"`, 1))
	if bytes.Equal(wrong, right) {
		t.Fatal("test did not change the verdict")
	}
	other := prepare(t, newDecideApp(t, v, []string{"set_regulator_tap"}), 1,
		decideTx(v, "d9", "n-normal", "set_regulator_tap", releaseAuto))[1]
	for name, txs := range map[string][][]byte{"wrong verdict": {reqTx, wrong}, "no verdict": {reqTx},
		"verdict first": {right, reqTx}, "stray verdict": {right}, "another request's verdict": {reqTx, other},
		"verdict twice": {reqTx, right, right}} {
		if accepted(t, app, txs...) {
			t.Fatalf("%s: block accepted", name)
		}
	}
	if !accepted(t, app, reqTx, right) {
		t.Fatal("correct block rejected")
	}
	res := finalize(t, app, 1, reqTx, wrong)
	if res.TxResults[0].Code != DAAISACodeVerdictMismatch || res.TxResults[1].Code != DAAISACodeVerdictMismatch {
		t.Fatalf("codes %d %d", res.TxResults[0].Code, res.TxResults[1].Code)
	}
	if stored(t, app, "decision.site-a.d1") != nil || stored(t, app, "decide.site-a.d1") != nil {
		t.Fatal("a wrong verdict left state behind")
	}
	// the correct verdict commits afterwards
	res = finalize(t, app, 2, reqTx, right)
	if res.TxResults[0].Code != CodeTypeOK || res.TxResults[1].Code != CodeTypeOK || stored(t, app, "decision.site-a.d1") == nil {
		t.Fatal("correct verdict did not commit")
	}
}

// C2: no writer reaches the decision namespace, a request is bound to the
// writer's site, and the request must name the validators' manifest hash,
// policy version, a ledger class and a declared asset.
func TestDecisionNamespaceAndRequestRules(t *testing.T) {
	v := loadVectors(t)
	app := newDecideApp(t, v, []string{"reintegrate_node", "set_regulator_tap"})
	ok := decideTx(v, "d1", "n-normal", "set_regulator_tap", releaseAuto)
	if c := checkCode(t, app, ok); c != CodeTypeOK {
		t.Fatalf("valid request: code %d", c)
	}
	verdict := prepare(t, app, 1, ok)[1]
	if c := checkCode(t, app, verdict); c != DAAISACodeReservedKey {
		t.Fatalf("verdict tx in CheckTx: code %d", c)
	}
	if c := checkCode(t, app, signerA.tx(testChain, "decision.site-a.d1", "x")); c != DAAISACodeReservedKey {
		t.Fatalf("write to the decision namespace: code %d", c)
	}
	sign := func(w *testWriter, key string, edit func(m map[string]any)) []byte {
		m := map[string]any{"action": "set_regulator_tap", "command": json.RawMessage(releaseAuto), "decision_id": "d2",
			"manifest_hash": decideManifest, "node_id": "n-normal", "policy_version": v.PolicyVersion, "site": decideSite,
			"threat_confidence": json.Number("0.5")}
		edit(m)
		return w.tx(testChain, key, string(jsonCanonical(m)))
	}
	key := "decide.site-a.d2"
	cases := map[string][]byte{
		"other manifest":   sign(signerA, key, func(m map[string]any) { m["manifest_hash"] = "mh-2" }),
		"other policy":     sign(signerA, key, func(m map[string]any) { m["policy_version"] = "00" }),
		"local class":      sign(signerA, key, func(m map[string]any) { m["action"] = "isolate_node" }),
		"undeclared asset": sign(signerA, key, func(m map[string]any) { m["node_id"] = "nobody" }),
		"id differs":       sign(signerA, key, func(m map[string]any) { m["decision_id"] = "d3" }),
		"extra field":      sign(signerA, key, func(m map[string]any) { m["criticality"] = "normal" }),
		"no command":       sign(signerA, key, func(m map[string]any) { delete(m, "command") }),
		"bad confidence":   sign(signerA, key, func(m map[string]any) { m["threat_confidence"] = "high" }),
		"deeper key":       sign(signerA, key+".x", func(m map[string]any) {}),
		"not canonical":    signerA.tx(testChain, key, " "+decideValue(v, "d2", "n-normal", "set_regulator_tap", releaseAuto, "0.5")),
	}
	for name, tx := range cases {
		if c := checkCode(t, app, tx); c != DAAISACodeDecideRefused {
			t.Fatalf("%s: code %d", name, c)
		}
	}
	// site B's signer cannot ask for site A (scope), nor under its own site
	// for a site with no configuration
	if c := checkCode(t, app, sign(signerB, key, func(m map[string]any) {})); c != DAAISACodeOutOfScope {
		t.Fatalf("other site's signer: code %d", c)
	}
	if c := checkCode(t, app, sign(signerB, "decide.site-b.d2", func(m map[string]any) { m["site"] = "site-b" })); c != DAAISACodeDecideRefused {
		t.Fatalf("unconfigured site: code %d", c)
	}
	for _, scope := range []string{"decision.>", "decision.{site}.>", "dec*", "decide.>", "decide.*.>", "decide.site-a.>", "decide.{self}.>"} {
		al, _ := json.Marshal(DAAISAAllowlist{Version: 1, Writers: []DAAISAWriter{{Name: "w", Pubkey: signerA.pubHex(), Site: "site-a", Scopes: []string{scope}}}})
		if _, err := ParseDAAISAAllowlist(al); err == nil {
			t.Fatalf("scope %q accepted", scope)
		}
	}
}

func TestNondeterministicPolicyDoesNotLoad(t *testing.T) {
	v := loadVectors(t)
	for _, line := range []string{"x := time.now_ns()", `x := http.send({"method": "get", "url": "http://127.0.0.1"})`,
		"x := rand.intn(\"a\", 2)", "x := opa.runtime()", "x := uuid.rfc4122(\"a\")"} {
		bad := v
		bad.Policy = v.Policy + "\n" + line + "\n"
		if _, _, err := ParseDAAISADecisions(decideConfig(bad, allDecideActions)); err == nil {
			t.Fatalf("policy with %q loaded", line)
		}
	}
	wrongVersion := v
	wrongVersion.PolicyVersion = "ff"
	if _, _, err := ParseDAAISADecisions(decideConfig(wrongVersion, allDecideActions)); err == nil {
		t.Fatal("declared version differing from the policy's own was accepted")
	}
	if _, _, err := ParseDAAISADecisions(decideConfig(v, allDecideActions)); err != nil {
		t.Fatal(err)
	}
}

func TestDecisionsSurviveRestartAndChangeTheAppHash(t *testing.T) {
	v := loadVectors(t)
	db := dbm.NewMemDB()
	app := NewDAAISAApplication(db)
	al := allowlistJSON(map[*testWriter][]string{signerA: {"decide.{site}.>"}})
	st, _ := json.Marshal(map[string]json.RawMessage{"daaisa_ledger": al, "daaisa_decisions": decideConfig(v, allDecideActions)})
	with, err := app.InitChain(context.Background(), &types.RequestInitChain{ChainId: testChain, AppStateBytes: st})
	if err != nil {
		t.Fatal(err)
	}
	plain := NewDAAISAApplication(dbm.NewMemDB())
	st2, _ := json.Marshal(map[string]json.RawMessage{"daaisa_ledger": al})
	without, err := plain.InitChain(context.Background(), &types.RequestInitChain{ChainId: testChain, AppStateBytes: st2})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(with.AppHash, without.AppHash) {
		t.Fatal("decisions are not part of the initial app hash")
	}
	tx := decideTx(v, "d1", "n-normal", "set_regulator_tap", releaseAuto)
	if c := checkCode(t, plain, tx); c != DAAISACodeDecideRefused {
		t.Fatalf("request on a chain without decisions: code %d", c)
	}
	again := NewDAAISAApplication(db)
	if c := checkCode(t, again, tx); c != CodeTypeOK {
		t.Fatalf("after restart: code %d", c)
	}
}

// A request whose block keeps failing is left out by the next proposer at
// that height and dropped from the mempool after DAAISADecideMaxFailures
// heights; other writes go on.
func TestContestedRequestDoesNotHoldTheLedger(t *testing.T) {
	v := loadVectors(t)
	app := newDecideApp(t, v, []string{"set_regulator_tap"})
	reqTx := decideTx(v, "d1", "n-normal", "set_regulator_tap", releaseAuto)
	plain := signerA.tx(testChain, "audit.site-a.x", "v")
	for h := int64(1); h <= DAAISADecideMaxFailures; h++ {
		if c := checkCode(t, app, reqTx); c != CodeTypeOK {
			t.Fatalf("height %d: code %d", h, c)
		}
		if got := prepare(t, app, h, reqTx); len(got) != 2 {
			t.Fatalf("height %d round 0: %d txs", h, len(got))
		}
		// that round failed: the next proposal at this height leaves the request out
		if got := prepare(t, app, h, reqTx, signerA.tx(testChain, "audit.site-a.h"+string(rune('0'+h)), "v")); len(got) != 1 {
			t.Fatalf("height %d round 1: %d txs", h, len(got))
		}
		finalize(t, app, h)
	}
	if c := checkCode(t, app, reqTx); c != DAAISACodeNoAgreement {
		t.Fatalf("after %d failures: code %d", DAAISADecideMaxFailures, c)
	}
	if got := prepare(t, app, 9, reqTx, plain); len(got) != 1 || !bytes.Equal(got[0], plain) {
		t.Fatalf("a dropped request was proposed again")
	}
}

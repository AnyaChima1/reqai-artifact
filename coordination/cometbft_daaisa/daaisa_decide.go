package kvstore

// Ledger-path decisions (ADR 0019, PLAN.md WS18). The ledger app evaluates
// the site's authority policy itself, so the verdict on a slow action class
// is reached by the validators' consensus and committed before anything
// executes.
//
// Two transactions, always adjacent in a block:
//   - the request: an ordinary signed write (ADR 0016) by the site's signer
//     to decide.<site>.<decision_id>; its value is the canonical JSON request
//     {action, command, decision_id, manifest_hash, node_id, policy_version,
//     site, threat_confidence};
//   - the verdict: "decision=" + the canonical JSON record the app computed.
//     No writer can submit it: CheckTx refuses it and the decision namespace
//     is reserved. The proposer adds it in PrepareProposal, directly after
//     the request.
// Every validator recomputes the verdict in ProcessProposal and rejects a
// block whose request has no verdict, a verdict that differs from its own
// (byte for byte), or a verdict with no request. FinalizeBlock recomputes it
// again and stores the record under the write-once key
// decision.<site>.<decision_id>.
//
// The policy is the site's Rego file, evaluated with the OPA Go library.
// Builtins that read the clock, the network, randomness or the host are
// removed from the compiler's capabilities, so a policy that uses one does
// not load and every validator computes the same verdict from the same
// request. The policy text, its version, the manifest hash, the asset tiers
// and the action classes decided here are fixed at InitChain (genesis
// app_state "daaisa_decisions", else the file named by
// DAAISA_LEDGER_DECISIONS); a request naming another manifest hash or policy
// version is refused. The validators take the asset's tier from their own
// table, never from the request.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
)

const (
	DAAISACodeDecideRefused   uint32 = 11
	DAAISACodeVerdictMismatch uint32 = 12
	DAAISACodeNoAgreement     uint32 = 13

	DAAISADecideNamespace   = "decide"
	DAAISADecisionNamespace = "decision"
	DAAISAVerdictPrefix     = "decision="
	DAAISADecisionsEnv      = "DAAISA_LEDGER_DECISIONS"
	DAAISADecideQuery       = "data.grid.governance"
	// a request whose block failed this many times is dropped from the
	// mempool (CheckTx), so one contested request cannot hold the ledger
	DAAISADecideMaxFailures = 3
)

var daaisaDecisionsKey = []byte("daaisa:decisions")

// builtins a ledger policy may not use: their result depends on the clock,
// the network, randomness or the host
var daaisaDeniedBuiltinPrefixes = []string{"http.", "net.", "time.", "rand.", "uuid.", "opa.", "io.jwt.",
	"providers.", "crypto.x509.", "rego.metadata."}
var daaisaDeniedBuiltins = map[string]bool{"trace": true, "print": true}

// Fault hooks. Both are nil in the ledger binary; the separate test build
// (coordination/cometbft_byzantine/daaisa_decide_faults.go, build tag
// daaisa_faults) sets them from an environment variable for E16.
var (
	// replaces this validator's opinion in PrepareProposal and ProcessProposal
	daaisaOpinionHook func(verdict, tier string) (string, string)
	// called with the number of requests in a block being built ("prepare")
	// or judged ("process"); true leaves them out or rejects the block
	daaisaBlockHook func(phase string, requests int) bool
)

type DAAISADecisionSite struct {
	ManifestHash  string            `json:"manifest_hash"`
	PolicyVersion string            `json:"policy_version"`
	Policy        string            `json:"policy"`
	Actions       []string          `json:"actions"`
	Criticality   map[string]string `json:"criticality"`
}

type DAAISADecisions struct {
	Version int                           `json:"version"`
	Sites   map[string]DAAISADecisionSite `json:"sites"`
}

type daaisaDecideRequest struct {
	Action           string          `json:"action"`
	Command          json.RawMessage `json:"command"`
	DecisionID       string          `json:"decision_id"`
	ManifestHash     string          `json:"manifest_hash"`
	NodeID           string          `json:"node_id"`
	PolicyVersion    string          `json:"policy_version"`
	Site             string          `json:"site"`
	ThreatConfidence json.Number     `json:"threat_confidence"`
}

// daaisaDecisionRecord: field order is the stored encoding.
type daaisaDecisionRecord struct {
	Action        string          `json:"action"`
	Command       json.RawMessage `json:"command"`
	DecisionID    string          `json:"decision_id"`
	ManifestHash  string          `json:"manifest_hash"`
	NodeID        string          `json:"node_id"`
	Placement     string          `json:"placement"`
	PolicyVersion string          `json:"policy_version"`
	Site          string          `json:"site"`
	Tier          string          `json:"tier"`
	Verdict       string          `json:"verdict"`
}

type daaisaDecider struct {
	cfg      DAAISADecisions
	prepared map[string]rego.PreparedEvalQuery
	// local bookkeeping, never part of the state or of a verdict
	proposalsAt   int64 // height of the proposals counted below
	proposalsSeen int
	proposedKeys  map[string]bool
	failed        map[string]int
}

func daaisaCapabilities() *ast.Capabilities {
	caps := ast.CapabilitiesForThisVersion()
	kept := caps.Builtins[:0:0]
	for _, b := range caps.Builtins {
		if b.Nondeterministic || daaisaDeniedBuiltins[b.Name] {
			continue
		}
		denied := false
		for _, p := range daaisaDeniedBuiltinPrefixes {
			if strings.HasPrefix(b.Name, p) {
				denied = true
				break
			}
		}
		if !denied {
			kept = append(kept, b)
		}
	}
	caps.Builtins = kept
	caps.AllowNet = []string{}
	return caps
}

func jsonCanonical(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// ParseDAAISADecisions checks the configuration and compiles each site's
// policy; the policy's own policy_version must be the declared one.
func ParseDAAISADecisions(b []byte) (DAAISADecisions, map[string]rego.PreparedEvalQuery, error) {
	var cfg DAAISADecisions
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, nil, fmt.Errorf("decisions JSON: %w", err)
	}
	if cfg.Version != 1 {
		return cfg, nil, fmt.Errorf("decisions version %d, want 1", cfg.Version)
	}
	prepared := map[string]rego.PreparedEvalQuery{}
	for name, site := range cfg.Sites {
		if !daaisaSiteRe.MatchString(name) {
			return cfg, nil, fmt.Errorf("decision site %q must match [A-Za-z0-9][A-Za-z0-9_-]{0,63}", name)
		}
		if site.ManifestHash == "" || site.PolicyVersion == "" || len(site.Actions) == 0 {
			return cfg, nil, fmt.Errorf("decision site %q needs manifest_hash, policy_version and actions", name)
		}
		pq, err := rego.New(rego.Query(DAAISADecideQuery), rego.Module("policy.rego", site.Policy),
			rego.SetRegoVersion(ast.RegoV1), rego.Capabilities(daaisaCapabilities()),
			rego.StrictBuiltinErrors(true)).PrepareForEval(context.Background())
		if err != nil {
			return cfg, nil, fmt.Errorf("decision site %q: policy does not load: %w", name, err)
		}
		doc, err := daaisaEval(pq, map[string]any{})
		if err != nil {
			return cfg, nil, fmt.Errorf("decision site %q: %w", name, err)
		}
		if v, _ := doc["policy_version"].(string); v != site.PolicyVersion {
			return cfg, nil, fmt.Errorf("decision site %q: the policy states version %q, declared %q", name, v, site.PolicyVersion)
		}
		prepared[name] = pq
	}
	return cfg, prepared, nil
}

func daaisaEval(pq rego.PreparedEvalQuery, input map[string]any) (map[string]any, error) {
	rs, err := pq.Eval(context.Background(), rego.EvalInput(input))
	if err != nil {
		return nil, fmt.Errorf("policy evaluation: %w", err)
	}
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		return nil, fmt.Errorf("policy evaluation: no decision document")
	}
	doc, ok := rs[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("policy evaluation: decision document is not an object")
	}
	return doc, nil
}

func decisionsFromGenesis(appState []byte) ([]byte, string, error) {
	if len(bytes.TrimSpace(appState)) > 0 {
		var st map[string]json.RawMessage
		if err := json.Unmarshal(appState, &st); err != nil {
			return nil, "", fmt.Errorf("genesis app_state is not a JSON object: %w", err)
		}
		if raw, ok := st["daaisa_decisions"]; ok {
			return raw, "genesis app_state", nil
		}
	}
	if path := os.Getenv(DAAISADecisionsEnv); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, "", fmt.Errorf("%s=%s: %w", DAAISADecisionsEnv, path, err)
		}
		return b, "file " + path, nil
	}
	return nil, "none (every decision request refused)", nil
}

func (app *DAAISAApplication) setDecisions(raw []byte) error {
	app.decider = &daaisaDecider{prepared: map[string]rego.PreparedEvalQuery{}, proposedKeys: map[string]bool{},
		failed: map[string]int{}}
	if len(raw) == 0 {
		return nil
	}
	cfg, prepared, err := ParseDAAISADecisions(raw)
	if err != nil {
		return err
	}
	app.decider.cfg, app.decider.prepared = cfg, prepared
	return nil
}

func isDecideKey(key string) bool { return strings.HasPrefix(key, DAAISADecideNamespace+".") }

// parseDecide applies the request rules to a write under decide.<site>.<id>
// that already passed the envelope, signature and scope checks.
func (app *DAAISAApplication) parseDecide(env *daaisaEnvelope, w *DAAISAWriter) (*daaisaDecideRequest, string) {
	segs := strings.Split(env.Key, ".")
	if len(segs) != 3 {
		return nil, "a decision request key is decide.<site>.<decision_id>"
	}
	var generic any
	gd := json.NewDecoder(strings.NewReader(env.Value))
	gd.UseNumber()
	if err := gd.Decode(&generic); err != nil || gd.More() || !bytes.Equal(jsonCanonical(generic), []byte(env.Value)) {
		return nil, "request not in canonical JSON"
	}
	var req daaisaDecideRequest
	rd := json.NewDecoder(strings.NewReader(env.Value))
	rd.DisallowUnknownFields()
	rd.UseNumber()
	if err := rd.Decode(&req); err != nil {
		return nil, "not a decision request"
	}
	site, ok := app.decider.cfg.Sites[req.Site]
	if !ok {
		return nil, "no decisions configured for this site"
	}
	if w.Site != req.Site || segs[1] != req.Site || segs[2] != req.DecisionID {
		return nil, "request site and decision id must be the key's, and the writer's site"
	}
	if req.ManifestHash != site.ManifestHash {
		return nil, "manifest hash differs from the validators'"
	}
	if req.PolicyVersion != site.PolicyVersion {
		return nil, "policy version differs from the validators'"
	}
	known := false
	for _, a := range site.Actions {
		known = known || a == req.Action
	}
	if !known {
		return nil, "action class is not decided on the ledger"
	}
	if _, ok := site.Criticality[req.NodeID]; !ok {
		return nil, "asset has no declared tier"
	}
	if f, err := req.ThreatConfidence.Float64(); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, "threat_confidence is not a finite number"
	}
	if len(req.Command) == 0 {
		return nil, "request needs a command field (null for classes without one)"
	}
	return &req, ""
}

// decide is the honest verdict: prohibit wins over allow, allow over
// escalate, anything else is denied (agents/core/reqai.py opa_verdict).
func (app *DAAISAApplication) decide(req *daaisaDecideRequest) (string, string) {
	site := app.decider.cfg.Sites[req.Site]
	input := map[string]any{"action": req.Action, "threat_confidence": req.ThreatConfidence,
		"affected_node": map[string]any{"criticality": site.Criticality[req.NodeID]}, "recent_repeat": false}
	if !bytes.Equal(req.Command, []byte("null")) {
		var cmd any
		cd := json.NewDecoder(bytes.NewReader(req.Command))
		cd.UseNumber()
		if err := cd.Decode(&cmd); err == nil {
			input["command"] = cmd
		}
	}
	doc, err := daaisaEval(app.decider.prepared[req.Site], input)
	if err != nil {
		return "deny", "prohibited"
	}
	truthy := func(k string) bool { b, _ := doc[k].(bool); return b }
	tier, _ := doc["tier"].(string)
	switch {
	case truthy("prohibit"):
		return "deny", "prohibited"
	case truthy("allow"):
		return "allow", tier
	case truthy("escalate"):
		return "escalate", tier
	}
	return "deny", "prohibited"
}

func decisionKey(req *daaisaDecideRequest) string {
	return DAAISADecisionNamespace + "." + req.Site + "." + req.DecisionID
}

func verdictRecord(req *daaisaDecideRequest, verdict, tier string) []byte {
	b, _ := json.Marshal(daaisaDecisionRecord{Action: req.Action, Command: req.Command, DecisionID: req.DecisionID,
		ManifestHash: req.ManifestHash, NodeID: req.NodeID, Placement: "ledger", PolicyVersion: req.PolicyVersion,
		Site: req.Site, Tier: tier, Verdict: verdict})
	return b
}

// verdictTx: the transaction a proposer adds after a request. honest=false
// passes this validator's opinion through the fault hook (test build only).
func (app *DAAISAApplication) verdictTx(req *daaisaDecideRequest, honest bool) []byte {
	verdict, tier := app.decide(req)
	if !honest && daaisaOpinionHook != nil {
		verdict, tier = daaisaOpinionHook(verdict, tier)
	}
	return append([]byte(DAAISAVerdictPrefix), verdictRecord(req, verdict, tier)...)
}

func isVerdictTx(tx []byte) bool { return bytes.HasPrefix(tx, []byte(DAAISAVerdictPrefix)) }

// noteProposal counts the proposals seen at a height and the requests they
// carried; noteFinalized turns a request that was proposed but not
// committed at that height into one failure.
func (d *daaisaDecider) noteProposal(height int64, keys []string) {
	if height != d.proposalsAt {
		d.proposalsAt, d.proposalsSeen = height, 0
	}
	d.proposalsSeen++
	for _, k := range keys {
		d.proposedKeys[k] = true
	}
}

func (d *daaisaDecider) noteFinalized(committed map[string]bool) {
	keys := make([]string, 0, len(d.proposedKeys))
	for k := range d.proposedKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if committed[k] {
			delete(d.failed, k)
		} else {
			d.failed[k]++
		}
	}
	d.proposedKeys = map[string]bool{}
	if len(d.failed) > 4096 {
		d.failed = map[string]int{}
	}
}

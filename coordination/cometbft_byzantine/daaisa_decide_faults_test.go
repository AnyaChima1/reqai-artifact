//go:build daaisa_faults

package kvstore

// The fault build with no mode set is the ledger app (hooks unset); with a
// mode set, the faulty validator proposes or accepts only its own opinion
// and an honest validator rejects its proposal.

import (
	"os"
	"strings"
	"testing"
)

func TestVerdictFaultModes(t *testing.T) {
	if os.Getenv(verdictFaultEnv) != "" {
		t.Skip("run without " + verdictFaultEnv)
	}
	if daaisaOpinionHook != nil || daaisaBlockHook != nil {
		t.Fatal("hooks set without a fault mode")
	}
	v := loadVectors(t)
	honest := newDecideApp(t, v, []string{"set_regulator_tap"})
	faulty := newDecideApp(t, v, []string{"set_regulator_tap"})
	denyReq := decideTx(v, "d1", "n-normal", "set_regulator_tap", tapOutOfRange)
	allowReq := decideTx(v, "d2", "n-normal", "set_regulator_tap", releaseAuto)
	good := prepare(t, honest, 1, denyReq)

	daaisaOpinionHook = func(string, string) (string, string) { return "allow", "autonomous" }
	bad := prepare(t, faulty, 1, denyReq)
	agreed := prepare(t, faulty, 2, allowReq)
	faultyAcceptsGood := accepted(t, faulty, good...)
	daaisaOpinionHook = nil
	if !strings.Contains(string(bad[1]), `"verdict":"allow"`) {
		t.Fatalf("faulty proposal: %s", bad[1])
	}
	if accepted(t, honest, bad...) {
		t.Fatal("honest validator accepted a wrong verdict")
	}
	if faultyAcceptsGood {
		t.Fatal("wrong_allow validator accepted the correct deny")
	}
	if !accepted(t, honest, agreed...) {
		t.Fatal("a request the policy allows was rejected when proposed by the wrong_allow validator")
	}

	daaisaBlockHook = func(string, int) bool { return true }
	silent := prepare(t, faulty, 3, denyReq)
	silentAccepts := accepted(t, faulty, good...)
	daaisaBlockHook = nil
	if len(silent) != 0 || silentAccepts {
		t.Fatalf("silent validator proposed %d txs, accepted=%v", len(silent), silentAccepts)
	}
}

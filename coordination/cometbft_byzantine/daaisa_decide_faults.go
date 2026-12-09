//go:build daaisa_faults

package kvstore

// Verdict-layer fault modes for E16 (PLAN.md WS18, ADR 0019). This file is
// compiled only into the separate test binary
// (coordination/cometbft_daaisa/build.sh faults, build tag daaisa_faults);
// the ledger binary has no fault code. As with the consensus fault modes in
// byzantine_modes.go, a mode is selected by an environment variable and a
// node without it behaves as upstream.
//
// A faulty validator keeps its keys, stays connected and follows the
// protocol. Only its opinion about decision requests changes, in the two
// places where a validator states one: the verdict it proposes
// (PrepareProposal) and the verdict it accepts (ProcessProposal). It
// executes committed blocks as an honest node does, so it stays in the
// validator set for a whole run.
//
// DAAISA_VERDICT_FAULT:
//
//	none         honest (default)
//	wrong_allow  every request is allowed
//	wrong_deny   every request is denied
//	silent       proposes no decision and rejects every block that has one
//	slow         honest, after DAAISA_VERDICT_FAULT_SLOW_MS (default 2000)

import (
	"os"
	"strconv"
	"time"
)

const (
	verdictFaultEnv     = "DAAISA_VERDICT_FAULT"
	verdictFaultSlowEnv = "DAAISA_VERDICT_FAULT_SLOW_MS"
)

func init() {
	mode := os.Getenv(verdictFaultEnv)
	switch mode {
	case "", "none":
		return
	case "wrong_allow":
		daaisaOpinionHook = func(string, string) (string, string) { return "allow", "autonomous" }
	case "wrong_deny":
		daaisaOpinionHook = func(string, string) (string, string) { return "deny", "prohibited" }
	case "silent":
		daaisaBlockHook = func(string, int) bool { return true }
	case "slow":
		ms := 2000
		if v, err := strconv.Atoi(os.Getenv(verdictFaultSlowEnv)); err == nil && v >= 0 {
			ms = v
		}
		daaisaBlockHook = func(string, int) bool {
			time.Sleep(time.Duration(ms) * time.Millisecond)
			return false
		}
	default:
		panic("unknown " + verdictFaultEnv + "=" + mode)
	}
}

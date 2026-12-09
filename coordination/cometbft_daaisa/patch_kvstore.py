"""Deduplicate the kvstore app's equivocation punishment by validator address
(ADR 0015). Fails loudly if the upstream code no longer matches."""
import sys

path = sys.argv[1]
src = open(path).read()
old = """	for _, ev := range req.Misbehavior {
		if ev.Type == types.MisbehaviorType_DUPLICATE_VOTE {
			addr := string(ev.Validator.Address)
			if pubKey, ok := app.valAddrToPubKeyMap[addr]; ok {"""
new = """	punished := make(map[string]bool) // DAAISA ADR 0015: one update per validator per block
	for _, ev := range req.Misbehavior {
		if ev.Type == types.MisbehaviorType_DUPLICATE_VOTE {
			addr := string(ev.Validator.Address)
			if punished[addr] {
				continue
			}
			punished[addr] = true
			if pubKey, ok := app.valAddrToPubKeyMap[addr]; ok {"""
if src.count(old) != 1:
    sys.exit("kvstore.go does not match the expected v0.38.12 punishment loop; patch not applied")
src = src.replace(old, new)
# Second fix (ADR 0015): evidence for a validator the app already removed
# (power 1 punished to 0 in an earlier block) panicked every node. Skip it.
old2 = """			} else {
				panic(fmt.Errorf("wanted to punish val %q but can't find it", addr))
			}"""
new2 = """			} else {
				app.logger.Info("Evidence for a validator no longer in the set; already punished", "val", addr)
			}"""
if src.count(old2) != 1:
    sys.exit("kvstore.go does not match the expected v0.38.12 missing-validator panic; patch not applied")
open(path, "w").write(src.replace(old2, new2))
print("patched", path)

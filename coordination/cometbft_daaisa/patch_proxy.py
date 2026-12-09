"""Register the DAAISA ledger app (ADR 0016) as --proxy_app=daaisa
(persistent, under the node's data dir) and daaisa_memory (in memory, tests
only) in CometBFT v0.38.12's proxy client creator. Fails loudly if the
upstream code no longer matches."""
import sys

path = sys.argv[1]
src = open(path).read()
old = """	switch addr {
	case "kvstore":
		return NewLocalClientCreator(kvstore.NewInMemoryApplication())"""
new = """	switch addr {
	case "daaisa": // DAAISA ledger app, ADR 0016
		app := kvstore.NewPersistentDAAISAApplication(dbDir)
		app.SetLogger(log.NewTMLogger(log.NewSyncWriter(os.Stdout)).With("module", "daaisa"))
		return NewLocalClientCreator(app)
	case "daaisa_memory":
		return NewLocalClientCreator(kvstore.NewInMemoryDAAISAApplication())
	case "kvstore":
		return NewLocalClientCreator(kvstore.NewInMemoryApplication())"""
if src.count(old) != 1:
    sys.exit("proxy/client.go does not match the expected v0.38.12 DefaultClientCreator; patch not applied")
src = src.replace(old, new)
old_imp = 'import (\n\t"fmt"\n'
if src.count(old_imp) != 1:
    sys.exit("proxy/client.go imports differ from v0.38.12; patch not applied")
src = src.replace(old_imp, 'import (\n\t"fmt"\n\t"os"\n\n\t"github.com/cometbft/cometbft/libs/log"\n', 1)
open(path, "w").write(src)
print("patched", path)

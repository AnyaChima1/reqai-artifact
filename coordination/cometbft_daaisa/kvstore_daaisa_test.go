package kvstore

// DAAISA ADR 0015: two DUPLICATE_VOTE items for one validator in one block
// must produce one validator update, or CometBFT rejects the update list and
// every node halts.

import (
	"context"
	"testing"

	"github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cryptoenc "github.com/cometbft/cometbft/crypto/encoding"
)

func TestDuplicateEvidenceForOneValidatorGivesOneUpdate(t *testing.T) {
	app := NewInMemoryApplication()
	pk := ed25519.GenPrivKey().PubKey()
	pbk, err := cryptoenc.PubKeyToProto(pk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.InitChain(context.Background(), &types.RequestInitChain{
		Validators: []types.ValidatorUpdate{{PubKey: pbk, Power: 10}},
	}); err != nil {
		t.Fatal(err)
	}
	val := types.Validator{Address: pk.Address(), Power: 10}
	mis := []types.Misbehavior{
		{Type: types.MisbehaviorType_DUPLICATE_VOTE, Validator: val, Height: 1},
		{Type: types.MisbehaviorType_DUPLICATE_VOTE, Validator: val, Height: 1},
	}
	res, err := app.FinalizeBlock(context.Background(), &types.RequestFinalizeBlock{Height: 2, Misbehavior: mis})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ValidatorUpdates) != 1 {
		t.Fatalf("want 1 validator update for one equivocating validator, got %d", len(res.ValidatorUpdates))
	}
}

// DAAISA ADR 0015: evidence in a later block for a validator already
// punished out of the set (power 1 -> 0) must not panic.
func TestEvidenceForRemovedValidatorDoesNotPanic(t *testing.T) {
	app := NewInMemoryApplication()
	pk := ed25519.GenPrivKey().PubKey()
	pbk, err := cryptoenc.PubKeyToProto(pk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.InitChain(context.Background(), &types.RequestInitChain{
		Validators: []types.ValidatorUpdate{{PubKey: pbk, Power: 1}},
	}); err != nil {
		t.Fatal(err)
	}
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

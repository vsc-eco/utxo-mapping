package current_test

import (
	"bytes"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
	"time"

	"btc-mapping-contract/contract/constants"
	"btc-mapping-contract/contract/mapping"
	"vsc-node/lib/test_utils"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/stretchr/testify/require"
)

// THEFT-CLEAR-REARM-1 (THE NOTES 18al, BTC side): a rogue spend of a registered vault
// coin stays SPV-provable for good and its coin stays registered, so with the flag as the
// only state the owner's clearTheftHalt was undone by the next report of the SAME tx.
// From the fix the clear acknowledges the reported txids: the same tx no longer trips, a
// different rogue tx still does.
func TestTheftClear_BTCSameTxDoesNotReArm(t *testing.T) {
	ct, contractId, _ := setupConfirmSpendContract(t)
	const owner = "hive:milo-hpr"
	report := func(outValue int64, height uint32) test_utils.ContractTestCallResult {
		prev, err := chainhash.NewHashFromStr(strings.Repeat("a", 64))
		require.NoError(t, err)
		rogue := wire.NewMsgTx(wire.TxVersion)
		rogue.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: *prev, Index: 0}, Sequence: 0xffffffff})
		rogue.AddTxOut(&wire.TxOut{Value: outValue, PkScript: []byte{0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}})
		header := buildRegtestHeader(chainhash.Hash{}, rogue.TxHash(), time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))
		ct.StateSet(contractId, constants.BlockPrefix+strconv.FormatUint(uint64(height), 10), serializeHeaderRaw(t, header))
		var bare bytes.Buffer
		require.NoError(t, rogue.SerializeNoWitness(&bare))
		return callTxData(t, ct, contractId, "hive:anyone", "reportUnauthorizedSpend", &mapping.VerificationRequest{
			BlockHeight: height, RawTxB64: base64.StdEncoding.EncodeToString(bare.Bytes()), MerkleProofHex: "", TxIndex: 0,
		}, nil)
	}
	halted := func() bool { return ct.StateGet(contractId, constants.BtcTheftHaltKey) != "" }

	r := report(4_000, 102)
	require.True(t, r.Success, "%s: %s", r.Err, r.ErrMsg)
	require.True(t, halted(), "the rogue spend trips the halt")

	cl := callKeyAction(t, ct, contractId, owner, "clearTheftHalt", []byte(""))
	require.True(t, cl.Success, "%s: %s", cl.Err, cl.ErrMsg)
	require.False(t, halted(), "the owner cleared it")

	// The same rogue tx, proven again (a later header): must not re-arm.
	r = report(4_000, 103)
	require.True(t, r.Success, "%s: %s", r.Err, r.ErrMsg)
	require.False(t, halted(), "the acknowledged theft re-armed the halt after the owner cleared it")

	// A different rogue tx (another txid) is new evidence: it trips.
	r = report(3_000, 104)
	require.True(t, r.Success, "%s: %s", r.Err, r.ErrMsg)
	require.True(t, halted(), "a new rogue spend after the clear did not trip")
}

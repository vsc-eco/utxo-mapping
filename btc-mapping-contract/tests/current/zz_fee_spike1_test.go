package current_test

import (
	"encoding/binary"
	"strings"
	"testing"

	"btc-mapping-contract/contract/constants"
	"btc-mapping-contract/contract/mapping"

	"github.com/stretchr/testify/require"

	"vsc-node/lib/test_utils"
)

// BTC-FEE-SPIKE-1 on the built contract: addBlocks stores the median of the last
// three reported rates, and that is the rate a withdrawal pays.

// feeWindow is the stored window of reported rates, oldest first.
func feeWindow(ct *test_utils.ContractTest, id string) []int64 {
	raw := []byte(ct.StateGet(id, constants.FeeRateWindowKey))
	var out []int64
	for i := 0; i+8 <= len(raw); i += 8 {
		out = append(out, int64(binary.BigEndian.Uint64(raw[i:])))
	}
	return out
}

// seedChainOnly puts the chain back to the block addBlocksWithFee's two headers
// extend, so another report can follow; the fee state stays.
func seedChainOnly(t *testing.T, ct *test_utils.ContractTest, id string) {
	t.Helper()
	ct.StateSet(id, constants.LastHeightKey, lastBlockHeight)
	ct.StateSet(id, constants.BlockPrefix+lastBlockHeight, decodeHex(t, lastBlockHeader))
}

func TestFeeSpike1_OneOddBlockNeverSetsTheRate(t *testing.T) {
	ct := test_utils.NewContractTest()
	t.Cleanup(func() { ct.DataLayer.Stop() })
	const id = "feespike_contract"
	ct.RegisterContract(id, testOwner, ContractWasm)
	seedForAddBlocks(t, &ct, id)
	// The stored supply as mainnet has it: no window yet, other fields set.
	ct.StateSet(id, constants.SupplyKey, string(mapping.MarshalSupply(&mapping.SystemSupply{ActiveSupply: 7, UserSupply: 6, FeeSupply: 5, BaseFeeRate: 2})))
	require.Empty(t, ct.StateGet(id, constants.FeeRateWindowKey))

	for i, step := range []struct {
		report string
		want   int64
	}{{"2", 2}, {"130", 2}, {"5", 5}, {"5", 5}, {"500000", 5}, {"-1", 5}, {"40", 40}, {"41", 40}} {
		seedChainOnly(t, &ct, id)
		r := addBlocksWithFee(t, &ct, id, step.report)
		require.True(t, r.Success, "report %d: %s %s", i, r.Err, r.ErrMsg)
		require.Equal(t, step.want, readBaseFeeRate(t, &ct, id), "stored rate after report %d (%s)", i, step.report)
		require.True(t, strings.Contains(r.Ret, "(oracle: "+step.report+")"), "the reported rate is in the answer: %q", r.Ret)
	}
	s, err := mapping.UnmarshalSupply([]byte(ct.StateGet(id, constants.SupplyKey)))
	require.NoError(t, err)
	require.Equal(t, [3]int64{7, 6, 5}, [3]int64{s.ActiveSupply, s.UserSupply, s.FeeSupply}, "the other supply fields")
}

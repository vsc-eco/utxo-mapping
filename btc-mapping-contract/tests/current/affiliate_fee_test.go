package current_test

// AFFILIATE-HBD-1 (owner 12-18): a deposit swap carries the interface's fee
// (beneficiary, ref_bps), hashed into the deposit address with the rest of the
// instruction, so only the depositor sets it. One the router would refuse (not
// a number, above its 1,000 bps cap, no Magi beneficiary) is held at the map
// like any other instruction the contract cannot carry out; a good one does
// not stop the swap. Needs the regtest dev.wasm (`make test`).

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"btc-mapping-contract/contract/constants"
	"btc-mapping-contract/tests/mocks"
)

func TestAffiliateFee_AFeeTheRouterWouldRefuseIsHeld(t *testing.T) {
	cases := []struct{ name, fee, reason string }{
		{"not a number", "&beneficiary=hive:altera.app&ref_bps=abc", "ref_bps is not a number"},
		{"negative", "&beneficiary=hive:altera.app&ref_bps=-1", "ref_bps is not a number"},
		{"above the cap", "&beneficiary=hive:altera.app&ref_bps=1001", "ref_bps is above 1000"},
		{"no beneficiary", "&ref_bps=25", "beneficiary is not a magi address"},
		{"bad beneficiary", "&beneficiary=nobody&ref_bps=25", "beneficiary is not a magi address"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newRfEnv(t, mocks.MockRouterWasm)
			r, op := e.mapDeposit(swapInstr(rfSender) + tc.fee)
			require.True(t, r.Success, "a bad fee must not revert the map: %s %s", r.Err, r.ErrMsg)
			assert.Equal(t, rfAmount, e.bal(constants.RefundHoldAccount))
			assert.True(t, hasLog(r, "swaphold|a="+strconv.FormatInt(rfAmount, 10)+"|r="+tc.reason+"|o="+op), "hold log")
			e.assertNothingToRecipientOrContract()
		})
	}
}

func TestAffiliateFee_AGoodFeeDoesNotStopTheSwap(t *testing.T) {
	for _, fee := range []string{"&beneficiary=hive:altera.app&ref_bps=25", "&beneficiary=hive:altera.app&ref_bps=1000",
		"&beneficiary=hive:altera.app&ref_bps=0", "&beneficiary=hive:altera.app", ""} {
		t.Run("fee"+fee, func(t *testing.T) {
			e := newRfEnv(t, mocks.MockRouterWasm) // router returns amount_out 0: the swap was attempted
			r, op := e.mapDeposit(swapInstr(rfSender) + fee)
			require.True(t, r.Success, "%s %s", r.Err, r.ErrMsg)
			assert.True(t, hasLog(r, "swaphold|a="+strconv.FormatInt(rfAmount, 10)+"|r=zero amount out|o="+op),
				"the router was called (the mock's zero output), not held for the fee")
		})
	}
}

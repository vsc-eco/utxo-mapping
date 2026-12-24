package current_test

// A swap paid with Bitcoin and paid out on Ethereum carries the depositor's
// limit on what that payout pays for gas (max_fee), hashed into the deposit
// address with the rest. One the router would refuse is held at the map, so the
// swap never runs without the limit that was asked for. Needs dev.wasm.

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"btc-mapping-contract/contract/constants"
	"btc-mapping-contract/tests/mocks"
)

func TestMaxFeeInstruction_AnUnreadableLimitIsHeld(t *testing.T) {
	for _, bad := range []string{"", "0", "-1", "abc", "1.5", "9223372036854775808"} {
		t.Run("max_fee="+bad, func(t *testing.T) {
			e := newRfEnv(t, mocks.MockRouterWasm)
			r, op := e.mapDeposit(swapInstr(rfSender) + "&max_fee=" + bad)
			require.True(t, r.Success, "a bad limit must not revert the map: %s %s", r.Err, r.ErrMsg)
			assert.Equal(t, rfAmount, e.bal(constants.RefundHoldAccount))
			assert.True(t, hasLog(r, "swaphold|a="+strconv.FormatInt(rfAmount, 10)+"|r=max_fee is not a positive amount|o="+op), "hold log")
			e.assertNothingToRecipientOrContract()
		})
	}
}

func TestMaxFeeInstruction_AGoodLimitDoesNotStopTheSwap(t *testing.T) {
	e := newRfEnv(t, mocks.MockRouterWasm) // router returns amount_out 0: the swap was attempted
	r, op := e.mapDeposit(swapInstr(rfSender) + "&max_fee=300000000000000")
	require.True(t, r.Success, "%s %s", r.Err, r.ErrMsg)
	assert.True(t, hasLog(r, "swaphold|a="+strconv.FormatInt(rfAmount, 10)+"|r=zero amount out|o="+op))
}

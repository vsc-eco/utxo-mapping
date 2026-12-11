package current_test

import (
	"encoding/json"
	"strconv"
	"testing"

	"btc-mapping-contract/contract/constants"
	"btc-mapping-contract/tests/mocks"

	"vsc-node/modules/db/vsc/contracts"
	stateEngine "vsc-node/modules/state-processing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BTC-RELEASEHOLD-POSTING-1: releaseHold moves a held deposit to any user
// account, so it needs the owner's ACTIVE authority like every other owner
// export. A posting-only signature sets the Caller too; the export used to
// compare only the Caller, so the owner's posting key could take any hold.
func TestReleaseHold_OwnerPostingKeyIsRefused(t *testing.T) {
	e := newRfEnv(t, mocks.MockRouterWasm)
	sender := refundBtcAddr(t)
	instr := "swap_to=contract:vsc1BdrQ6EtbQ64rq2PkPd21x4MaLnVRcJj85d&swap_asset_out=hbd"
	dep, _ := e.srSend(sender, instr)
	e.srMap(dep, instr)
	require.Equal(t, rfAmount, e.bal(constants.RefundHoldAccount), "bad instruction's deposit is held")
	op := dep.TxID() + ":0"
	thief := "hive:mallory" // any valid user account

	e.n++
	r := e.ct.Call(stateEngine.TxVscCallContract{
		Self: stateEngine.TxSelf{
			TxId:                 "rf-releaseHold-posting-" + strconv.Itoa(e.n),
			BlockId:              "block:rf",
			Index:                e.n,
			Timestamp:            "2026-11-14T00:00:00",
			RequiredAuths:        []string{},
			RequiredPostingAuths: []string{rfOwner},
		},
		ContractId: rfContract,
		Action:     "releaseHold",
		Payload:    json.RawMessage("o=" + op + "&to=" + thief),
		RcLimit:    1_000_000,
		Intents:    []contracts.Intent{},
		Caller:     rfOwner,
	})
	dumpLogs(t, r.Logs)
	assert.False(t, r.Success, "releaseHold with the owner's posting key only must be refused")
	assert.Equal(t, rfAmount, e.bal(constants.RefundHoldAccount), "hold untouched")
	assert.Zero(t, e.bal(thief), "nothing credited")
	assert.Equal(t, strconv.FormatInt(rfAmount, 10), e.state(constants.RefundHoldPrefix+op), "hold record kept")

	// Control: the owner with active authority releases it.
	r = e.call(rfOwner, "releaseHold", "o="+op+"&to="+rfSender)
	require.True(t, r.Success, "%s %s", r.Err, r.ErrMsg)
	assert.Zero(t, e.bal(constants.RefundHoldAccount))
	assert.Equal(t, rfAmount, e.bal(rfSender))
}

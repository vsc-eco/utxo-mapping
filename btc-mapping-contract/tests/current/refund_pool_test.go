package current_test

// BTC-REFUND-POOL-OVERDRAFT-1 (R2b row 7b): a sendHome from the pooled refund
// hold debited the Magi fee + the amount sent + the true miner fee, which
// included sub-dust change burned to the miner, so it could take more than the
// address's own held record: the excess came out of other addresses' refunds
// (R2b: A held 9,348, was debited 9,378, the pool ended 30 sats short of B's
// record). A refund now never draws more than the address holds: it takes
// more coins to keep a change output, or is sent a little less; the fee
// reserve is never touched.

import (
	"testing"

	"btc-mapping-contract/contract/constants"
	"btc-mapping-contract/contract/mapping"
	"btc-mapping-contract/tests/mocks"

	"github.com/btcsuite/btcd/wire"
)

func poolHold(e *rfEnv, sender string, amt int64, h uint32) {
	instr := ethSwapInstr("")
	prev := srTx(e.t, nil, amt+5_000, sender)
	proof := e.srBlock(prev, h)
	dep := srTx(e.t, &wire.OutPoint{Hash: prev.TxHash(), Index: 0}, amt, e.srDepositAddr(instr))
	e.srMap(dep, instr)
	if ok, msg := e.srProve(dep, proof); !ok {
		e.t.Fatalf("prove %s: %s", sender, msg)
	}
}

func poolRecord(e *rfEnv, key string) int64 {
	v := e.state(key)
	n := int64(0)
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int64(c-'0')
	}
	return n
}

func poolFeeSupply(e *rfEnv) int64 {
	s, err := mapping.UnmarshalSupply([]byte(e.state(constants.SupplyKey)))
	if err != nil {
		e.t.Fatal(err)
	}
	return s.FeeSupply
}

// TestRefundPool_ARefundNeverDrawsMoreThanItHolds: R2b's amounts. A's refund
// leaves the pool with exactly the records still owed, draws at most A's own
// record, and the fee reserve is untouched; B's refund then goes home too.
func TestRefundPool_ARefundNeverDrawsMoreThanItHolds(t *testing.T) {
	a, b := refundBtcAddr(t), refundBtcAddrOther(t)
	e := newRfEnv(t, mocks.MockRouterWasm)
	if r, _ := e.mapDepositAt("deposit_to=hive:someone-else", 99); !r.Success {
		t.Fatalf("seed: %s", r.ErrMsg)
	}
	poolHold(e, a, 9_348, 90)
	poolHold(e, b, 20_000, 91)
	heldA := poolRecord(e, constants.RefundHeldPrefix+a)
	pool0, fee0 := e.bal(constants.BtcRefundHoldAccount), poolFeeSupply(e)

	if r := e.call(rfSender, "sendHome", a); !r.Success {
		t.Fatalf("sendHome A: %s", r.ErrMsg)
	}
	pool1 := e.bal(constants.BtcRefundHoldAccount)
	records := poolRecord(e, constants.RefundHeldPrefix+a) + poolRecord(e, constants.RefundHeldPrefix+b)
	t.Logf("A held %d, drawn %d; pool %d, records %d; fee supply %d -> %d", heldA, pool0-pool1, pool1, records, fee0, poolFeeSupply(e))
	if pool0-pool1 > heldA {
		t.Fatalf("A's refund drew %d from the pool, more than A's record %d", pool0-pool1, heldA)
	}
	if pool1 != records {
		t.Fatalf("after A: pool %d, records still owed %d: want equal", pool1, records)
	}
	if poolFeeSupply(e) < fee0 {
		t.Fatalf("the fee reserve paid for a refund: %d -> %d", fee0, poolFeeSupply(e))
	}

	if r := e.call(rfSender, "sendHome", b); !r.Success {
		t.Fatalf("sendHome B: %s", r.ErrMsg)
	}
	pool2 := e.bal(constants.BtcRefundHoldAccount)
	records = poolRecord(e, constants.RefundHeldPrefix+a) + poolRecord(e, constants.RefundHeldPrefix+b)
	if pool2 != records {
		t.Fatalf("after B: pool %d, records still owed %d: want equal", pool2, records)
	}
}

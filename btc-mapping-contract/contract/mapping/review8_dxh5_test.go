package mapping

// review8 DX-H5 — the BTC deposit-swap built its DexInstruction without a
// MinAmountOut, so a depositor's slippage bound never reached the router and the
// ingress swap executed at any price (proven: min_amount_out:"-1" succeeded).
// buildSwapInstruction now forwards the instruction's min_amount_out param. The
// router/dex enforce the bound downstream (dex-contracts TestSwapSlippageProtection);
// this test pins the mapping-side contract — the param is parsed, forwarded, and
// serialized into the swap-instruction JSON the router receives.

import (
	"net/url"
	"strings"
	"testing"

	"github.com/CosmWasm/tinyjson"
)

func mustParse(t *testing.T, s string) *url.Values {
	t.Helper()
	v, err := url.ParseQuery(s)
	if err != nil {
		t.Fatalf("ParseQuery(%q): %v", s, err)
	}
	return &v
}

func TestReview8_DXH5_MinAmountOutForwardedAndSerialized(t *testing.T) {
	// With min_amount_out present it is forwarded into the instruction and emitted
	// in the JSON the router receives.
	p := mustParse(t, "swap_to=user:alice&swap_asset_out=hbd&min_amount_out=90000")
	instr := buildSwapInstruction(p, "user:alice", "hbd", 100000)
	if instr.MinAmountOut == nil || *instr.MinAmountOut != "90000" {
		t.Fatalf("DX-H5: min_amount_out must be forwarded, got %v", instr.MinAmountOut)
	}
	js, err := tinyjson.Marshal(instr)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), `"min_amount_out":"90000"`) {
		t.Fatalf("DX-H5: swap instruction JSON must carry the bound, got %s", js)
	}

	// Without it, the field is omitted (legacy behaviour preserved — no forced min).
	p2 := mustParse(t, "swap_to=user:alice&swap_asset_out=hbd")
	instr2 := buildSwapInstruction(p2, "user:alice", "hbd", 100000)
	if instr2.MinAmountOut != nil {
		t.Fatalf("no min_amount_out param must leave MinAmountOut nil, got %v", *instr2.MinAmountOut)
	}
	js2, _ := tinyjson.Marshal(instr2)
	if strings.Contains(string(js2), "min_amount_out") {
		t.Fatalf("omitted bound must not appear in JSON, got %s", js2)
	}
}

// AFFILIATE-HBD-1 (owner 12-18): the interface's fee (beneficiary, ref_bps)
// reaches the router; the router takes it once at the swap's HBD point. A
// ref_bps of 0, or none, sends no fee fields at all.
func TestAffiliateHBD1_FeeForwardedAndSerialized(t *testing.T) {
	p := mustParse(t, "swap_to=hive:alice&swap_asset_out=hbd&min_amount_out=90000&beneficiary=hive:altera.app&ref_bps=25")
	js, err := tinyjson.Marshal(buildSwapInstruction(p, "hive:alice", "hbd", 100000))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), `"beneficiary":"hive:altera.app","ref_bps":25`) {
		t.Fatalf("the fee must reach the router, got %s", js)
	}
	for _, q := range []string{"swap_to=hive:alice&swap_asset_out=hbd", "swap_to=hive:alice&swap_asset_out=hbd&beneficiary=hive:altera.app&ref_bps=0",
		"swap_to=hive:alice&swap_asset_out=hbd&beneficiary=hive:altera.app"} {
		js, _ := tinyjson.Marshal(buildSwapInstruction(mustParse(t, q), "hive:alice", "hbd", 100000))
		if strings.Contains(string(js), "ref_bps") || strings.Contains(string(js), "beneficiary") {
			t.Fatalf("%q: no fee asked, got %s", q, js)
		}
	}
}

// The depositor's limit on what an Ethereum payout pays for gas (max_fee)
// reaches the router as the whole number it reads; without one no field is sent.
func TestMaxFee_ForwardedAndSerialized(t *testing.T) {
	p := mustParse(t, "swap_to=hive:alice&swap_asset_out=eth&min_amount_out=90000&destination_chain=ETH&max_fee=300000000000000")
	js, err := tinyjson.Marshal(buildSwapInstruction(p, "hive:alice", "eth", 100000))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), `"max_fee":300000000000000`) {
		t.Fatalf("the limit must reach the router, got %s", js)
	}
	js2, _ := tinyjson.Marshal(buildSwapInstruction(mustParse(t, "swap_to=hive:alice&swap_asset_out=eth&min_amount_out=1"), "hive:alice", "eth", 100000))
	if strings.Contains(string(js2), "max_fee") {
		t.Fatalf("no limit was asked for, got %s", js2)
	}
}

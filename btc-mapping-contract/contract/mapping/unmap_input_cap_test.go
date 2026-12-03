package mapping

import (
	"strings"
	"testing"

	"btc-mapping-contract/contract/constants"
)

// BTC-UNMAP-INPUT-UNCAPPED-1 (row 58): a user withdrawal never selects more than
// constants.MaxUnmapInputs coins; one that would need more is refused with a
// clear error (planUnmap writes no state, so nothing is debited).
func TestUnmapInputCap(t *testing.T) {
	cs := newTestState(t, 1)
	const coin = int64(20_000)
	for i := 0; i < 80; i++ {
		cs.UtxoList = append(cs.UtxoList, UtxoRegistryEntry{Id: uint16(constants.UtxoConfirmedPoolStart + i), Amount: coin})
	}
	// Needs ~60 coins: allowed, and at most the cap.
	ids, total, _, err := cs.getInputUtxoIds(60 * coin * 9 / 10)
	if err != nil {
		t.Fatalf("a withdrawal needing ~55 coins was refused: %v", err)
	}
	if len(ids) > constants.MaxUnmapInputs || total < 60*coin*9/10 {
		t.Fatalf("selected %d coins (cap %d), total %d", len(ids), constants.MaxUnmapInputs, total)
	}
	// Needs ~75 coins: refused, nothing selected.
	ids, _, _, err = cs.getInputUtxoIds(75 * coin)
	if err == nil {
		t.Fatalf("a withdrawal needing ~75 coins built with %d inputs (cap %d)", len(ids), constants.MaxUnmapInputs)
	}
	if !strings.Contains(err.Error(), "vault coins") {
		t.Fatalf("unexpected refusal text: %v", err)
	}
	// One large coin still covers it in one input (first loop), cap irrelevant.
	cs.UtxoList = append(cs.UtxoList, UtxoRegistryEntry{Id: uint16(constants.UtxoConfirmedPoolStart + 500), Amount: 100 * coin})
	ids, _, _, err = cs.getInputUtxoIds(75 * coin)
	if err != nil || len(ids) != 1 {
		t.Fatalf("a single sufficient coin: ids=%v err=%v", ids, err)
	}
}

// BTC-PLANTED-COIN-CAP-GRIEF-1 (R2b row 7e): 70 small coins at the front of the
// registry (an attacker's deposits moved there by one round of tiny unmaps) and
// four ~50,000-sat coins behind them. A 120,000-sat withdrawal no single coin
// covers used to accumulate the 70 small coins first and be refused at the cap
// although the vault held plenty; largest first it takes three big coins.
func TestUnmapLargestCoinsFirst(t *testing.T) {
	cs := newTestState(t, 1)
	for i := 0; i < 70; i++ {
		cs.UtxoList = append(cs.UtxoList, UtxoRegistryEntry{Id: uint16(constants.UtxoConfirmedPoolStart + i), Amount: int64(1_500 + i)})
	}
	for i, a := range []int64{50_000, 51_000, 52_000, 53_000} {
		cs.UtxoList = append(cs.UtxoList, UtxoRegistryEntry{Id: uint16(constants.UtxoConfirmedPoolStart + 100 + i), Amount: a})
	}
	ids, total, _, err := cs.getInputUtxoIds(120_000)
	if err != nil {
		t.Fatalf("the withdrawal was refused with %d coins of value in the vault: %v", len(cs.UtxoList), err)
	}
	if len(ids) != 3 || total != 53_000+52_000+51_000 {
		t.Fatalf("selected %d coins totalling %d, want the three largest (156000)", len(ids), total)
	}
	// Equal amounts keep list order (deterministic on every node).
	cs2 := newTestState(t, 1)
	for i := 0; i < 5; i++ {
		cs2.UtxoList = append(cs2.UtxoList, UtxoRegistryEntry{Id: uint16(constants.UtxoConfirmedPoolStart + 10 - i), Amount: 30_000})
	}
	ids, _, _, err = cs2.getInputUtxoIds(50_000)
	if err != nil || len(ids) != 2 || ids[0] != uint16(constants.UtxoConfirmedPoolStart+10) || ids[1] != uint16(constants.UtxoConfirmedPoolStart+9) {
		t.Fatalf("ties: ids=%v err=%v, want the first two in list order", ids, err)
	}
}

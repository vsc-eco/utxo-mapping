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

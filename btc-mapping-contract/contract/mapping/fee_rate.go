package mapping

import (
	"encoding/binary"

	"btc-mapping-contract/contract/constants"
	"btc-mapping-contract/sdk"
)

// NextBaseFeeRate is the fee rate to store after a block relay that reported
// oracleRate, given the rate stored now (BTC-FEE-SPIKE-1).
//
// The oracle reports one block's AVERAGE fee rate, and a single transaction
// that overpays by mistake moves that average for the whole block: block 978843
// averaged 130 sat/vB while its median transaction paid 5. Every withdrawal,
// swap payout, re-drive and vault sweep built until the next relay then paid
// that rate to a miner. The stored rate is therefore the median of the last
// three reported rates (Chainflip takes medians of its BTC fee samples for the
// same reason): one odd block never sets the price, and a real rise or fall is
// followed one relay later.
//
// The window lives under FeeRateWindowKey. A contract that has none yet (the
// first relay after this code goes live) knows two rates, the stored one and the
// new one; the lower stands in for the third, so an odd value on either side is
// not carried into the window twice.
func NextBaseFeeRate(stored, oracleRate int64) int64 {
	window, rate := nextFeeRateWindow(sdk.StateGetObject(constants.FeeRateWindowKey), stored, oracleRate)
	sdk.StateSetObject(constants.FeeRateWindowKey, window)
	return rate
}

// nextFeeRateWindow is NextBaseFeeRate without the state access: the window
// after a report, and the rate to store.
func nextFeeRateWindow(window *string, stored, oracleRate int64) (string, int64) {
	oracleRate = max(oracleRate, 1)
	stored = max(stored, 1)
	older, newer := min(stored, oracleRate), stored
	if window != nil && len(*window) == feeRateWindowSize {
		b := []byte(*window)
		// The oldest of the three (bytes 0-7) drops out.
		older = int64(binary.BigEndian.Uint64(b[8:]))
		newer = int64(binary.BigEndian.Uint64(b[16:]))
	}
	var buf [feeRateWindowSize]byte
	binary.BigEndian.PutUint64(buf[0:], uint64(older))
	binary.BigEndian.PutUint64(buf[8:], uint64(newer))
	binary.BigEndian.PutUint64(buf[16:], uint64(oracleRate))
	return string(buf[:]), median3(older, newer, oracleRate)
}

// feeRateWindowSize is the stored window: three int64 BE rates, oldest first.
const feeRateWindowSize = 24

func median3(a, b, c int64) int64 {
	return max(min(a, b), min(max(a, b), c))
}

package mapping

import (
	"encoding/json"
	"math"
	"os"
	"reflect"
	"testing"
)

// BTC-FEE-SPIKE-1: the stored rate is the median of the last three reports.

func feeRates(stored int64, reports ...int64) []int64 {
	var window *string
	var out []int64
	for _, r := range reports {
		w, rate := nextFeeRateWindow(window, stored, r)
		window, stored = &w, rate
		out = append(out, rate)
	}
	return out
}

func TestFeeRateWindow(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stored  int64
		reports []int64
		want    []int64
	}{
		{"one odd block never sets the price", 1, []int64{1, 1, 27, 1, 1}, []int64{1, 1, 1, 1, 1}},
		{"block 978843: 130 between 2s and 5s", 2, []int64{2, 2, 130, 5, 5, 5}, []int64{2, 2, 2, 5, 5, 5}},
		{"an odd block right after the update", 2, []int64{130, 2, 2}, []int64{2, 2, 2}},
		{"the update lands while an odd rate is stored", 130, []int64{2, 2, 2}, []int64{2, 2, 2}},
		{"a real rise is followed one relay later", 2, []int64{2, 40, 45, 50, 60}, []int64{2, 2, 40, 45, 50}},
		{"a real fall is followed one relay later", 50, []int64{50, 50, 3, 3, 3}, []int64{50, 50, 50, 3, 3}},
		{"two odd reports in a row do get through", 1, []int64{1, 1, 27, 30, 1, 1}, []int64{1, 1, 1, 27, 27, 1}},
		{"zero and negative reports count as 1", 0, []int64{0, -5, math.MinInt64, 4, 4}, []int64{1, 1, 1, 1, 4}},
		{"an absurd report is never stored alone", 3, []int64{3, math.MaxInt64, 3}, []int64{3, 3, 3}},
	} {
		if got := feeRates(tc.stored, tc.reports...); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v -> %v, want %v", tc.name, tc.reports, got, tc.want)
		}
	}
}

// A window of another length (none is ever written) is rebuilt, not read.
func TestFeeRateWindow_BadLengthIsRebuilt(t *testing.T) {
	for _, w := range []string{"", "x", string(make([]byte, 23)), string(make([]byte, 25))} {
		if got, rate := nextFeeRateWindow(&w, 5, 9); rate != 5 || len(got) != feeRateWindowSize {
			t.Fatalf("window of %d bytes: rate %d, new window %d bytes", len(w), rate, len(got))
		}
	}
}

// Every rate the mainnet oracle reported, in order: BTC_ORACLE_FEES is a JSON
// list of [time, rate, block hash] (not in the repo).
func TestFeeRateWindow_MainnetReplay(t *testing.T) {
	path := os.Getenv("BTC_ORACLE_FEES")
	if path == "" {
		t.Skip("BTC_ORACLE_FEES not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rows [][3]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	reports := make([]int64, len(rows))
	for i, r := range rows {
		reports[i] = int64(r[1].(float64))
	}
	out := feeRates(1, reports...)
	oldMax, newMax, events, through := int64(0), int64(0), 0, 0
	sumOld, sumNew := int64(0), int64(0)
	for i := 1; i+1 < len(reports); i++ {
		oldMax, newMax = max(oldMax, reports[i]), max(newMax, out[i])
		sumOld, sumNew = sumOld+max(reports[i], 1), sumNew+out[i]
		// An event: a report at least 5x both its neighbours and at least 10.
		if n := max(reports[i-1], reports[i+1], 1); reports[i] >= 10 && reports[i] >= 5*n {
			events++
			if out[i] >= 5*n || out[i+1] >= 5*n {
				through++
			}
			t.Logf("%v: %d %d %d -> stored %d", rows[i][0], reports[i-1], reports[i], reports[i+1], out[i])
		}
	}
	t.Logf("%d reports, highest stored %d -> %d, sum %d -> %d, %d events, %d through", len(reports), oldMax, newMax, sumOld, sumNew, events, through)
	if events == 0 || through != 0 {
		t.Fatalf("%d of %d events got through", through, events)
	}
}

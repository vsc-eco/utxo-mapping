package mapping

import (
	"btc-mapping-contract/contract/constants"
	"btc-mapping-contract/sdk"
	"bytes"
	"slices"
	"strconv"
	"strings"

	"github.com/btcsuite/btcd/wire"

	ce "btc-mapping-contract/contract/contracterrors"
)

const MaxMerkleProofLength = 33 // 2^33 blocks > total BTC supply

func (ms *MappingState) HandleMap(txData *VerificationRequest) error {
	rawTx, err := txData.rawTx()
	if err != nil {
		return ce.WrapContractError(ce.ErrInvalidHex, err, "error decoding the raw transaction")
	}
	if err := verifyTransaction(txData, rawTx); err != nil {
		return ce.Prepend(err, "error verifying tranasction")
	}

	// VR2-07: refuse a deposit that is not yet buried deep enough, rather than
	// crediting it and trying to claw it back later.
	//
	// A deposit used to be creditable the instant its header landed, which is only
	// the oracle's own relay threshold — 2 confirmations on mainnet. A 2-block
	// reorg is routine, and the contract can follow reorgs at most 2 deep
	// (HandleReplaceBlocks is hard-capped at 2 on mainnet), so a deposit orphaned
	// by one kept its L2 credit while the backing coins ceased to exist.
	//
	// Refusing BEFORE indexing, rather than crediting-then-holding, is what makes
	// this implementable at all. Balance is one fungible integer, so "hold the top
	// N sats" would need a parallel pending-credit ledger; and un-crediting after
	// the fact runs into a worse bug — the depositor may already have moved the
	// phantom credit, and the subtraction guards only integer wrap, not a negative
	// result, which is the exact class that halted the fleet before. Nothing is
	// indexed, nothing is credited, and the depositor simply re-submits the same
	// permissionless SPV proof once the depth clears.
	//
	// It also closes the swap escape for free: a swap-tagged deposit self-credits
	// and calls the router synchronously inside this same call, so no
	// withdrawal-side hold could ever have fired in time.
	if err := ms.requireConfirmationDepth(txData.BlockHeight, "deposit"); err != nil {
		return err
	}

	var msgTx wire.MsgTx
	err = msgTx.Deserialize(bytes.NewReader(rawTx))
	if err != nil {
		return ce.WrapContractError(ce.ErrInput, err, "could not construct BTC transaction from input")
	}

	// gets all outputs the address of which is specified in the deposit instructions
	relevantOutputs, err := ms.indexOutputs(&msgTx)
	if err != nil {
		return ce.Prepend(err, "error indexing outputs")
	}

	// CON-MAP-1: a map that credits nothing still succeeds, because it also
	// reconciles the vault's own pending spends (updateUtxoSpends: promote the change,
	// clear the "d-" record). Refusing it would break that path. Say so in the output
	// instead, so a submitter or monitor can tell "credited nothing" from a deposit: a
	// deposit to an address no matchable generation derives (e.g. a PURGED one) is
	// otherwise indistinguishable from a credited map.
	txId := msgTx.TxID()
	isVaultSpend := false
	if len(relevantOutputs) == 0 {
		// Read before updateUtxoSpends clears it; only when nothing is credited, so a
		// normal deposit pays no extra state read.
		spendRec := sdk.StateGetObject(constants.TxSpendsPrefix + txId)
		isVaultSpend = spendRec != nil && *spendRec != ""
	}

	// removes this tx from utxo spends if present
	if err := ms.updateUtxoSpends(txId, txData.BlockHeight); err != nil {
		return ce.Prepend(err, "error updating utxo spends")
	}

	sender := ""
	if v := sdk.StateGetObject(constants.SenderPrefix + txId); v != nil {
		sender = *v
	}
	err = ms.processUtxos(relevantOutputs, senderLabel(msgTx.TxIn, ms.NetworkParams), txData.BlockHeight, sender)
	if err != nil {
		return err
	}
	if sender != "" {
		sdk.StateDeleteObject(constants.SenderPrefix + txId)
	}
	if len(relevantOutputs) == 0 {
		sdk.Log(createMapNoneLog(txId, isVaultSpend))
	}

	return nil
}

// Returns: raw tx hex to be broadcast
func (cs *ContractState) HandleUnmap(instructions *TransferParams) error {
	return cs.handleUnmap(instructions, false)
}

// handleUnmap is HandleUnmap. homeRefund is set only by HandleSendHome, which
// pins From to a Bitcoin address's own Magi account, To to that same address and
// the amount to what was refunded to it: the debit then needs no allowance from
// that account, and the withdrawal is never queued (a busy vault refuses it and
// sendHome is simply called again later).
func (cs *ContractState) handleUnmap(instructions *TransferParams, homeRefund bool) error {
	env := sdk.GetEnv()
	err := checkAuth(env)
	if err != nil {
		return err
	}
	amount, err := strconv.ParseInt(instructions.Amount, 10, 64)
	if err != nil {
		return ce.WrapContractError(ce.ErrInput, err, "invalid amount value")
	}
	if amount <= 0 {
		return ce.NewContractError(ce.ErrInput, "amount must be positive")
	}
	if amount <= dustThreshold {
		return ce.NewContractError(ce.ErrInput, "amount below dust threshold")
	}

	// VR2-03: cap how many PERMISSIONLESS pending spends may be live at once.
	//
	// refreshPendingSpendFloor walks every live spend record on each settle, and the
	// retention clamp keeps headers alive back to the oldest of them. Both were documented
	// as "bounded by MaxConcurrentPendingSpends" while nothing actually enforced that bound,
	// so N was set by whoever called unmap the most: a permissionless op whose only other
	// limit is a per-block sats cap. Unbounded N turns a rare settle into an O(N) state walk
	// and lets a stuck spend pin header retention indefinitely.
	//
	// The cap deliberately sits ONLY on this path. migrateVault and redriveSpend append to
	// the same list but are operator-driven, and capping them would hand an attacker a
	// rotation wedge: fill every slot with pending unmaps and the vault could never sweep.
	// Bounding the permissionless producer while leaving the operator unbounded is what
	// makes the bound safe to hold.
	//
	// Retryable, not terminal: entries clear as spends settle, and a caller who hits the cap
	// re-submits the identical unmap once one does.
	//
	// THE TAIL, stated rather than left to be discovered. Entries leave this list ONLY on
	// settle, so spends that never confirm hold their slots, and 256 simultaneously-stuck
	// spends would refuse further permissionless withdrawals until one clears. That is a
	// real cost and it is the better side of the trade:
	//   - it is not free to reach. Each unmap debits the caller's own balance at build, so
	//     filling the list is self-harm before it is griefing.
	//   - it is RECOVERABLE. redriveSpend re-drives a stuck unmap (not just a migration
	//     sweep) with a bumped fee until L1 accepts it, and settle then clears the whole
	//     spend group. The operator always has a way to drain this list.
	//   - the alternative is worse and unbounded: without a cap, N is set by whoever calls
	//     unmap the most, refreshPendingSpendFloor's per-settle walk scales with it, and a
	//     stuck spend pins header retention with no ceiling at all.
	// If live pending-spend volume ever approaches this number, the answer is a per-account
	// cap rather than a bigger global one, so that one caller cannot consume everyone's
	// headroom. That needs per-account state and is deliberately NOT built here.
	if len(cs.TxSpendsList) >= constants.MaxConcurrentPendingSpends {
		return ce.NewContractError(ce.ErrTransaction,
			"too many pending spends in flight ("+strconv.Itoa(len(cs.TxSpendsList))+
				" of "+strconv.Itoa(constants.MaxConcurrentPendingSpends)+
				"); retry once one settles")
	}

	vscFee, err := calcVscFee(amount)
	if err != nil {
		return err
	}

	from := instructions.From
	if from == "" {
		from = env.Caller.String()
	}

	// Preliminary balance check before expensive UTXO selection and TSS signing
	prelimBal := getAccBal(from)
	var prelimRequired int64
	if instructions.DeductFee {
		prelimRequired = amount
	} else {
		prelimRequired, err = safeAdd64(amount, vscFee)
		if err != nil {
			return ce.WrapContractError(ce.ErrArithmetic, err, "error computing preliminary required amount")
		}
	}
	if prelimBal < prelimRequired {
		return ce.NewContractError(
			ce.ErrBalance,
			"caller balance "+strconv.FormatInt(
				prelimBal,
				10,
			)+" insufficient for amount+fee "+strconv.FormatInt(
				prelimRequired,
				10,
			),
		)
	}

	// When deducting fees from amount, UTXOs need to cover (amount - vscFee),
	// since sendAmount + btcFee = amount - vscFee.
	utxoSelectionAmount, err := unmapSelectionAmount(amount, vscFee, instructions.DeductFee)
	if err != nil {
		return err
	}

	// WQ-1: a user withdrawing their own balance in a direct call is queued, not refused,
	// when the only reason it cannot be built is that the vault's coins are held for now
	// (see enqueueUnmap). Behind a non-empty queue it waits its turn (FIFO). Anyone else
	// (a contract, or a spender using an allowance) keeps the refusal, so their own
	// transaction still reverts as a whole.
	queueable := !homeRefund && isOwnDirectWithdrawal(env, from)
	// Self-heal: a non-empty queue with nothing in flight has no settle coming to drain it
	// (refunds used up the last settle's cap, or it ran while paused). Drain it here, paid by
	// this caller, before deciding; only this stranded state costs a requester extra.
	if queueable && unmapQueueLength() > 0 && !spendInFlight() {
		cs.drainUnmapQueue(constants.MaxQueuePlansPerSettle)
	}
	if queueable && unmapQueueLength() > 0 {
		return cs.enqueueUnmap(env, from, instructions, amount, vscFee, prelimRequired)
	}

	plan, held, err := cs.planUnmap(instructions.To, amount, vscFee, utxoSelectionAmount, instructions.DeductFee, instructions.MaxFee, homeRefund)
	if err != nil {
		if held && queueable {
			return cs.enqueueUnmap(env, from, instructions, amount, vscFee, prelimRequired)
		}
		if held {
			// A contract (the DEX router paying out a swap) or an allowance spender is not
			// queued; say why, so a client can tell "wait" from "too little".
			return ce.Prepend(err, "some vault coins are held by a rotation or by withdrawals awaiting confirmation, "+
				"and a withdrawal made through a contract or an allowance is not queued: if the amount fits the vault, "+
				"retry once they confirm, or withdraw from your own balance (that is queued)")
		}
		return err
	}
	finalAmt := plan.finalAmt
	// SENDER-REFUND-1 (owner 11-21: no funds ever stranded): with deduct_fee the
	// unused part of the miner-fee estimate stays with the payer (ACCT-1). A
	// contract payer (the DEX router paying a swap out on Bitcoin) can never
	// withdraw a few sats left on its own account, so for a contract it is
	// booked as fee income instead: the whole amount is debited, and the vault's
	// change, which holds it, stays counted (Fee). A user keeps it, as before.
	extraFee := int64(0)
	if instructions.DeductFee && !homeRefund && strings.HasPrefix(from, "contract:") && amount > finalAmt {
		extraFee = amount - finalAmt
		finalAmt = amount
		plan.finalAmt = finalAmt
	}

	// check whether caller (or delegated from) has enough balance to cover transaction
	if homeRefund {
		err = deductOwnRefund(from, finalAmt)
	} else {
		err = checkAndDeductBalance(env, from, finalAmt)
	}
	if err != nil {
		return err
	}

	// Pentest finding BTC-C3: enforce per-Hive-block aggregate unmap
	// cap before incurring TSS signing cost. The runtime reverts the
	// entire transaction (including the balance deduction above and
	// the accumulator update inside the helper) if this returns.
	if err := checkAndUpdateUnmapRateLimit(env.BlockHeight, finalAmt); err != nil {
		return err
	}

	if _, err := cs.commitUnmap(plan, from, instructions.To, vscFee); err != nil {
		return err
	}

	// update supply
	newActive, err := safeSubtract64(cs.Supply.ActiveSupply, finalAmt)
	if err != nil {
		return ce.WrapContractError(ce.ErrArithmetic, err, "error decrementing active supply")
	}
	cs.Supply.ActiveSupply = newActive

	newUser, err := safeSubtract64(cs.Supply.UserSupply, finalAmt)
	if err != nil {
		return ce.WrapContractError(ce.ErrArithmetic, err, "error decrementing user supply")
	}
	cs.Supply.UserSupply = newUser

	newFee, err := safeAdd64(cs.Supply.FeeSupply, vscFee)
	if err == nil {
		newFee, err = safeAdd64(newFee, extraFee)
	}
	if err != nil {
		return ce.WrapContractError(ce.ErrArithmetic, err, "error incrementing fee supply")
	}
	cs.Supply.FeeSupply = newFee

	return nil
}

// unmapSelectionAmount is the value the selected inputs must cover. With deduct_fee the
// vsc fee comes out of amount, since sendAmount + btcFee = amount - vscFee.
func unmapSelectionAmount(amount, vscFee int64, deductFee bool) (int64, error) {
	if !deductFee {
		return amount, nil
	}
	sel, err := safeSubtract64(amount, vscFee)
	if err != nil || sel <= 0 {
		return 0, ce.NewContractError(ce.ErrBalance, "amount too small to cover vsc fee")
	}
	return sel, nil
}

// unmapPlan is a priced, unsigned withdrawal: everything HandleUnmap works out before it
// charges anyone. The direct path and the withdrawal queue (WQ-1) both build through
// planUnmap and commitUnmap, so a queued withdrawal is shaped and priced exactly like one
// built on the spot.
type unmapPlan struct {
	inputIds       []uint16
	inputUtxos     []*Utxo
	changeAddress  string
	tx             *wire.MsgTx
	witnessScripts map[int][]byte
	btcFee         int64
	sendAmount     int64
	finalAmt       int64 // what leaves the payer's balance: amount (or sendAmount) + vscFee + true miner fee
}

// dustFreeDeductBuild is DUST-DEDUCT-1's second build for a deduct_fee withdrawal of
// sel (amount less vscFee): coins selected for sel plus more than the dust limit, so
// the leftover is a change output. ok is false when no such selection of at most
// maxInputs coins exists or its build has no change; it writes no state.
func (cs *ContractState) dustFreeDeductBuild(to, changeAddress string, sel int64, maxInputs int) (*unmapPlan, bool) {
	target, err := safeAdd64(sel, dustThreshold+1)
	if err != nil {
		return nil, false
	}
	ids, total, _, err := cs.getInputUtxoIds(target)
	if err != nil || len(ids) > maxInputs {
		return nil, false
	}
	inputs, err := getInputUtxos(ids)
	if err != nil {
		return nil, false
	}
	est, err := cs.estimateFee(int64(len(ids)), sel, total)
	if err != nil {
		return nil, false
	}
	sendAmount, err := safeSubtract64(sel, est)
	if err != nil || sendAmount <= dustThreshold {
		return nil, false
	}
	tx, witnessScripts, btcFee, err := cs.buildSpendTransaction(inputs, total, to, changeAddress, sendAmount)
	if err != nil || len(tx.TxOut) < 2 {
		return nil, false
	}
	return &unmapPlan{inputIds: ids, inputUtxos: inputs, tx: tx, witnessScripts: witnessScripts, btcFee: btcFee, sendAmount: sendAmount}, true
}

// planUnmap selects inputs and builds the withdrawal. It writes no state. held reports
// that the selection failed while coins were skipped only because they are held for now
// (reserved by a spend in flight, or on a superseded generation awaiting its sweep), the
// one failure the withdrawal queue treats as "not yet" rather than "no".
// refund marks a sendHome (homeRefund): the payer is a refund hold and `amount` is
// what the address may draw, so the debit is capped at it (see the end).
func (cs *ContractState) planUnmap(to string, amount, vscFee, utxoSelectionAmount int64, deductFee bool, maxFee *int64, refund bool) (*unmapPlan, bool, error) {
	inputUtxoIds, totalInputAmt, held, err := cs.getInputUtxoIds(utxoSelectionAmount)
	if err != nil {
		return nil, held, ce.Prepend(err, "error getting input utxos")
	}
	inputUtxos, err := getInputUtxos(inputUtxoIds)
	if err != nil {
		return nil, false, ce.Prepend(err, "error getting input utxos")
	}

	changeAddress, _, err := createP2WSHAddressWithBackup(
		cs.PublicKeys.Primary,
		cs.PublicKeys.Backup,
		nil,
		cs.NetworkParams,
	)
	if err != nil {
		return nil, false, ce.WrapContractError(ce.ErrTransaction, err, "error creating change address")
	}
	// Guard 1: the destination must differ from the vault change address so settleUnmap can
	// identify the change output(s) unambiguously by address at confirm. A To == changeAddress
	// collision would index the user's own withdrawal output as change (the vault over-
	// collateralises and the user donates the withdrawal) — self-harm, no theft, but cheap to
	// reject outright and it removes the only conservation ambiguity at settle.
	// ADDR-1: compare case-INSENSITIVELY. The change address is bech32 (P2WSH), and bech32 is
	// case-insensitive (BIP173: a valid string is all-lower or all-upper, same witness program).
	// A raw == let an UPPERCASE form of the change address through - both outputs would then
	// carry the identical pkScript and settleUnmap would match the user's withdrawal as change.
	// EqualFold is exact here: bech32's only aliasing is case, and a base58 To can never fold-
	// equal a bech32 address (different charset/format), so no legitimate destination is rejected.
	if strings.EqualFold(to, changeAddress) {
		return nil, false, ce.NewContractError(ce.ErrInput, "destination address must differ from the vault change address")
	}
	// When deduct_fee=true, estimate btcFee to derive the send amount so that
	// vscFee + btcFee + sendAmount ≈ amount. The actual fee from
	// createSpendTransaction may differ slightly; any discrepancy is absorbed
	// by the change output.
	sendAmount := amount
	if deductFee {
		btcFeeEst, err := cs.estimateFee(int64(len(inputUtxoIds)), utxoSelectionAmount, totalInputAmt)
		if err != nil {
			return nil, false, err
		}
		sendAmount, err = safeSubtract64(utxoSelectionAmount, btcFeeEst)
		if err != nil || sendAmount <= dustThreshold {
			return nil, false, ce.NewContractError(ce.ErrBalance, "amount too small to cover fees")
		}
	}

	tx, witnessScripts, btcFee, err := cs.buildSpendTransaction(
		inputUtxos,
		totalInputAmt,
		to,
		changeAddress,
		sendAmount,
	)
	if err != nil {
		return nil, false, err
	}
	// DUST-DEDUCT-1 (mainnet 11-05: a 25 HIVE -> BTC swap failed 'balance 1468
	// insufficient needs 1883'): with deduct_fee, a build without a change output
	// burned the sub-dust leftover to the miner, and ACCT-1 charges it ON TOP of
	// `amount` (there the debit became the whole 1,883-sat coin), so a caller holding
	// exactly `amount` (the DEX router settling a swap output) could not pay and the
	// swap reverted. Then coins are selected for more than the dust limit above the
	// send and, when that build keeps a change output, it is used: the debit (vscFee +
	// sendAmount + the size fee) is at most `amount` and the vault stays exactly
	// backed. Only with no more inputs than the first build: an extra input costs RC a
	// withdrawal that used to pass may not have. And only within max_fee: the change
	// output adds to the size fee, so at a high fee rate the second build can pass a
	// max_fee the first one met. Otherwise the first build stands.
	if deductFee && len(tx.TxOut) == 1 {
		// A refund may take more coins than the first build: without a change
		// output it would draw more than the address holds (the cap below), and
		// its caller pays the RC.
		maxInputs := len(inputUtxoIds)
		if refund {
			maxInputs = constants.MaxUnmapInputs
		}
		if alt, ok := cs.dustFreeDeductBuild(to, changeAddress, utxoSelectionAmount, maxInputs); ok {
			altTotal, err := safeAdd64(vscFee, alt.btcFee)
			if err == nil && (maxFee == nil || altTotal <= *maxFee) {
				inputUtxoIds, inputUtxos, tx, witnessScripts, btcFee, sendAmount = alt.inputIds, alt.inputUtxos, alt.tx, alt.witnessScripts, alt.btcFee, alt.sendAmount
			}
		}
	}

	totalFee, err := safeAdd64(vscFee, btcFee)
	if err != nil {
		return nil, false, ce.WrapContractError(ce.ErrArithmetic, err, "error computing total fee")
	}
	if maxFee != nil && totalFee > *maxFee {
		return nil, false, ce.NewContractError(
			ce.ErrTransaction,
			"total fee "+strconv.FormatInt(totalFee, 10)+
				" exceeds max_fee "+strconv.FormatInt(*maxFee, 10),
		)
	}

	var finalAmt int64
	if deductFee {
		// ACCT-1: debit what actually leaves the vault, not `amount`. sendAmount was
		// derived from an ESTIMATE of the miner fee and the built tx's true fee
		// (inputs - outputs) differs both ways. With a change output the estimate is
		// higher and the difference stayed in change, counted by no supply bucket
		// (over-backed drift). With sub-dust leftover change the remainder is burned to
		// the miner, so the vault lost more than the user was charged (under-backed by
		// up to the dust threshold per withdrawal, repeatable by anyone). Debiting
		// vscFee + sendAmount + trueFee keeps Σ(UTXO) == Active+Fee exactly, as the
		// add-fee path already does: the unused estimate stays with the user and a
		// burned remainder is charged to them. A balance that cannot cover it fails
		// below; the user retries with a smaller amount.
		finalAmt, err = safeAdd64(vscFee, sendAmount)
		if err != nil {
			return nil, false, ce.WrapContractError(ce.ErrArithmetic, err, "error computing final amount")
		}
		finalAmt, err = safeAdd64(finalAmt, btcFee)
		if err != nil {
			return nil, false, ce.WrapContractError(ce.ErrArithmetic, err, "error computing final amount")
		}
	} else {
		finalAmt, err = safeAdd64(amount, vscFee)
		if err != nil {
			return nil, false, ce.WrapContractError(ce.ErrArithmetic, err, "error computing final amount")
		}
		finalAmt, err = safeAdd64(finalAmt, btcFee)
		if err != nil {
			return nil, false, ce.WrapContractError(ce.ErrArithmetic, err, "error computing final amount")
		}
	}

	// BTC-REFUND-POOL-OVERDRAFT-1: a refund never draws more than `amount`, the
	// address's own refund. It is paid from the pooled hold (system:btc-refund),
	// so anything above it came out of other addresses' refunds (R2b: A held
	// 9,348 and was debited 9,378). Over it means sub-dust change burned to the
	// miner (no change output: the build above already took more coins to keep
	// one) or, rarely, a true miner fee above the estimate. With a change output
	// the excess moves from the payment into the change: the address is sent a
	// little less and keeps the rest as refundable. Without one the refund is
	// refused and nothing moves; the bot retries it every cycle.
	if refund && deductFee && finalAmt > amount && len(tx.TxOut) >= 2 {
		total := int64(0)
		for _, u := range inputUtxos {
			total += u.Amount
		}
		lower := sendAmount - (finalAmt - amount)
		if lower > dustThreshold {
			t2, w2, f2, err := cs.buildSpendTransaction(inputUtxos, total, to, changeAddress, lower)
			if err == nil && len(t2.TxOut) >= 2 {
				if fa, err := safeAdd64(vscFee, lower); err == nil {
					if fa, err = safeAdd64(fa, f2); err == nil {
						tx, witnessScripts, btcFee, sendAmount, finalAmt = t2, w2, f2, lower, fa
					}
				}
			}
		}
	}
	if refund && finalAmt > amount {
		return nil, false, ce.NewContractError(ce.ErrBalance,
			"this refund cannot be built yet without drawing more than it holds; it is retried")
	}

	return &unmapPlan{
		inputIds:       inputUtxoIds,
		inputUtxos:     inputUtxos,
		changeAddress:  changeAddress,
		tx:             tx,
		witnessScripts: witnessScripts,
		btcFee:         btcFee,
		sendAmount:     sendAmount,
		finalAmt:       finalAmt,
	}, false, nil
}

// commitUnmap signs a planned withdrawal and records it as an in-flight spend: the "d-"
// signing record and TxSpendsList entry the node and bot read, the "us-" settle record,
// and the input reservations. Every step that can fail runs before the first state write,
// so a caller that does not abort on an error (the withdrawal queue) is left with no
// partial record. It moves no Supply or balance; the caller does that.
func (cs *ContractState) commitUnmap(plan *unmapPlan, from, to string, vscFee int64) (string, error) {
	// All checks passed — now request TSS signing (the node reads only the "d-" record +
	// TxSpendsList entry written below; the "us-" record + reservations are contract-internal,
	// so the node/broadcast side is UNCHANGED — exactly like BRK-1's migration "ms-" record).
	signingData, err := signSpendTransaction(plan.tx, plan.inputUtxos, plan.witnessScripts)
	if err != nil {
		return "", ce.WrapContractError(ce.ErrTransaction, err, "error signing spend transaction")
	}

	// Guard 1 (delete-at-confirm, BRK-1 mirror for the withdrawal path). DO NOT delete the
	// input UTXOs and DO NOT index the change here. Keep the inputs registered + RESERVE them,
	// store a "us-" pending record, and defer BOTH the input-delete and the (now confirmed)
	// change-index to settleUnmap in HandleConfirmSpend under the tx's SPV proof. This makes a
	// never-confirming unmap fund-safe (inputs stay tracked → recoverable, not stranded on L1)
	// and closes M1.1b FN-3 (a rogue re-sign of a still-registered input is theft-detected).
	// The balance debit + FeeSupply(vscFee) credit STAY at build (below): during the in-flight
	// window Σ(UTXO) is unchanged while Supply is down, so the vault is temporarily OVER-
	// collateralised (safe — never under, no false insolvency), rebalancing exactly at settle.
	txId := plan.tx.TxID()
	signingDataBytes, err := MarshalSigningData(signingData)
	if err != nil {
		return "", ce.WrapContractError(ce.ErrJson, err, "error marshalling signing data")
	}
	sdk.Log(createFeeLog(vscFee, plan.btcFee))
	sdk.StateSetObject(constants.TxSpendsPrefix+txId, string(signingDataBytes))
	cs.TxSpendsList = append(cs.TxSpendsList, txId)

	unmapRecord := &PendingUnmap{
		InputIds:      plan.inputIds,
		ChangeAddress: plan.changeAddress,
		ChangeGen:     cs.ActiveGen,
		BtcFee:        plan.btcFee,         // L7-01: true miner fee this tx pays (re-drive delta basis)
		BuildHeight:   currentLastHeight(), // L7-01: re-drive staleness clock
	}
	sdk.StateSetObject(constants.PendingUnmapPrefix+txId, string(MarshalPendingUnmap(unmapRecord)))
	// VR2-03: hold header retention open for this spend until it settles.
	notePendingSpend(unmapRecord.BuildHeight)
	for _, inputId := range plan.inputIds {
		reserveUtxo(inputId)
	}
	sdk.Log(createUnmapLog(txId, from, to, plan.finalAmt, plan.sendAmount))
	return txId, nil
}

// HandleApprove sets the spending allowance for spender to spend owner's tokens.
//
// review7 MED-1 (D13): granting an allowance hands spend authority over the
// owner's tokens to the spender, so it requires ACTIVE auth — the same gate as
// transfer/unmap. Without it a posting-key-only call could approve a spender
// and then drain the balance via transferFrom.
func HandleApprove(owner, spender string, amount int64) error {
	if err := checkAuth(sdk.GetEnv()); err != nil {
		return err
	}
	// ALLOW-1: the spender must be a real VSC identity. Rejecting non-addresses
	// (e.g. "hpr-hive:milo") stops a caller from approving a crafted spender that
	// would otherwise forge a longer account's allowance key. Belt-and-braces with
	// the "|" key delimiter used by allowanceKey.
	if sdk.VerifyAddress(spender) == "unknown" {
		return ce.NewContractError(ce.ErrInput, "invalid spender address \""+spender+"\"")
	}
	setAllowance(owner, spender, amount)
	return nil
}

// HandleIncreaseAllowance increases spender's allowance by amount.
func HandleIncreaseAllowance(owner, spender string, amount int64) error {
	// review7 MED-1: allowance changes require active auth (see HandleApprove).
	if err := checkAuth(sdk.GetEnv()); err != nil {
		return err
	}
	// ALLOW-1: reject non-address spenders (see HandleApprove).
	if sdk.VerifyAddress(spender) == "unknown" {
		return ce.NewContractError(ce.ErrInput, "invalid spender address \""+spender+"\"")
	}
	current := getAllowance(owner, spender)
	newAmount, err := safeAdd64(current, amount)
	if err != nil {
		return ce.WrapContractError(ce.ErrArithmetic, err, "overflow increasing allowance")
	}
	setAllowance(owner, spender, newAmount)
	return nil
}

// HandleDecreaseAllowance decreases spender's allowance by amount; reverts if it would go below zero.
func HandleDecreaseAllowance(owner, spender string, amount int64) error {
	// review7 MED-1: allowance changes require active auth (see HandleApprove).
	if err := checkAuth(sdk.GetEnv()); err != nil {
		return err
	}
	// ALLOW-1: reject non-address spenders (see HandleApprove).
	if sdk.VerifyAddress(spender) == "unknown" {
		return ce.NewContractError(ce.ErrInput, "invalid spender address \""+spender+"\"")
	}
	current := getAllowance(owner, spender)
	newAmount, err := safeSubtract64(current, amount)
	if err != nil || newAmount < 0 {
		return ce.NewContractError(ce.ErrArithmetic, "allowance cannot go below zero")
	}
	setAllowance(owner, spender, newAmount)
	return nil
}

// requireConfirmationDepth refuses an L1 event whose block is not yet buried
// MinConfirmations deep under the contract's own tip.
//
// One helper for both the deposit and the settle side, so the two gates cannot
// drift apart: they are the same question — has this event had enough
// proof-of-work stacked on it to treat as final — and the answer must be the same
// number in both places.
//
// The refusal is a clean, retryable error rather than a silent skip. Both callers
// take a permissionless SPV proof, so "not yet" has to be distinguishable from
// "never": the submitter re-sends the identical proof once the depth accrues.
func (cs *ContractState) requireConfirmationDepth(minedHeight uint32, what string) error {
	tip := currentLastHeight()
	depth := uint32(0)
	if tip > minedHeight {
		depth = tip - minedHeight
	}
	if depth < cs.MinConfirmations {
		return ce.NewContractError(ce.ErrInput,
			what+" is not confirmed deeply enough yet: block "+
				strconv.FormatUint(uint64(minedHeight), 10)+" sits "+
				strconv.FormatUint(uint64(depth), 10)+" below a tip of "+
				strconv.FormatUint(uint64(tip), 10)+", and "+
				strconv.FormatUint(uint64(cs.MinConfirmations), 10)+
				" is required (re-submit the same proof once it matures)")
	}
	return nil
}

// HandleConfirmSpend confirms a pending spend transaction by verifying its
// Merkle inclusion proof against the stored block headers, then promoting the
// unconfirmed change UTXOs at the specified output indices to the confirmed pool.
//
// This function has no access control by design: it is trustlessly permissionless
// because the caller must supply a valid SPV Merkle proof linking the transaction
// to a block header already accepted by the contract. Without a valid proof the
// call reverts, so no authorization check is needed.
func (cs *ContractState) HandleConfirmSpend(txData *VerificationRequest, indices []uint32) error {
	rawTx, err := txData.rawTx()
	if err != nil {
		return ce.WrapContractError(ce.ErrInput, err, "invalid raw tx")
	}
	if err := verifyTransaction(txData, rawTx); err != nil {
		return ce.Prepend(err, "error verifying transaction")
	}

	// VR2-06: a settle is as irreversible as a credit, so it waits for the same
	// depth.
	//
	// Settling deletes the spent inputs from the registry and promotes the
	// transaction's outputs. If that transaction is then reorged out, the contract
	// believes coins moved that did not: the inputs are gone from its books while
	// the coins still sit at the old address, so the generation reads as empty
	// while holding funds — a phantom that nothing in-band can reconcile. Waiting
	// the same MinConfirmations as a deposit makes the two sides of the ledger
	// equally hard to reorg.
	//
	// The wait is deliberately shorter than RedriveStaleBlocks. A settle waiting on
	// depth keeps its spend record live, so if the redrive window opened first an
	// operator could RBF a transaction Bitcoin has already mined — producing a
	// replacement that can never confirm because its inputs are spent. Keeping the
	// depth strictly inside the staleness window means the settle always resolves
	// before redrive becomes possible.
	if err := cs.requireConfirmationDepth(txData.BlockHeight, "spend"); err != nil {
		return err
	}

	var msgTx wire.MsgTx
	if err := msgTx.Deserialize(bytes.NewReader(rawTx)); err != nil {
		return ce.WrapContractError(ce.ErrInput, err, "could not deserialize transaction")
	}
	txId := msgTx.TxID()

	// BRK-4b (brick council FS-1/V-8): a confirm of an ALREADY-PENDING spend (in
	// the TxSpends registry) is EXEMPT from pause — it only reconciles an
	// already-authorized, already-broadcast spend and moves no new funds; freezing
	// it merely strands an in-flight migration/withdrawal. Any OTHER confirm stays
	// pause-gated.
	// L10-1 (FULL-PRUNED 2026-07-09): O(1) keyed check instead of an O(N) scan of the
	// permissionless-inflatable TxSpendsList — the "d-<txid>" signing-data record is
	// written/deleted in lockstep with the list entry (handlers.go / migration.go add
	// both; settle deletes both), so it IS the pending-spend membership. A flood of
	// pending unmaps can no longer make this pause-exempt check O(N). The "ms-"/"us-"
	// record checks below remain as defense-in-depth (never depend on a single record).
	isPending := false
	if d := sdk.StateGetObject(constants.TxSpendsPrefix + txId); d != nil && *d != "" {
		isPending = true
	}
	// BRK-1 (methodology M1/M4 S2-1, defense-in-depth): a migration sweep is ALSO
	// pause-exempt while its "ms-" record is live. updateUtxoSpends now preserves a
	// migration sweep's TxSpendsList entry (so this is normally already true), but check
	// the "ms-" record directly too — the pause-exempt guarantee for an in-flight sweep
	// must not depend on any single list staying intact.
	if !isPending {
		if ms := sdk.StateGetObject(constants.MigrationSweepPrefix + txId); ms != nil && *ms != "" {
			isPending = true
		}
	}
	// Guard 1 (delete-at-confirm unmap): an in-flight unmap is ALSO pause-exempt while its
	// "us-" record is live. Its txid normally stays in TxSpendsList (so isPending is already
	// true), but check the record directly too — the pause-exempt guarantee for settling an
	// already-broadcast withdrawal must not depend on any single list staying intact.
	if !isPending {
		if us := sdk.StateGetObject(constants.PendingUnmapPrefix + txId); us != nil && *us != "" {
			isPending = true
		}
	}
	// H-2: a member of an abandoned sweep that confirms late is an already-broadcast spend
	// too; settling it only restores backing, so it is pause-exempt like the ones above.
	saRaw := sdk.StateGetObject(constants.AbandonedSweepPrefix + txId)
	hasAbandonedSweep := saRaw != nil && *saRaw != ""
	if hasAbandonedSweep {
		isPending = true
	}
	if !isPending {
		if p := sdk.StateGetObject(constants.PausedKey); p != nil && *p != "" {
			return ce.NewContractError(ce.ErrTransaction, "contract is paused")
		}
	}
	// Reject an empty index set up front. A confirmSpend with no indices can
	// never promote a UTXO, so without this guard it would fall through to the
	// signing-data cleanup below and wipe a pending withdrawal's signing context
	// without confirming anything (permissionless griefing of an in-flight spend).
	if len(indices) == 0 {
		return ce.NewContractError(ce.ErrInput, "indices must be non-empty")
	}

	indexSet := make(map[uint32]struct{}, len(indices))
	for _, idx := range indices {
		indexSet[idx] = struct{}{}
	}

	promotedVouts := []uint32{}
	for i, entry := range cs.UtxoList {
		if entry.Id >= constants.UtxoConfirmedPoolStart {
			continue
		}
		utxo, err := loadUtxo(entry.Id)
		if err != nil {
			return err
		}
		if utxo.TxId != txId {
			continue
		}
		if _, ok := indexSet[utxo.Vout]; !ok {
			continue
		}
		// B-1 (council MED, HIGH ceiling): never re-id a UTXO reserved by an in-flight unmap.
		// The unmap's "us-" record references this input by its CURRENT id; re-iding it here
		// strands that unmap at settle (its recorded id vanishes) AND leaves the promoted id
		// unreserved → a later unmap double-selects the outpoint (debit-without-delivery for an
		// innocent user). Leave it unconfirmed + reserved; its own unmap deletes it at settleUnmap.
		// (Only reachable on the upgrade path — a fresh Guard-1 deploy creates no unconfirmed UTXOs.)
		if isUtxoReserved(cs.UtxoList[i].Id) {
			continue
		}
		newId, err := cs.allocateConfirmedId()
		if err != nil {
			return err
		}
		saveUtxo(newId, utxo)
		sdk.StateDeleteObject(getUtxoKey(cs.UtxoList[i].Id))
		cs.UtxoList[i].Id = newId
		promotedVouts = append(promotedVouts, utxo.Vout)
	}

	// A delete-at-confirm spend (migration sweep "ms-" / unmap "us-") indexes NOTHING at
	// build, so the promotion loop above is a no-op for it by design and promotedVouts is
	// legitimately empty. Deciding "nothing matched" on promotedVouts alone therefore aborts
	// before the settle branches below can ever run — on a fresh deploy (which creates no
	// unconfirmed UTXOs at all) that makes settleMigrationSweep/settleUnmap unreachable and
	// strands every sweep and withdrawal. Only treat an empty promotion as a griefing/no-op
	// confirm when there is ALSO no pending spend record to settle.
	//
	// INTEGRATION NOTE: upstream's guard is kept verbatim in meaning. The two records
	// are read into locals here rather than re-read inside the settle branches below,
	// because those branches need the record CONTENTS anyway and re-reading state in a
	// gas-metered contract is pure waste. hasSettleRecord is exactly the disjunction
	// upstream computed, so the guard's behaviour is unchanged.
	msRaw := sdk.StateGetObject(constants.MigrationSweepPrefix + txId)
	hasMigrationSweep := msRaw != nil && *msRaw != ""
	usRaw := sdk.StateGetObject(constants.PendingUnmapPrefix + txId)
	hasPendingUnmap := usRaw != nil && *usRaw != ""
	hasSettleRecord := hasMigrationSweep || hasPendingUnmap || hasAbandonedSweep
	// Only delete the pending spend's signing data once at least one of its
	// unconfirmed outputs has actually been promoted to the confirmed pool. If
	// nothing matched (empty/non-matching indices, or the outputs are no longer
	// present), leave the signing data intact so the withdrawal stays recoverable
	// rather than being silently stranded (upstream BTC-L-CONFIRMSPEND).
	if len(promotedVouts) == 0 && !hasSettleRecord {
		return ce.NewContractError(ce.ErrInput, "no unconfirmed outputs matched the provided indices")
	}
	// D-1/C-1 (council HIGH): a promoted output belongs to this confirmed tx (txId) at this
	// block; record it observed so topUp cannot double-credit a legacy unconfirmed change
	// promoted on the upgrade path.
	if len(promotedVouts) > 0 {
		if err := markOutpointsObserved(txData.BlockHeight, txId, promotedVouts); err != nil {
			return err
		}
	}

	// BRK-1 (delete-at-confirm migration settle): if this confirmed tx is a migration
	// sweep (it has an "ms-"+txId record), perform the atomic swap HandleMigrateVault
	// deferred — index the swept output(s) to the successor, delete the swept inputs, and
	// debit the reserved miner fee — under the SPV proof verified above. A normal unmap has
	// no "ms-" record and skips this entirely; a migration sweep indexed NOTHING at build,
	// so the promotion loop above is a no-op for it (they never touch the same UTXOs).
	// A migration sweep is always in the TxSpends registry, so isPending==true above → this
	// settle is pause-EXEMPT (BRK-4b): pausing must not strand an already-broadcast sweep.
	// An unmap ("us-") and a migration sweep ("ms-") never share a txid, so at most one of
	// the two settle paths fires. settledInputs captures the confirmed record's input set —
	// the L7-01 spend-group key used for the group-aware cleanup below.
	var settledInputs []uint16
	if hasMigrationSweep {
		rec, err := UnmarshalMigrationSweep([]byte(*msRaw))
		if err != nil {
			return ce.NewContractError(ce.ErrStateAccess, "error decoding migration sweep record: "+err.Error())
		}
		if err := cs.settleMigrationSweep(&msgTx, rec, txData.BlockHeight); err != nil {
			return err
		}
		settledInputs = rec.InputIds
	}

	// H-2: a member of an abandoned sweep confirmed after all. Its "ms-" record is gone, so
	// the branch above did not run; settle it against its "sa-" record instead.
	if hasAbandonedSweep {
		ab, err := UnmarshalAbandonedSweep([]byte(*saRaw))
		if err != nil {
			return ce.NewContractError(ce.ErrStateAccess, "error decoding abandoned sweep record: "+err.Error())
		}
		if err := cs.settleAbandonedSweep(&msgTx, ab, txData.BlockHeight); err != nil {
			return err
		}
	}

	// Guard 1 (delete-at-confirm unmap settle): if this confirmed tx has a "us-" record,
	// perform the finish HandleUnmap deferred — index the change output(s) as confirmed, delete
	// the swept inputs, clear their reservations — under the SPV proof verified above.
	// Pause-EXEMPT (isPending is true for an in-flight unmap).
	if hasPendingUnmap {
		rec, err := UnmarshalPendingUnmap([]byte(*usRaw))
		if err != nil {
			return ce.NewContractError(ce.ErrStateAccess, "error decoding pending unmap record: "+err.Error())
		}
		if err := cs.settleUnmap(&msgTx, rec, txData.BlockHeight); err != nil {
			return err
		}
		settledInputs = rec.InputIds
		// L7-01 unmap re-drive refund (H1/P2): a re-drive CHARGED FeeSupply down to the group's
		// HighestFee (the priciest replacement); refund the difference vs the fee the ACTUALLY-
		// confirmed member paid, so I1 holds whether the priciest replacement or a cheaper member
		// (e.g. the original) confirms. Group-of-one (no re-drive) → no group → no refund
		// (settleUnmap already balances). Only UNMAP re-drives charge at build; this branch runs
		// only for an unmap confirm, so the group is always an unmap group (sweeps reserve+debit).
		if graw := sdk.StateGetObject(spendGroupKey(rec.InputIds)); graw != nil && *graw != "" {
			if g, gerr := UnmarshalSpendGroup([]byte(*graw)); gerr == nil && g.HighestFee > rec.BtcFee {
				refunded, aerr := safeAdd64(cs.Supply.FeeSupply, g.HighestFee-rec.BtcFee)
				if aerr != nil {
					return ce.WrapContractError(ce.ErrArithmetic, aerr, "unmap re-drive fee refund overflow")
				}
				cs.Supply.FeeSupply = refunded
			}
		}
	}

	// L7-01 group-aware cleanup: clear the confirmed member AND every RBF replacement sharing
	// its reserved inputs (the spend group) + the group object, atomically — the H2 guarantee
	// (a dangling sibling would re-arm the NN#3 freeze and be uncleanable). LAZY: with no
	// re-drive the group object is absent → a group-of-one, byte-identical to the pre-L7-01
	// per-txid cleanup. If NO pending record settled (idempotent replay / a confirm of a
	// non-vault-spend tx) there is no group key → clean only this txid's stray signing data.
	if len(settledInputs) > 0 {
		cs.clearSpendGroup(txId, settledInputs)
	} else {
		sdk.StateDeleteObject(constants.TxSpendsPrefix + txId)
		cs.TxSpendsList = removeTxid(cs.TxSpendsList, txId)
	}

	// WQ-1: a settle is what frees held coins (a sweep's output is now on the active
	// generation, an unmap's change is a new coin, its inputs are no longer reserved), so
	// queued withdrawals get them first, oldest first. Last, after the settle is complete,
	// and it never fails the settle: a withdrawal that cannot be built stays queued.
	cs.drainUnmapQueue(constants.MaxQueuePlansPerSettle)

	return nil
}

// settleUnmap performs the delete-at-confirm finish for an unmap (Guard 1), called from
// HandleConfirmSpend under the tx's already-verified SPV proof: delete the swept inputs
// (kept registered + reserved since build), index the change output(s) as CONFIRMED, and
// clear the per-input reservations. NO Supply mutation — the balance debit + FeeSupply
// (vscFee) credit already happened at BUILD (HandleUnmap); keeping the inputs registered
// made the vault temporarily OVER-collateralised, and this step rebalances Σ(UTXO) exactly.
// NO fee-equality assert (council F2): a no-change / dust-burn unmap legitimately has a real
// miner fee larger than any recorded estimate, so an equality assert would brick a valid
// withdrawal. Correctness rests on (1) the txid binds this SPV-proven tx to the record
// (HandleConfirmSpend looked up "us-"+txId by the confirmed tx's OWN id), so its outputs are
// exactly the ones we built; (2) the change is identified by the record's ChangeAddress
// (To != ChangeAddress enforced at build), tagged ChangeGen so it stays spendable across a
// rotation, capped at MaxUtxoAmount; (3) fail-closed if any recorded input already left the
// registry (idempotent replay / corrupt state) BEFORE any mutation.
func (cs *ContractState) settleUnmap(msgTx *wire.MsgTx, rec *PendingUnmap, blockHeight uint32) error {
	// Idempotency / corruption guard: every recorded input still registered (fail-closed,
	// before any mutation — never double-settle). Also sum the swept input amounts for the
	// conservation sanity assert below (council B-2: the migration settle twin carries one).
	var inputTotal int64
	for _, id := range rec.InputIds {
		found := false
		for i := range cs.UtxoList {
			if cs.UtxoList[i].Id == id {
				var aerr error
				inputTotal, aerr = safeAdd64(inputTotal, cs.UtxoList[i].Amount)
				if aerr != nil {
					return ce.WrapContractError(ce.ErrArithmetic, aerr, "unmap settle input total overflow")
				}
				found = true
				break
			}
		}
		if !found {
			return ce.NewContractError(ce.ErrStateAccess, "unmap settle input missing from registry")
		}
	}

	// Index the change output(s) (paying ChangeAddress, tagged ChangeGen, capped at
	// MaxUtxoAmount) as CONFIRMED. Reuses indexMigrationOutputs — identical shape (match one
	// vault address, cap, tag a generation); the user destination output (To != ChangeAddress)
	// is skipped, and a no-change unmap yields zero here (valid: everything went to
	// destination + miner fee).
	changeUtxos, err := indexMigrationOutputs(msgTx, rec.ChangeAddress, cs.NetworkParams, rec.ChangeGen)
	if err != nil {
		return err
	}

	// Conservation sanity (council B-2, defense-in-depth like settleMigrationSweep): the change
	// returned to the vault can never exceed the swept inputs — the difference funds the user
	// output + miner fee. Fail-closed on gross corruption. NOT an equality assert: a no-change /
	// dust-burn unmap legitimately pays a miner fee larger than any recorded estimate (council
	// F2), so equality would brick a valid withdrawal.
	var changeTotal int64
	for _, u := range changeUtxos {
		changeTotal, err = safeAdd64(changeTotal, u.Amount)
		if err != nil {
			return ce.WrapContractError(ce.ErrArithmetic, err, "unmap settle change total overflow")
		}
	}
	if changeTotal > inputTotal {
		return ce.NewContractError(ce.ErrTransaction, "unmap settle change exceeds swept inputs")
	}

	observedVouts := make([]uint32, 0, len(changeUtxos))
	for _, u := range changeUtxos {
		newId, aerr := cs.allocateConfirmedId()
		if aerr != nil {
			return aerr
		}
		cs.UtxoList = append(cs.UtxoList, UtxoRegistryEntry{Id: newId, Amount: u.Amount})
		saveUtxo(newId, u)
		observedVouts = append(observedVouts, u.Vout)
	}
	// D-1/C-1 (council HIGH): record the indexed change output(s) in the observed list so a
	// later topUpFeeReserve of the same outpoint cannot double-credit it (the change pays the
	// untagged vault address, byte-identical to a fee-reserve deposit).
	if err := markOutpointsObserved(blockHeight, msgTx.TxID(), observedVouts); err != nil {
		return err
	}

	// Delete the swept inputs + clear their reservations (paired — so a later recycled
	// confirmed id can never inherit a stale reservation).
	for _, id := range rec.InputIds {
		cs.UtxoList = slices.DeleteFunc(cs.UtxoList, func(e UtxoRegistryEntry) bool { return e.Id == id })
		sdk.StateDeleteObject(getUtxoKey(id))
		unreserveUtxo(id)
	}
	return nil
}

// handles a transfer where funds are drawn from the caller
func HandleTransfer(instructions *TransferParams) error {
	env := sdk.GetEnv()
	err := checkAuth(env)
	if err != nil {
		return err
	}
	amount, err := strconv.ParseInt(instructions.Amount, 10, 64)
	if err != nil {
		return ce.WrapContractError(ce.ErrInput, err, "invalid amount value")
	}
	if amount <= 0 {
		return ce.NewContractError(ce.ErrInput, "amount must be positive")
	}

	to := btcAccount(instructions.To)
	if sdk.VerifyAddress(to) == "unknown" {
		return ce.NewContractError(ce.ErrInput, "invalid recipient address \""+instructions.To+"\"")
	}
	instructions.To = to

	from := instructions.From
	if from == "" {
		from = env.Caller.String()
	}
	err = checkAndDeductBalance(env, from, amount)
	if err != nil {
		return err
	}

	recipientBal := getAccBal(instructions.To)

	newBal, err := safeAdd64(recipientBal, amount)
	if err != nil {
		return ce.WrapContractError(ce.ErrArithmetic, err, "error incrementing user balance")
	}
	setAccBal(instructions.To, newBal)

	sdk.Log(createTransferLog(from, instructions.To, amount))

	return nil
}

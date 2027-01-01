package mapping

import (
	"btc-mapping-contract/contract/constants"
	ce "btc-mapping-contract/contract/contracterrors"
	"btc-mapping-contract/sdk"
	"bytes"
	"cmp"
	"slices"
	"strconv"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// migration.go — S2 fund migration (sweep) builder. Moves a superseded generation's
// UTXOs to the successor (active) generation's vault address, so the old key can later
// be destroyed (S5). The sweep is SIGNED by the retiring generation's keys (per input,
// via addInputsWithWitnesses) but PAYS the SUCCESSOR — the contract is consensus-
// re-executed, so the output-scoping assertion here (NN#1 Layer-1) is consensus-valid.

// getMigrationInputs returns up to MaxMigrationInputs CONFIRMED UTXOs of generation
// `gen`, their total value, and whether MORE confirmed UTXOs of that gen remain beyond
// the cap (so the caller drains it in successive tranches — the C-F brick fix). It is
// confirmed-only (THORChain guard: unconfirmed change from an in-flight tranche is swept
// once it confirms). Deterministic: iterates the registry (cs.UtxoList) in slice order.
// VR2-26: run the selection CONFIRMED-POOL FIRST, then fall back to the unconfirmed pool
// only if the confirmed pass found nothing for this generation.
//
// The confirmed-only rule strands legacy funds permanently. A v1 unmap's CHANGE output was
// allocated from the UNCONFIRMED pool (v1 handlers.go allocateUnconfirmedId) and promoted to
// the confirmed pool by confirmSpend. Any change output that never got promoted keeps a low
// id forever, and once its block passes MaxBlockRetention the header is gone and confirmSpend
// can NEVER promote it. The v1->v2 fold does not rescue it either: main.go only remaps ids
// at or above OldUtxoConfirmedPoolStart.
//
// Such a UTXO is then invisible to migration, so its generation can never drain,
// AnyFundedSupersededGen (NN#3) stays true forever, every later createKey is refused and the
// committee's bonds stay locked. On live mainnet this is 34 of 41 UTXOs holding 5,410,038 of
// 6,176,311 sats - 87.6% of the vault - all verified unspent on Bitcoin and all confirmed at
// heights already below the retention floor. Reproduced end to end by F21's upgrade path.
//
// Admitting them is ALIGNMENT, not a new trust assumption: selectUtxos (unmapping.go) already
// spends unconfirmed-pool entries as a last resort when the confirmed set cannot cover a
// withdrawal. Migration was the only consumer refusing what the withdrawal path already
// accepts, and that asymmetry is the defect.
//
// The fallback is deliberately LAST-RESORT, mirroring selectUtxos: while a generation has any
// selectable confirmed input, behaviour is byte-identical to before. Only a generation that
// would otherwise be permanently stuck reaches the second pass. A phantom low-id entry (one
// whose transaction never actually confirmed) can at worst produce a sweep Bitcoin will not
// accept, which BRK-1 delete-at-confirm leaves fully recoverable - strictly better than funds
// that are unreachable by construction.
func (cs *ContractState) getMigrationInputs(gen uint32, excluded map[uint16]struct{}, maxTrancheValue int64) (inputIds []uint16, total int64, moreRemain bool, err error) {
	inputIds, total, moreRemain, err = cs.gatherMigrationInputs(gen, excluded, maxTrancheValue, true, false)
	if err != nil {
		return inputIds, total, moreRemain, err
	}
	if len(inputIds) > 0 {
		// H-2: a confirmed tranche that cannot be built even at the minimum fee rate would
		// be selected again on every call and abort, and the legacy entries behind it would
		// never be reached. Sweep a legacy entry first when there is one; the confirmed
		// dust is left for the dust write-off once nothing sweepable remains.
		if trancheBuildableAtMinFee(cs.trancheAmounts(inputIds)) {
			return inputIds, total, moreRemain, nil
		}
		legacyIds, legacyTotal, legacyMore, lerr := cs.gatherLegacyInputs(gen, excluded, maxTrancheValue)
		if lerr != nil || len(legacyIds) == 0 {
			return inputIds, total, moreRemain, lerr
		}
		return legacyIds, legacyTotal, legacyMore, nil
	}
	// Nothing selectable in the confirmed pool for this generation: it is stuck unless the
	// legacy unconfirmed-pool entries are admitted.
	return cs.gatherLegacyInputs(gen, excluded, maxTrancheValue)
}

// gatherLegacyInputs picks the next legacy tranche: the first legacy entry that can pay
// for its own sweep at the minimum fee rate, and only when there is none, the first
// legacy entry at all.
//
// MIG-LEGACY-DUST-1 (testnet 2026-10-06): the legacy pass took the first legacy entry in
// registry order. When that entry could not pay for its own sweep (636 sats on the shared
// testnet vault), migrateVault refused, and the dust write-off refused too because other
// legacy entries ARE sweepable (residualStuckAtMinFee): the generation could never drain.
// Mainnet's 587-sat legacy entry sits 30th of 43, ahead of legacy entries holding about
// 1,056,000 sats. Skipping it lets those drain first; once only entries that cannot pay
// for their own sweep remain, the fallback selects one, migrateVault refuses it as too
// small, and writeOffDust (which then finds no sweepable legacy entry) writes it off.
func (cs *ContractState) gatherLegacyInputs(gen uint32, excluded map[uint16]struct{}, maxTrancheValue int64) (inputIds []uint16, total int64, moreRemain bool, err error) {
	inputIds, total, moreRemain, err = cs.gatherMigrationInputs(gen, excluded, maxTrancheValue, false, true)
	if err != nil || len(inputIds) > 0 {
		return inputIds, total, moreRemain, err
	}
	return cs.gatherMigrationInputs(gen, excluded, maxTrancheValue, false, false)
}

// trancheAmounts returns the registry amounts of the given ids, in the given order.
func (cs *ContractState) trancheAmounts(ids []uint16) []int64 {
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		for _, e := range cs.UtxoList {
			if e.Id == id {
				out = append(out, e.Amount)
				break
			}
		}
	}
	return out
}

// gatherMigrationInputs is one selection pass. confirmedOnly restricts it to the confirmed
// pool; false admits legacy unconfirmed-pool ids as well. Every other rule is identical, so
// the two passes cannot drift apart.
func (cs *ContractState) gatherMigrationInputs(gen uint32, excluded map[uint16]struct{}, maxTrancheValue int64, confirmedOnly bool, sweepableLegacyOnly bool) (inputIds []uint16, total int64, moreRemain bool, err error) {
	// Largest first (migrateTranche).
	order := slices.Clone(cs.UtxoList)
	slices.SortStableFunc(order, func(a, b UtxoRegistryEntry) int { return cmp.Compare(b.Amount, a.Amount) })
	for _, entry := range order {
		if confirmedOnly && entry.Id < constants.UtxoConfirmedPoolStart {
			continue
		}
		// H-2: the legacy pass takes legacy entries only. It runs when nothing confirmed of
		// this generation is selectable, or when the confirmed tranche cannot be built at the
		// minimum fee (getMigrationInputs), and must not pick that tranche up again.
		if !confirmedOnly && entry.Id >= constants.UtxoConfirmedPoolStart {
			continue
		}
		// BRK-1 (delete-at-confirm): the swept inputs of an in-flight sweep STAY in the
		// registry until that sweep confirms, so they must be EXCLUDED here — otherwise a
		// later tranche or a retry would re-select and double-sweep an input already
		// committed to a pending sweep (an unsatisfiable double-spend that could never
		// confirm, stranding the tranche). The exclusion set is the union of every
		// pending "ms-" record's InputIds (built once in pendingMigrationState).
		if _, inflight := excluded[entry.Id]; inflight {
			continue
		}
		// Guard 1 cross-path exclusion: also skip a UTXO reserved by an in-flight UNMAP. An
		// unmap selects ACTIVE-gen inputs (D-1); if that generation RETIRES while the unmap is
		// still unconfirmed, this now-superseded gen's migration must NOT sweep the reserved
		// input — else the sweep and the still-pending unmap double-spend it (one confirms, the
		// other strands: a user debit-without-delivery if the sweep wins, or a wedged sweep if
		// the unmap wins). A per-candidate marker read (NOT a PendingUnmaps scan) keeps this
		// O(tranche candidates) so an unprivileged unmap flood can never gas-DoS rotation
		// (preserves the BRK-1 council A-1 bounded-scan property). settleUnmap clears it.
		if isUtxoReserved(entry.Id) {
			continue
		}
		utxo, lerr := loadUtxo(entry.Id)
		if lerr != nil {
			return nil, 0, false, lerr
		}
		if utxo.Generation != gen {
			continue
		}
		// MIG-LEGACY-DUST-1: in the first legacy pass, pass over an entry that cannot pay
		// for its own sweep (gatherLegacyInputs).
		if !confirmedOnly && sweepableLegacyOnly && !trancheBuildableAtMinFee([]int64{entry.Amount}) {
			continue
		}
		if len(inputIds) >= constants.MaxMigrationInputs {
			moreRemain = true
			break
		}
		// H-2 (VR2-27): legacy entries predate the SPV-indexed registry, and one that does not
		// exist on Bitcoin makes its sweep unconfirmable forever. One per tranche confines it
		// to its own sweep, which HandleAbandonStuckSweep can then retire.
		if !confirmedOnly && len(inputIds) >= constants.MaxLegacyInputsPerTranche {
			moreRemain = true
			break
		}
		// Value cap (money-math lens pre-mortem): keep the tranche total ≤ MaxUtxoAmount so
		// every sweep output fits the uint48 registry, even a single one (matches the L-1
		// change cap). Without this, a tranche summing above MaxUtxoAmount could never
		// index its own output → that generation could never drain (a brick). Each deposit
		// is itself ≤ MaxUtxoAmount, so stopping here always leaves ≥1 input = a buildable
		// tranche; the overflow input drains in the next tranche.
		if len(inputIds) > 0 && total+entry.Amount > maxTrancheValue {
			moreRemain = true
			break
		}
		inputIds = append(inputIds, entry.Id)
		total, err = safeAdd64(total, entry.Amount)
		if err != nil {
			return nil, 0, false, ce.WrapContractError(ce.ErrArithmetic, err, "migration input total overflow")
		}
	}
	return inputIds, total, moreRemain, nil
}

// AnyFundedSupersededGen reports whether any RETIRING or DRAINING generation still holds
// a registry UTXO — the NN#3 gate ("no rotation N+1 while gen N is funded", S2-close
// completeness F-1). Loads the vault list + the UTXO registry and scans. Genesis / a
// clean rotation (no superseded gens, or all drained) → false. Registry-based (S5 hardens
// the emptiness check with an SPV zero-L1 proof). Deterministic: slice scans + keyed
// loads, no map ranging.
func AnyFundedSupersededGen() (bool, error) {
	vaults, _, _, err := LoadVaultState()
	if err != nil {
		return false, err
	}
	var superseded []uint32
	for i := range vaults {
		// Every non-active fund-holding status (Retiring/Draining/INACTIVE). S5 added
		// INACTIVE to the matchable set, so a late deposit can re-fund an emptied gen;
		// the NN#3 "no new rotation while a superseded gen is funded" gate must SEE that
		// gen (S5 council MED — else the owner could rotate while an INACTIVE gen holds
		// funds, piling up funded old keys = the reconstruction surface NN#3 exists to
		// prevent). Keep in lock-step with isFundHoldingStatus and the unmap hasSuperseded.
		if vaults[i].Status == VaultStatusRetiring || vaults[i].Status == VaultStatusDraining ||
			vaults[i].Status == VaultStatusInactive {
			// Late payments do not count here. Same rule as the EVM bridge.
			if holdsLateOnly(&vaults[i]) {
				continue
			}
			superseded = append(superseded, vaults[i].Generation)
		}
	}
	if len(superseded) == 0 {
		return false, nil
	}
	utxoState := sdk.StateGetObject(constants.UtxoRegistryKey)
	if len(*utxoState) == 0 {
		return false, nil
	}
	utxos, err := UnmarshalUtxoRegistry([]byte(*utxoState))
	if err != nil {
		return false, ce.NewContractError(ce.ErrStateAccess, "error decoding utxo registry: "+err.Error())
	}
	for i := range utxos {
		utxo, lerr := loadUtxo(utxos[i].Id)
		if lerr != nil {
			return false, lerr
		}
		for _, g := range superseded {
			if utxo.Generation == g {
				return true, nil
			}
		}
	}
	return false, nil
}

// assertOutputsPaySuccessor verifies EVERY output of a sweep pays the successor vault's
// script (NN#1 Layer-1). A migration must never route funds anywhere but the successor;
// because the contract is consensus-re-executed, this assertion is consensus-validated
// even before the node-side output-scoped signing (S3) lands.
func assertOutputsPaySuccessor(tx *wire.MsgTx, successorScript []byte) error {
	if len(tx.TxOut) == 0 {
		return ce.NewContractError(ce.ErrTransaction, "migration tx has no outputs")
	}
	for _, out := range tx.TxOut {
		if !bytes.Equal(out.PkScript, successorScript) {
			return ce.NewContractError(ce.ErrTransaction, "migration output does not pay the successor vault (NN#1)")
		}
	}
	return nil
}

// migrationOutputCount is how many equal coins a sweep of `inputs` UTXOs worth `total`
// pays the successor (SWEEP-SPLIT): at most MaxMigrationOutputs, never more than it spends,
// and none planned below MinMigrationOutputValue. Deterministic in the recorded inputs, so a
// re-drive rebuilds the same shape.
func migrationOutputCount(inputs int, total int64) int {
	k := inputs
	if k > constants.MaxMigrationOutputs {
		k = constants.MaxMigrationOutputs
	}
	if byValue := total / constants.MinMigrationOutputValue; int64(k) > byValue {
		k = int(byValue)
	}
	if k < 1 {
		k = 1
	}
	return k
}

// buildMigrationTransaction builds a sweep spending `inputs` (all of the retiring gen)
// and paying the entire value, minus the miner fee, to migrationOutputCount equal outputs
// at successorAddress (the active generation's vault address). Does NOT request signing.
func (cs *ContractState) buildMigrationTransaction(inputs []*Utxo, totalInputs int64, successorAddress string, prevFee int64) (*wire.MsgTx, map[int][]byte, int64, error) {
	tx := wire.NewMsgTx(wire.TxVersion)
	witnessScripts, err := cs.addInputsWithWitnesses(tx, inputs)
	if err != nil {
		return nil, nil, 0, err
	}

	successorAddr, err := btcutil.DecodeAddress(successorAddress, cs.NetworkParams)
	if err != nil {
		return nil, nil, 0, ce.WrapContractError(ce.ErrInput, err, "error decoding successor address")
	}
	successorScript, err := txscript.PayToAddrScript(successorAddr)
	if err != nil {
		return nil, nil, 0, err
	}

	// Sweep outputs. Provisional value = total for size estimation (the value field width
	// is fixed, so setting the final values below does not change tx size).
	sweepOuts := make([]*wire.TxOut, migrationOutputCount(len(inputs), totalInputs))
	for i := range sweepOuts {
		sweepOuts[i] = wire.NewTxOut(totalInputs, successorScript)
		tx.AddTxOut(sweepOuts[i])
	}

	fee, err := cs.calculateSegwitFee(int64(tx.SerializeSize()), witnessScripts)
	if err != nil {
		return nil, nil, 0, err
	}
	// L7-01 re-drive floor: when re-building a STUCK sweep (prevFee>0), the replacement must
	// out-fee the original by at least the BIP-125 rule-4 incremental relay fee, else mempools
	// reject the replacement. minBump = RedriveIncRelayFeeRate * vSize (vSize = fee/rate, exact
	// since calculateSegwitFee returns vSize*rate). newFee = max(current oracle fee, prevFee +
	// minBump) so it works whether the fee spike persists (oracle fee already high) or eased
	// (floor forces the bump). Normal migrate passes prevFee=0 → no floor → byte-identical.
	if prevFee > 0 {
		rate := clampedFeeRate(cs.Supply.BaseFeeRate)
		minBump, mErr := safeMultiply64(constants.RedriveIncRelayFeeRate, fee/rate) // cold-scan F
		if mErr != nil {
			return nil, nil, 0, ce.WrapContractError(ce.ErrArithmetic, mErr, "re-drive minBump overflow")
		}
		if minBump < 1 {
			minBump = 1
		}
		minReplaceFee, aerr := safeAdd64(prevFee, minBump)
		if aerr != nil {
			return nil, nil, 0, ce.WrapContractError(ce.ErrArithmetic, aerr, "re-drive min replacement fee overflow")
		}
		if fee < minReplaceFee {
			fee = minReplaceFee
		}
	}
	// V5-4 (migration-fee sanity ceiling): a rogue/glitched oracle BaseFeeRate (already
	// clamped to MaxBaseFeeRate) must not burn most of a tranche on miner fees. Reject a
	// sweep whose fee exceeds half the tranche value — fail-safe (the gen keeps these
	// UTXOs, recoverable; abort leaves no state change). For a re-drive this is ALSO the
	// affordability gate: a bump that can't fit under the ceiling routes to the dust residual.
	if fee > totalInputs/2 {
		// VR2-11: rather than deferring indefinitely, retry at the highest rate the
		// ceiling actually allows.
		//
		// The old behaviour deadlocked a whole class of residuals. A tranche whose
		// sweep is affordable at the protocol minimum but not at a spiked oracle rate
		// was deferred here, while write-off correctly declined to touch it (it IS
		// sweepable at the minimum), so nothing moved until fees happened to fall —
		// and meanwhile NN#3 blocked every rotation and the committee's bond stayed
		// locked. Nobody had to attack anything; a fee spike was enough.
		//
		// The rate is DERIVED, never chosen: the largest rate whose fee fits under the
		// same ceiling. So this does not weaken V5-4 — the fee still never exceeds
		// half the tranche, which is exactly the protection V5-4 exists to give. It
		// only stops the contract insisting on the oracle's rate when a lower one
		// would clear the same bar. Paying under the going rate means slower
		// confirmation, which is what the re-drive path is for.
		//
		// Redrives are excluded: a replacement must out-fee its original, so lowering
		// the rate there is meaningless, and the existing defer is the right answer.
		if prevFee > 0 {
			return nil, nil, 0, ce.NewContractError(ce.ErrTransaction, "migration fee exceeds half the tranche value — sweep deferred")
		}
		oracleRate := clampedFeeRate(cs.Supply.BaseFeeRate)
		vSize := fee / oracleRate // exact: calculateSegwitFee returns vSize*rate
		affordableRate := int64(0)
		if vSize > 0 {
			affordableRate = (totalInputs / 2) / vSize
		}
		if affordableRate < 1 {
			// Unaffordable even at the protocol minimum. This is the genuinely stuck
			// residual, and it is write-off's to judge, not this builder's.
			return nil, nil, 0, ce.NewContractError(ce.ErrTransaction, "migration fee exceeds half the tranche value even at the minimum rate — sweep deferred")
		}
		reducedFee, rErr := calculateSegwitFeeAt(affordableRate, int64(tx.SerializeSize()), witnessScripts)
		if rErr != nil {
			return nil, nil, 0, rErr
		}
		if reducedFee > totalInputs/2 {
			// Belt and braces: the ceiling is the invariant, not the arithmetic above.
			return nil, nil, 0, ce.NewContractError(ce.ErrTransaction, "migration fee exceeds half the tranche value — sweep deferred")
		}
		sdk.Log("migrate-fee-reduced|rate=" + strconv.FormatInt(affordableRate, 10) +
			"|oracle=" + strconv.FormatInt(oracleRate, 10))
		fee = reducedFee
	}
	sendAmount, err := safeSubtract64(totalInputs, fee)
	if err == nil && sendAmount <= dustThreshold && prevFee == 0 {
		// VR2-11 for the dust floor: a tranche whose output clears dust at a lower rate
		// but not at the oracle's is swept at the highest rate that leaves more than dust,
		// instead of wedging every legacy entry behind it until fees fall.
		vSize, vErr := calculateSegwitFeeAt(1, int64(tx.SerializeSize()), witnessScripts)
		if vErr != nil {
			return nil, nil, 0, vErr
		}
		if vSize > 0 {
			if dustRate := (totalInputs - dustThreshold - 1) / vSize; dustRate >= 1 {
				reducedFee, rErr := calculateSegwitFeeAt(dustRate, int64(tx.SerializeSize()), witnessScripts)
				if rErr != nil {
					return nil, nil, 0, rErr
				}
				if reducedFee < fee {
					sdk.Log("migrate-fee-reduced|rate=" + strconv.FormatInt(dustRate, 10) +
						"|oracle=" + strconv.FormatInt(clampedFeeRate(cs.Supply.BaseFeeRate), 10))
					fee = reducedFee
					sendAmount = totalInputs - fee
				}
			}
		}
	}
	if err != nil || sendAmount <= dustThreshold {
		// V-1 dust residual: a tranche too small to cover its own sweep fee can't be
		// migrated economically — abort (the retiring gen keeps these UTXOs, fully
		// recoverable). Dust-burn / reserve-subsidy handling is deferred (S2.4/S5).
		return nil, nil, 0, ce.NewContractError(ce.ErrBalance, "migration tranche value too small to cover the sweep fee")
	}
	share := sendAmount / int64(len(sweepOuts))
	for _, out := range sweepOuts {
		out.Value = share
	}
	sweepOuts[0].Value += sendAmount - share*int64(len(sweepOuts))

	// NN#1 Layer-1 (consensus-re-executed): every output MUST pay the successor.
	if aerr := assertOutputsPaySuccessor(tx, successorScript); aerr != nil {
		return nil, nil, 0, aerr
	}
	return tx, witnessScripts, fee, nil
}

// HandleMigrateVault sweeps one or more tranches (MIG-PAR) of a retiring/draining
// generation's UTXOs to the active successor vault. Returns the first tranche's txid (or a
// benign "nothing to migrate" status). Never touches the active vault's funds; never sweeps to anything but the
// consensus-derived successor address (NN#1). Any failure aborts the whole tx, so the
// retiring gen keeps its UTXOs, fully recoverable (never-brick).
func (cs *ContractState) HandleMigrateVault() (string, error) {
	// The generation to drain: a RETIRING gen (first tranche) or a DRAINING gen (a later
	// tranche). NEVER the active vault — funds only ever move OUT of a superseded gen.
	// SHADOW R0: target only a FUNDED superseded gen. An EMPTY one earlier in the registry
	// must never shadow a FUNDED later gen of the same status, else the funded gen never
	// drains (migrate silently no-ops on the empty one every call). "funded" (fundedGenerations,
	// the SAME emptiness predicate ReconcileRetiringVaults uses) == has >=1 registry UTXO, a
	// superset of "has selectable inputs", so a gen whose inputs are all mid-sweep is still
	// selected and handled as before (drain one gen at a time, oldest first).
	//
	// Classify funded gens by scanning the UTXO registry ONLY when >1 superseded
	// (Retiring/Draining) gen exists -- a shadow needs two such gens, an empty one before a
	// funded one. The common case (<=1 superseded gen) keeps the pre-fix selection and pays NO
	// registry scan, so migrate's RC ceiling is unchanged on the normal rotation path (no new
	// BOT-RC-1 stall surface; the scan is one state read per registry entry). A skipped scan leaves
	// `funded` nil, which firstFundedVaultWithStatus treats as "all gens funded" -- i.e. the
	// original firstVaultWithStatus behavior.
	var funded map[uint32]bool
	if countVaultsWithStatus(cs.Vaults, VaultStatusRetiring)+countVaultsWithStatus(cs.Vaults, VaultStatusDraining) > 1 {
		// A coin already in a sweep does not count.
		excluded, _, ferr := cs.pendingMigrationState()
		if ferr != nil {
			return "", ferr
		}
		funded, ferr = fundedGenerations(excluded)
		if ferr != nil {
			return "", ferr
		}
	}
	targetIdx := firstFundedVaultWithStatus(cs.Vaults, VaultStatusRetiring, funded)
	if targetIdx < 0 {
		targetIdx = firstFundedVaultWithStatus(cs.Vaults, VaultStatusDraining, funded)
	}
	if targetIdx < 0 {
		// No FUNDED superseded gen to drain. Preserve the EXISTING terminal semantics: a hard
		// error only when there is NO superseded gen at all, otherwise the benign
		// "nothing to migrate" (an empty superseded gen stays fund-holding by design,
		// matchable for late deposits; ReconcileRetiringVaults finalizes it to INACTIVE, R1).
		anyIdx := firstVaultWithStatus(cs.Vaults, VaultStatusRetiring)
		if anyIdx < 0 {
			anyIdx = firstVaultWithStatus(cs.Vaults, VaultStatusDraining)
		}
		if anyIdx < 0 {
			return "", ce.NewContractError(ce.ErrTransaction, "no retiring or draining vault to migrate")
		}
		return "nothing to migrate for generation " + strconv.FormatUint(uint64(cs.Vaults[anyIdx].Generation), 10), nil
	}
	targetGen := cs.Vaults[targetIdx].Generation

	// The successor is the single ACTIVE vault — never sweep to nowhere (never-brick).
	activeIdx := firstVaultWithStatus(cs.Vaults, VaultStatusActive)
	if activeIdx < 0 {
		return "", ce.NewContractError(ce.ErrTransaction, "no active successor vault to migrate into")
	}
	successorGen := cs.Vaults[activeIdx].Generation

	// No funds move into the successor until its key has been handed on by a
	// reshare at least once since its keygen. The check-signature that let it
	// activate proves only that the committee which made it can sign; a reshare
	// proves the key survives a committee change, and leaves the keygen
	// committee's shares as a second set (testnet 2026-10-11: the first sweep
	// into gen 2 was built in the epoch its key was made). The flag is the
	// node's (TssGetKey fifth field, consensus 0.11.0); without it nothing moves.
	if !activeKeyReshared(successorGen) {
		return "", ce.NewContractError(ce.ErrTransaction,
			"the active generation's key has not been reshared since its keygen: migration waits for its first reshare")
	}

	successorAddress, _, err := createP2WSHAddressWithBackup(
		cs.Vaults[activeIdx].Primary, cs.Vaults[activeIdx].Backup, nil, cs.NetworkParams,
	)
	if err != nil {
		return "", ce.WrapContractError(ce.ErrTransaction, err, "error deriving successor vault address")
	}

	// BRK-1 (delete-at-confirm): scan the in-flight migration sweeps ONCE — their
	// committed inputs must be EXCLUDED from this tranche's selection (an input stays in
	// the registry until its sweep confirms, so without this a retry/tranche re-selects and
	// double-sweeps it), and the SUM of their reserved fees feeds the build-time fee-reserve
	// check below.
	// MIG-PAR: build tranches back to back in this one call, each excluding the inputs the
	// ones before it took, until nothing is left to select or the call has taken
	// MaxMigrationInputs inputs or MaxTranchesPerMigrate tranches. A gen of legacy entries
	// (one per tranche, H-2) then drains in a few parallel rounds instead of one confirmation
	// per entry. A later tranche that cannot be built (fee reserve, fee ceiling) ends the
	// loop and keeps what was built; the first one's error is returned as before. A signing
	// or state error aborts the whole call, as it always did.
	first := ""
	inputs := 0
	for n := 0; n < constants.MaxTranchesPerMigrate && inputs < constants.MaxMigrationInputs; n++ {
		txId, taken, preSign, err := cs.migrateTranche(targetIdx, successorAddress, successorGen)
		if err != nil {
			return "", err
		}
		if preSign != nil {
			if first == "" {
				return "", preSign
			}
			break
		}
		if txId == "" {
			break
		}
		if first == "" {
			first = txId
		}
		inputs += taken
	}
	if first == "" {
		// No selectable confirmed UTXOs for this gen — either it holds none, or every one
		// it holds is already committed to a pending sweep (delete-at-confirm keeps them in
		// the registry until confirmation). It STAYS retiring/draining — still fund-holding,
		// so its address stays matchable for late deposits and its key keeps renewing
		// (never-brick). The draining→inactive→purged finalization is S5's job: it needs the
		// SPV zero-L1 proof + grace≥reorg AND the match-until-purged / revert-on-late-deposit
		// handling (S1-DESIGN §5a). Producing INACTIVE here (in S2, before that consumer
		// exists) would drop the gen out of isFundHoldingStatus and reopen the C-2/NR-4
		// late-deposit loss — the S2-close council F-1. NN#3 (enforced in createKey) gates
		// the next rotation on every superseded gen being drained, so an empty draining gen
		// never blocks progress even though it is not marked inactive here.
		return "nothing to migrate for generation " + strconv.FormatUint(uint64(targetGen), 10), nil
	}
	return first, nil
}

// migrateTranche builds and records one tranche of the target generation into the
// successor. It returns an empty txId when nothing is selectable. preSign is an error raised
// before any signing request or state write, which a caller may stop on and keep the
// tranches it already built; err is anything else and must abort the call.
func (cs *ContractState) migrateTranche(targetIdx int, successorAddress string, successorGen uint32) (string, int, error, error) {
	targetGen := cs.Vaults[targetIdx].Generation
	excluded, pendingFeeSum, err := cs.pendingMigrationState()
	if err != nil {
		return "", 0, nil, err
	}

	inputIds, total, moreRemain, err := cs.getMigrationInputs(targetGen, excluded, constants.MaxUtxoAmount)
	if err != nil {
		return "", 0, nil, err
	}
	if len(inputIds) == 0 {
		return "", 0, nil, nil
	}

build:
	inputUtxos, err := getInputUtxos(inputIds)
	if err != nil {
		return "", 0, nil, err
	}
	tx, witnessScripts, btcFee, err := cs.buildMigrationTransaction(inputUtxos, total, successorAddress, 0)
	if err != nil {
		return "", 0, err, nil
	}

	// BRK-1 fee RESERVE CHECK (pre-mortem F-FEE/C-1 — all 3 lenses HIGH): the FeeSupply
	// debit is DEFERRED to confirmSpend's atomic swap. A debit at BUILD would settle a fee
	// for a sweep that may never confirm; a debit at CONFIRM *without* this guarantee could
	// abort a sweep that already moved on L1 → permanent registry⇔L1 divergence + a wedged
	// sweep that re-aborts forever. Instead CHECK here that the reserve covers every
	// already-pending sweep's fee PLUS this one. Because each confirm debits exactly its
	// recorded fee and this check runs at every build, it maintains the invariant
	// FeeSupply >= Σ(pending sweep fees) — so every deferred confirm-side debit is
	// GUARANTEED to succeed (never a post-L1 brick). Fail-safe: an insufficient reserve
	// aborts BEFORE signing/broadcast (the gen keeps its UTXOs, fully recoverable). This
	// preserves the X-2 solvency property (migration fees never erode user principal /
	// ActiveSupply ≥ UserSupply) as a can't-START gate rather than the old can't-finish
	// debit. NOTE: FeeSupply is NOT mutated here — the invariant Σ(UTXO) == ActiveSupply +
	// FeeSupply therefore holds trivially at build (nothing settled).
	feeNeeded, err := safeAdd64(pendingFeeSum, btcFee)
	if err != nil {
		return "", 0, nil, ce.WrapContractError(ce.ErrArithmetic, err, "migration pending-fee sum overflow")
	}
	if cs.Supply.FeeSupply < feeNeeded {
		// The reserve does not pay for all of them: sweep the largest ones it does pay for.
		fit := int64(len(inputIds)) * (cs.Supply.FeeSupply - pendingFeeSum) / btcFee
		if fit < 1 {
			return "", 0, ce.NewContractError(ce.ErrBalance, "insufficient fee reserve to cover pending and current migration sweeps"), nil
		}
		inputIds, total, moreRemain = inputIds[:fit], 0, true
		for _, a := range cs.trancheAmounts(inputIds) {
			total += a
		}
		goto build
	}

	// Sign each input with its (retiring) generation's keyId.
	signingData, err := signSpendTransaction(tx, inputUtxos, witnessScripts)
	if err != nil {
		return "", 0, nil, ce.WrapContractError(ce.ErrTransaction, err, "error signing migration sweep")
	}

	// Record the pending sweep. Under BRK-1 (delete-at-confirm) BUILD settles NOTHING: the
	// sweep output is NOT indexed, the swept inputs are NOT deleted, and FeeSupply is NOT
	// debited here — all three happen ATOMICALLY in HandleConfirmSpend (settleMigrationSweep)
	// under the sweep's SPV proof. Keeping the inputs in the registry keeps
	// AnyFundedSupersededGen true, so NN#3 blocks the next rotation until this sweep
	// confirms (guard-5 fix + A-F2 closed for FREE — the successor stays the active gen for
	// the whole pending window, matching the node's output-scoped signing check). The "d-"
	// signing record + TxSpendsList entry are written exactly as before, so the node side is
	// UNCHANGED (it reads only "p"/"d-", never "ms-").
	signingBytes, err := MarshalSigningData(signingData)
	if err != nil {
		return "", 0, nil, ce.WrapContractError(ce.ErrJson, err, "error marshalling migration signing data")
	}
	txId := tx.TxID()
	sdk.StateSetObject(constants.TxSpendsPrefix+txId, string(signingBytes))
	cs.TxSpendsList = append(cs.TxSpendsList, txId)
	sweepRecord := &MigrationSweep{
		InputIds:         inputIds,
		BtcFee:           btcFee,
		SuccessorAddress: successorAddress,
		SuccessorGen:     successorGen,
		BuildHeight:      currentLastHeight(), // L7-01: re-drive staleness clock
	}
	sdk.StateSetObject(constants.MigrationSweepPrefix+txId, string(MarshalMigrationSweep(sweepRecord)))
	// VR2-03: hold header retention open for this spend until it settles.
	notePendingSpend(sweepRecord.BuildHeight)
	// Dedicated migration-sweep index (BRK-1 council A-1): paired 1:1 with the "ms-"
	// record — appended here, removed at confirm — so pendingMigrationState scans only
	// in-flight sweeps, never the unprivileged-inflatable TxSpendsList.
	cs.MigrationSweeps = append(cs.MigrationSweeps, txId)

	// G: reserve each input this sweep takes from the UNCONFIRMED (legacy) pool so a later
	// confirmSpend of that input's parent tx cannot re-id it out from under the sweep — the
	// promotion loop skips a reserved id (handlers.go B-1, isUtxoReserved). Only unconfirmed-
	// pool ids (< UtxoConfirmedPoolStart) are ever re-id'd, so only those need reserving
	// (bounded by MaxLegacyInputsPerTranche). Released at settleMigrationSweep and at abandon;
	// a re-drive keeps the same InputIds, so the reservation persists across it.
	for _, id := range inputIds {
		if id < constants.UtxoConfirmedPoolStart {
			reserveUtxo(id)
		}
	}

	// First tranche: retiring → draining (a sweep is now in flight). Idempotent for a gen
	// already draining. Never touches keys or any other generation.
	if cs.Vaults[targetIdx].Status == VaultStatusRetiring {
		cs.Vaults[targetIdx].Status = VaultStatusDraining
	}

	sdk.Log("migrate|src=" + strconv.FormatUint(uint64(targetGen), 10) +
		"|dst=" + strconv.FormatUint(uint64(successorGen), 10) +
		"|id=" + txId +
		"|swept=" + strconv.FormatInt(total, 10) +
		"|fee=" + strconv.FormatInt(btcFee, 10) +
		"|more=" + strconv.FormatBool(moreRemain))
	return txId, len(inputIds), nil, nil
}

// pendingMigrationState scans the in-flight migration sweeps and returns (1) the set of
// input UTXO ids already committed to a pending sweep and (2) the SUM of those sweeps'
// reserved miner fees. The exclusion set stops a later tranche/retry from re-selecting an
// in-flight input (a double-sweep); the fee sum feeds the build-time reserve check so
// every deferred confirm-side fee debit is guaranteed to succeed. It iterates the
// DEDICATED cs.MigrationSweeps list (BRK-1 council A-1), NOT the general cs.TxSpendsList:
// MigrationSweeps is written only by the owner-only migrateVault path and is bounded by
// the handful of concurrent draining sweeps, so an unprivileged unmap flood that inflates
// TxSpendsList can never gas-DoS this scan into freezing rotation. FAIL-CLOSED: a record
// that cannot be decoded aborts the whole scan (never silently drop an exclusion or
// under-count the reserved fee). Deterministic: iterates the slice in order + keyed
// loads, no map ranging.
// HandleRedriveSweep re-drives a STUCK, never-confirming migration sweep (L7-01): it
// re-signs a REPLACEMENT over the sweep's EXACT reserved inputs (spec v2 H4) with a higher
// BIP-125 fee, so a fee-spiked / mempool-evicted sweep can finally confirm instead of
// wedging rotation forever (NN#3). Owner-gated + pause-gated at the entrypoint (D2/D5).
//
// Fund-safety: the replacement spends the IDENTICAL inputs, so Bitcoin confirms AT MOST ONE
// of {original, replacements} — no double-spend is physically possible. The replacement and
// original form one SPEND GROUP; a settle of EITHER clears the whole group atomically
// (clearSpendGroup, H2). The bumped fee is covered by the FeeSupply reserve checked here and
// debited only at settle for whichever member confirms (per-txid BtcFee → H3/P1).
func (cs *ContractState) HandleRedriveSweep(txId string) (string, error) {
	raw := sdk.StateGetObject(constants.MigrationSweepPrefix + txId)
	if raw == nil || *raw == "" {
		return "", ce.NewContractError(ce.ErrInput, "no in-flight migration sweep for that txid (already settled, or not a sweep)")
	}
	rec, err := UnmarshalMigrationSweep([]byte(*raw))
	if err != nil {
		return "", ce.NewContractError(ce.ErrStateAccess, "error decoding migration sweep record: "+err.Error())
	}

	// Staleness gate (D3): only re-drive a sweep that has genuinely failed to confirm for
	// RedriveStaleBlocks, so we never race a tx about to confirm. Hygiene, not safety.
	// RD-1: anchor on the LATEST re-drive in the spend group, not the passed txid, so
	// re-driving the original repeatedly in one window can't mint a replacement per call.
	nowH := currentLastHeight()
	latestBuild := groupLatestBuildHeight(rec.InputIds, rec.BuildHeight)
	if latestBuild == 0 || nowH < latestBuild || nowH-latestBuild < constants.RedriveStaleBlocks {
		return "", ce.NewContractError(ce.ErrTransaction, "sweep not yet stale enough to re-drive")
	}

	// Fee to out-bid = the group's current HIGHEST committed fee (BIP-125 rule 3 must beat
	// every live mempool version, not only the passed txid). Group-of-one ⇒ this record's fee.
	gk := spendGroupKey(rec.InputIds)
	prevHighestFee := rec.BtcFee
	var group *SpendGroup
	if graw := sdk.StateGetObject(gk); graw != nil && *graw != "" {
		g, gerr := UnmarshalSpendGroup([]byte(*graw))
		if gerr != nil {
			// Fail CLOSED (build-council LOW): re-seeding a fresh group here would DROP the
			// prior members, leaving them dangling → H2. Refuse rather than corrupt the group.
			return "", ce.NewContractError(ce.ErrStateAccess, "corrupt spend-group object — refusing sweep re-drive")
		}
		group = g
		if g.HighestFee > prevHighestFee {
			prevHighestFee = g.HighestFee
		}
	}
	if group != nil && len(group.Members) >= constants.MaxSpendGroupMembers {
		return "", ce.NewContractError(ce.ErrTransaction, "sweep spend group has reached the re-drive member cap (cold-scan B)")
	}

	// Rebuild over EXACTLY the recorded inputs (never the selectors — those exclude reserved
	// inputs → a non-conflicting tx → real double-spend) reusing the recorded successor (H4).
	inputUtxos, err := getInputUtxos(rec.InputIds)
	if err != nil {
		return "", err
	}
	var total int64
	for _, u := range inputUtxos {
		total, err = safeAdd64(total, u.Amount)
		if err != nil {
			return "", ce.WrapContractError(ce.ErrArithmetic, err, "re-drive input total overflow")
		}
	}
	tx, witnessScripts, newFee, err := cs.buildMigrationTransaction(inputUtxos, total, rec.SuccessorAddress, prevHighestFee)
	if err != nil {
		// fee ceiling / dust: the bumped fee cannot fit under totalInputs/2 — the genuinely
		// un-re-drivable dust residual (spec v2 §3f) is a separate owner op; surface it here.
		return "", ce.Prepend(err, "cannot re-drive sweep (bumped fee exceeds the ceiling or leaves dust)")
	}

	// Reserve check (H1/D6): raising THIS group's reserve from prevHighestFee to newFee must
	// keep FeeSupply >= Σ(per-group max fees), so settleMigrationSweep's DEFERRED debit of the
	// confirmed member's newFee can never underflow (a post-L1 brick). pendingMigrationState
	// already counts this group at prevHighestFee; add only the delta. Fail-safe: abort BEFORE
	// signing (no state change; the gen keeps its UTXOs, the original stays settle-able).
	_, pendingFeeSum, err := cs.pendingMigrationState()
	if err != nil {
		return "", err
	}
	feeDelta, err := safeSubtract64(newFee, prevHighestFee)
	if err != nil {
		return "", ce.WrapContractError(ce.ErrArithmetic, err, "re-drive fee delta arithmetic")
	}
	feeNeeded, err := safeAdd64(pendingFeeSum, feeDelta)
	if err != nil {
		return "", ce.WrapContractError(ce.ErrArithmetic, err, "re-drive pending-fee sum overflow")
	}
	if cs.Supply.FeeSupply < feeNeeded {
		return "", ce.NewContractError(ce.ErrBalance, "insufficient fee reserve to cover the re-drive fee bump")
	}

	signingData, err := signSpendTransaction(tx, inputUtxos, witnessScripts)
	if err != nil {
		return "", ce.WrapContractError(ce.ErrTransaction, err, "error signing re-drive sweep")
	}
	signingBytes, err := MarshalSigningData(signingData)
	if err != nil {
		return "", ce.WrapContractError(ce.ErrJson, err, "error marshalling re-drive signing data")
	}
	newTxId := tx.TxID()
	if newTxId == txId {
		// The higher fee lowers the sweep output → a different txid; identical would alias the
		// original's records. Structurally unreachable, fail-closed anyway.
		return "", ce.NewContractError(ce.ErrTransaction, "re-drive produced an identical txid")
	}

	// Node side UNCHANGED (BRK-1): the "d-"/TxSpends entry drives signing + broadcast.
	sdk.StateSetObject(constants.TxSpendsPrefix+newTxId, string(signingBytes))
	cs.TxSpendsList = append(cs.TxSpendsList, newTxId)

	replRecord := &MigrationSweep{
		InputIds:         rec.InputIds,
		BtcFee:           newFee,
		SuccessorAddress: rec.SuccessorAddress,
		SuccessorGen:     rec.SuccessorGen,
		BuildHeight:      nowH,
	}
	sdk.StateSetObject(constants.MigrationSweepPrefix+newTxId, string(MarshalMigrationSweep(replRecord)))
	// VR2-03: hold header retention open for this spend until it settles.
	notePendingSpend(replRecord.BuildHeight)
	cs.MigrationSweeps = append(cs.MigrationSweeps, newTxId)

	// Spend group (D1-B): a first re-drive seeds it with {original, replacement}; a subsequent
	// one appends. HighestFee is the FeeSupply charge basis. O(1) — one group-object write, no
	// sibling rewrites, so an incomplete cleanup can never re-arm the freeze (H2).
	if group == nil {
		group = &SpendGroup{Members: []string{txId}}
	}
	group.Members = append(group.Members, newTxId)
	group.HighestFee = newFee
	sdk.StateSetObject(gk, string(MarshalSpendGroup(group)))

	return "redrive: old=" + txId + " new=" + newTxId + " fee=" + strconv.FormatInt(newFee, 10), nil
}

func (cs *ContractState) pendingMigrationState() (map[uint16]struct{}, int64, error) {
	excluded := make(map[uint16]struct{})
	// L7-01 D6: a re-driven sweep and its stuck original are DIFFERENT txids over the SAME
	// inputs (one spend group), each with its own "ms-" record + BtcFee — but only ONE can
	// ever confirm. Reserve ONE fee per group (the MAX committed, since a later member always
	// bumps higher), not the sum of members, else the reserve double-counts and over-holds
	// FeeSupply → wedges other migrations. Keyed by the shared spend-group key (min input id);
	// a group-of-one (no re-drive) reserves exactly its own fee, unchanged.
	groupMaxFee := make(map[string]int64)
	for _, txId := range cs.MigrationSweeps {
		raw := sdk.StateGetObject(constants.MigrationSweepPrefix + txId)
		if raw == nil || *raw == "" {
			continue // record already settled/cleared; nothing to exclude
		}
		rec, err := UnmarshalMigrationSweep([]byte(*raw))
		if err != nil {
			return nil, 0, ce.NewContractError(ce.ErrStateAccess, "error decoding migration sweep record: "+err.Error())
		}
		for _, id := range rec.InputIds {
			excluded[id] = struct{}{}
		}
		gk := spendGroupKey(rec.InputIds)
		if rec.BtcFee > groupMaxFee[gk] {
			groupMaxFee[gk] = rec.BtcFee
		}
	}
	var feeSum int64
	for _, f := range groupMaxFee {
		var err error
		feeSum, err = safeAdd64(feeSum, f) // order-independent: sum of bounded non-negatives
		if err != nil {
			return nil, 0, ce.WrapContractError(ce.ErrArithmetic, err, "pending migration fee sum overflow")
		}
	}
	return excluded, feeSum, nil
}

// settleMigrationSweep performs the atomic swap that HandleMigrateVault deferred (BRK-1
// delete-at-confirm), called from HandleConfirmSpend under the sweep's already-verified
// SPV proof: index the confirmed sweep's output(s) to the successor, delete the swept
// inputs, and debit the reserved miner fee. Conservation holds at this SINGLE committed
// step — Σ(UTXO) drops by (Σ inputs − Σ outputs) == BtcFee and FeeSupply drops by BtcFee,
// so Σ(UTXO) == ActiveSupply + FeeSupply is preserved. The record is TRUSTED, not
// re-derived (the SPV-proven txid commits to the outputs → the tx provably pays
// rec.SuccessorAddress and its output must carry the build-time rec.SuccessorGen to be
// spendable); a conservation ASSERT (>=1 output AND Σ outputs == Σ inputs − fee) guards a
// corrupt record. Fail-closed throughout. Idempotency is enforced ONE LAYER UP by the
// "ms-" absence gate in HandleConfirmSpend: a replay of an already-settled sweep finds no
// "ms-" record and skips this call entirely. The "input missing from registry" guard
// below is defense-in-depth for a CORRUPT state (an "ms-" record whose inputs were already
// removed) — it fails closed before any mutation rather than double-settling.
func (cs *ContractState) settleMigrationSweep(msgTx *wire.MsgTx, rec *MigrationSweep, blockHeight uint32) error {
	// Sum the swept input amounts from the registry (still present — delete-at-confirm).
	// A missing input means the sweep already settled (idempotent replay) or the record is
	// corrupt → fail closed BEFORE any mutation, never double-settle.
	var inputTotal int64
	for _, id := range rec.InputIds {
		found := false
		for i := range cs.UtxoList {
			if cs.UtxoList[i].Id == id {
				var aerr error
				inputTotal, aerr = safeAdd64(inputTotal, cs.UtxoList[i].Amount)
				if aerr != nil {
					return ce.WrapContractError(ce.ErrArithmetic, aerr, "migration input total overflow")
				}
				found = true
				break
			}
		}
		if !found {
			return ce.NewContractError(ce.ErrStateAccess, "migration sweep input missing from registry")
		}
	}

	// Index the sweep output(s) to the successor (trusting the recorded successor).
	outUtxos, err := indexMigrationOutputs(msgTx, rec.SuccessorAddress, cs.NetworkParams, rec.SuccessorGen)
	if err != nil {
		return err
	}
	if len(outUtxos) == 0 {
		return ce.NewContractError(ce.ErrTransaction, "migration sweep confirmed with no output to the successor")
	}
	var outputTotal int64
	for _, u := range outUtxos {
		outputTotal, err = safeAdd64(outputTotal, u.Amount)
		if err != nil {
			return ce.WrapContractError(ce.ErrArithmetic, err, "migration output total overflow")
		}
	}
	// Conservation ASSERT (adversarial pre-mortem): outputs == inputs − recorded fee.
	expected, err := safeSubtract64(inputTotal, rec.BtcFee)
	if err != nil {
		return ce.WrapContractError(ce.ErrArithmetic, err, "migration conservation arithmetic")
	}
	if outputTotal != expected {
		return ce.NewContractError(ce.ErrTransaction, "migration sweep conservation mismatch (outputs != inputs - fee)")
	}

	// Index the sweep output(s) as CONFIRMED.
	observedVouts := make([]uint32, 0, len(outUtxos))
	for _, u := range outUtxos {
		newId, aerr := cs.allocateConfirmedId()
		if aerr != nil {
			return aerr
		}
		cs.UtxoList = append(cs.UtxoList, UtxoRegistryEntry{Id: newId, Amount: u.Amount})
		saveUtxo(newId, u)
		observedVouts = append(observedVouts, u.Vout)
	}
	// D-1/C-1 (council HIGH): record the swept output(s) in the observed list so a later
	// topUpFeeReserve of the same outpoint cannot double-credit it (the sweep pays the successor's
	// untagged vault address, byte-identical to a fee-reserve deposit once that gen is active).
	if err := markOutpointsObserved(blockHeight, msgTx.TxID(), observedVouts); err != nil {
		return err
	}

	// G: release the build-time reservation on each legacy (unconfirmed-pool) input and capture
	// its parent tx BEFORE deleting it (a legacy input is an unconfirmed CHANGE output of that
	// parent). Then delete the swept inputs, then clear any parent whose last unconfirmed output
	// this sweep just consumed.
	legacyParents := cs.unreserveLegacyInputs(rec.InputIds)
	for _, id := range rec.InputIds {
		cs.UtxoList = slices.DeleteFunc(cs.UtxoList, func(e UtxoRegistryEntry) bool { return e.Id == id })
		sdk.StateDeleteObject(getUtxoKey(id))
	}
	cs.clearSettledLegacyParents(legacyParents)

	// Debit the reserved miner fee. Guaranteed >= 0 by the build-time reserve invariant
	// (FeeSupply >= Σ(pending fees)); the checks below are defense-in-depth for a corrupt
	// state, fail-closed rather than letting FeeSupply go negative.
	newFee, err := safeSubtract64(cs.Supply.FeeSupply, rec.BtcFee)
	if err != nil {
		return ce.WrapContractError(ce.ErrArithmetic, err, "migration fee debit arithmetic")
	}
	if newFee < 0 {
		return ce.NewContractError(ce.ErrBalance, "migration fee debit would underflow the fee reserve")
	}
	cs.Supply.FeeSupply = newFee

	return nil
}

// unreserveLegacyInputs (G) releases the build-time reservation on each input taken from the
// legacy UNCONFIRMED pool (id < UtxoConfirmedPoolStart) and returns the set of their parent
// txids, loaded BEFORE the caller deletes them. A legacy input is an unconfirmed CHANGE output
// of its parent spend, so the returned set feeds clearSettledLegacyParents. Confirmed-pool
// inputs are never reserved or re-id'able, so they are skipped. Called by both
// settleMigrationSweep and abandonSweep, which each then delete the inputs.
func (cs *ContractState) unreserveLegacyInputs(inputIds []uint16) map[string]struct{} {
	parents := map[string]struct{}{}
	for _, id := range inputIds {
		if id >= constants.UtxoConfirmedPoolStart {
			continue
		}
		if u, err := loadUtxo(id); err == nil {
			parents[u.TxId] = struct{}{}
		}
		unreserveUtxo(id)
	}
	return parents
}

// clearSettledLegacyParents (G, second piece) clears the pending-spend bookkeeping of any
// parent tx whose LAST unconfirmed change output a sweep just consumed (swept at settle, or
// written off at abandon). Such a parent's confirmSpend can never promote anything again, so
// without this it lingers in TxSpends forever and the bot (C1) retries confirmSpend for it
// every pass — burning RC and holding a MaxConcurrentPendingSpends slot. Its change gone, the
// parent is settled in effect.
//
// Clears ONLY the "d-" signing record + the TxSpendsList entry (what drives the bot's retry).
// Deliberately NOT a "us-" record or any input: a delete-at-confirm unmap frees its reserved
// inputs at settleUnmap keyed on "us-", so touching it would strand them. New-format unmaps
// index no unconfirmed change, so a us--bearing txid never appears here; the explicit us- skip
// is defense-in-depth. Guarded on "no unconfirmed output of the parent remains" so a parent
// that still has promotable change is never cleared.
func (cs *ContractState) clearSettledLegacyParents(parents map[string]struct{}) {
	for t := range parents {
		if d := sdk.StateGetObject(constants.TxSpendsPrefix + t); d == nil || *d == "" {
			continue // not a pending spend
		}
		if us := sdk.StateGetObject(constants.PendingUnmapPrefix + t); us != nil && *us != "" {
			continue // delete-at-confirm unmap: it frees its inputs via settleUnmap, leave it
		}
		if cs.hasUnconfirmedOutputOf(t) {
			continue // still has change to promote
		}
		sdk.StateDeleteObject(constants.TxSpendsPrefix + t) // d-
		cs.TxSpendsList = removeTxid(cs.TxSpendsList, t)
		cs.refreshPendingSpendFloor()
	}
}

// hasUnconfirmedOutputOf reports whether any UNCONFIRMED-pool UTXO still in the registry was
// an output of txId. clearSettledLegacyParents uses it: a parent spend with no unconfirmed
// output left has nothing for confirmSpend to promote, so its pending record can be cleared.
func (cs *ContractState) hasUnconfirmedOutputOf(txId string) bool {
	for i := range cs.UtxoList {
		if cs.UtxoList[i].Id >= constants.UtxoConfirmedPoolStart {
			continue
		}
		if u, err := loadUtxo(cs.UtxoList[i].Id); err == nil && u.TxId == txId {
			return true
		}
	}
	return false
}

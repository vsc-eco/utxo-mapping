package mapping

import (
	"btc-mapping-contract/contract/constants"
	ce "btc-mapping-contract/contract/contracterrors"
	"btc-mapping-contract/sdk"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
)

// vault_lifecycle.go — S1.3 generation lifecycle state machine.
//
// A vault generation moves Pending -> Active -> Retiring (S1 owns these three;
// S2/S5 own Retiring -> Draining -> Inactive -> Purged). The key ceremony drives
// the first three transitions:
//
//   createKey            -> MintNextGeneration      (append a Pending successor)
//   registerPublicKey    -> RegisterVaultKeys       (fill its keys; genesis activates)
//   activateKey          -> ActivatePendingGeneration (cut over; predecessor retires)
//   discardPendingKey    -> DiscardPendingGeneration (drop a stalled keygen)
//
// NEVER-BRICK INVARIANTS:
//   - The active/retiring vault ALWAYS keeps its keys and funds until fund-gated
//     out in S5. Rotation moves active->Retiring (still fully spendable), never
//     purges it.
//   - Every guard failure aborts the whole tx (no partial state), so the live
//     vault keeps signing through any failed ceremony.
//   - Generation numbers are monotonic and NEVER reused — including a discarded
//     genesis (a re-mint gets a fresh number, so a partially-completed keygen can
//     never collide with a later one).
//
// GENESIS is marked by a self-referential predecessor (Predecessor == Generation):
// the bootstrap key has no ancestor. Genesis vaults auto-activate (no predecessor
// to retire) and skip the rotation lineage check. Rotation successors have
// Predecessor = the (lower) active generation they descend from.
//
// KEY AUTHENTICITY (D-1): before any vault activates, its primary key is attested
// against the TSS ceremony output via TssGetKey (consensus-deterministic — the
// keystore is written on the state-processing path). A compromised owner cannot
// activate a self-generated key, because it won't match the ceremony. Registered
// keys are set-once immutable. The BACKUP key is the operator's CSV-recovery key
// (not a TSS key) — immutable-once-set; a compromised owner+backup could still
// spend via the backup path AFTER the CSV timelock (by design: the timelock is the
// response window).

// TssGetKey status strings (mirror tss_db.TssKeyActive / TssKeyDeprecated in
// go-vsc-node). "active" = current key; "deprecated" = expired but still renewable
// (renewal reactivates it).
const (
	tssKeyActiveStatus     = "active"
	tssKeyDeprecatedStatus = "deprecated"
)

// LoadVaultState reads ONLY the S1 dual-generation state — the append-only vault
// list plus the next/active generation counters — decoupled from the heavy
// IntializeContractState. The key ceremony uses this so a key op never reads or
// re-marshals UTXOs / supply / balances (minimal blast radius).
func LoadVaultState() (VaultRegistry, uint32, uint32, error) {
	if m := vaultStateMemo; m != nil {
		return append(VaultRegistry(nil), m.vaults...), m.next, m.active, nil
	}
	var vaults VaultRegistry
	vaultState := sdk.StateGetObject(constants.VaultRegistryKey)
	if len(*vaultState) > 0 {
		v, err := UnmarshalVaultRegistry([]byte(*vaultState))
		if err != nil {
			return nil, 0, 0, ce.NewContractError(ce.ErrStateAccess, "error decoding vault registry: "+err.Error())
		}
		vaults = v
	}
	var nextGen, activeGen uint32
	if s := sdk.StateGetObject(constants.VaultNextGenKey); len(*s) == 4 {
		nextGen = binary.BigEndian.Uint32([]byte(*s))
	}
	if s := sdk.StateGetObject(constants.VaultActiveGenKey); len(*s) == 4 {
		activeGen = binary.BigEndian.Uint32([]byte(*s))
	}
	memoVaultState(vaults, nextGen, activeGen)
	return vaults, nextGen, activeGen, nil
}

// vaultStateMemo is the vault registry and its two counters as this call last
// read or wrote them (REGISTRY-RC-GROWTH-1). A read costs 1 RC per byte and the
// registry holds every generation ever made, so each re-read, and each rewrite
// of an unchanged registry, grows with every rotation: the contract state load,
// assertInputsSignable and the key ceremony ops read it again, and SaveToState
// rewrote it on every call. Each call runs in its own wasm instance, and every
// write of the three keys sets the memo (SaveVaultState,
// ContractState.SaveToState), so it is never stale within a call. It is dropped
// when one of our external calls returns (exitExternalCall): a re-entrant call
// is a separate instance, so whatever it wrote is read back from state, as
// before.
var vaultStateMemo *vaultStateSnap

type vaultStateSnap struct {
	vaults       VaultRegistry
	next, active uint32
}

func memoVaultState(vaults VaultRegistry, next, active uint32) {
	vaultStateMemo = &vaultStateSnap{append(VaultRegistry(nil), vaults...), next, active}
}

func forgetVaultState() { vaultStateMemo = nil }

// vaultStateUnchanged reports whether a populated registry and its counters are
// exactly what this call read or last wrote, so writing them again changes
// nothing in state. An empty registry is always written, as before (that also
// creates the counter keys of a contract not yet folded).
func vaultStateUnchanged(vaults VaultRegistry, next, active uint32) bool {
	m := vaultStateMemo
	if m == nil || len(m.vaults) == 0 || m.next != next || m.active != active || len(m.vaults) != len(vaults) {
		return false
	}
	for i := range vaults {
		if vaults[i] != m.vaults[i] {
			return false
		}
	}
	return true
}

// SaveVaultState persists ONLY the vault list + generation counters. Mirrors the
// fold's direct writes, keeping the key ceremony's write blast-radius to exactly
// the three vault keys (never touches UTXO/supply/txspends registries).
func SaveVaultState(vaults VaultRegistry, nextGen, activeGen uint32) {
	memoVaultState(vaults, nextGen, activeGen)
	sdk.StateSetObject(constants.VaultRegistryKey, string(MarshalVaultRegistry(vaults)))
	var nextGenBuf, activeGenBuf [4]byte
	binary.BigEndian.PutUint32(nextGenBuf[:], nextGen)
	binary.BigEndian.PutUint32(activeGenBuf[:], activeGen)
	sdk.StateSetObject(constants.VaultNextGenKey, string(nextGenBuf[:]))
	sdk.StateSetObject(constants.VaultActiveGenKey, string(activeGenBuf[:]))
}

// FoldLegacyGen0IfNeeded folds the legacy single-slot key (pubkey/backupkey) into
// generation 0 of the vault list, IF the list is empty and a genuine 33-byte legacy
// key pair exists. Idempotent + fail-safe: never overwrites a populated list, never
// folds an absent/short key (that would brick address derivation). Returns true if
// it folded.
//
// Shared by migrate()'s v2 step AND every key-ceremony write op. This is the B-1
// fix: an UPGRADED funded deploy has legacy flat keys but no vault list until
// migrate runs — without the fold-first guard, a createKey before migrate would
// treat len(vaults)==0 as "genesis" and mint a DIVERGENT gen-0, stranding every
// legacy UTXO (they'd resolve to the zero-key pending gen-0). Folding first makes
// that impossible: genesis only ever fires on a truly fresh deploy (no legacy key).
func FoldLegacyGen0IfNeeded() bool {
	// Through LoadVaultState (memoized for the rest of the call) rather than a
	// second whole-registry read. An undecodable list is never folded over either.
	if vaults, _, _, err := LoadVaultState(); err != nil || len(vaults) > 0 {
		return false // already populated — never clobber a real vault list
	}
	primaryRaw := sdk.StateGetObject(constants.PrimaryPublicKeyStateKey)
	backupRaw := sdk.StateGetObject(constants.BackupPublicKeyStateKey)
	if primaryRaw == nil || backupRaw == nil || len(*primaryRaw) != 33 || len(*backupRaw) != 33 {
		return false // no genuinely registered legacy key pair to fold
	}
	var gen0 Vault
	gen0.Generation = 0
	copy(gen0.Primary[:], *primaryRaw)
	copy(gen0.Backup[:], *backupRaw)
	gen0.Status = VaultStatusActive
	gen0.Predecessor = 0 // self (== Generation) — genesis marker
	// Heights left 0: gen-0 predates per-generation height tracking.
	SaveVaultState(VaultRegistry{gen0}, 1, 0) // nextGen=1, activeGen=0
	sdk.Log("fold|gen0")
	return true
}

// VaultKeysCorrectable reports whether the contract provably holds NO value, so
// re-registering the vault key pair cannot strand or redirect anyone's coins.
//
// VR2-21. This replaces the IsTestnet build-flag escape that used to guard the flat
// key writes. A build flag is the wrong question twice over: it let a testnet
// operator re-point the keys of a FUNDED contract, and it refused a mainnet operator
// a correction even when nothing whatsoever was at stake. What actually matters is
// whether any BTC is riding on the current pair, and the contract can answer that
// directly — the same answer on every network.
//
// Deliberately conservative: an unreadable supply blob counts as value at risk. The
// UTXO registry is only tested for EMPTINESS, never unmarshalled, so this stays a
// cheap state read on the key-ceremony path.
func VaultKeysCorrectable() bool {
	if raw := sdk.StateGetObject(constants.UtxoRegistryKey); raw != nil && len(*raw) > 0 {
		return false // the vault is tracking coins
	}
	if raw := sdk.StateGetObject(constants.SupplyKey); raw != nil && len(*raw) > 0 {
		supply, err := UnmarshalSupply([]byte(*raw))
		if err != nil {
			return false // unreadable supply — assume value at risk
		}
		// BaseFeeRate is configuration, not value, so it is deliberately not tested.
		if supply.ActiveSupply != 0 || supply.UserSupply != 0 || supply.FeeSupply != 0 {
			return false
		}
	}
	return true
}

// ActiveGenerationKeys returns the ACTIVE generation's key pair, and whether one
// exists.
//
// The vault list is the source of truth: IntializeContractState resolves the
// contract's public keys from it whenever an Active generation matches ActiveGen,
// and the flat slots are only a legacy fallback for a contract that has no vault
// list yet. So once a generation holds the authoritative pair, the flat slots may
// MIRROR it but must never disagree with it.
func ActiveGenerationKeys() (primary, backup CompressedPubKey, ok bool) {
	vaults, _, activeGen, err := LoadVaultState()
	if err != nil {
		return primary, backup, false
	}
	for i := range vaults {
		v := &vaults[i]
		if v.Generation == activeGen && v.Status == VaultStatusActive && !isZeroKey(v.Primary) {
			return v.Primary, v.Backup, true
		}
	}
	return primary, backup, false
}

// CorrectGenesisVaultKeys re-points a folded generation 0 at a corrected key pair,
// and reports whether it changed anything.
//
// VR2-21. FoldLegacyGen0IfNeeded freezes whatever flat pair exists into vaults[0],
// and it fires on the very call an operator makes to FIX a mistyped key — so without
// this the corrected flat key is dead state, because IntializeContractState resolves
// the contract's keys from the vault list. The backup half has no other escape at
// all: MintNextGeneration pins every successor's backup to the active vault's (F1)
// and RegisterVaultKeys rejects a different one as immutable, so a wrong backup
// folded into gen-0 is inherited by every future generation, permanently.
//
// Narrow by construction: it touches ONLY a lone, Active, genesis generation 0 — the
// exact shape the fold produces — and only while VaultKeysCorrectable() holds. It
// never runs once a rotation has minted a successor, and never once value exists.
func CorrectGenesisVaultKeys(primary, backup *CompressedPubKey) (bool, error) {
	if !VaultKeysCorrectable() {
		return false, nil
	}
	vaults, nextGen, activeGen, err := LoadVaultState()
	if err != nil {
		return false, err
	}
	if len(vaults) != 1 {
		return false, nil // a successor exists — lineage is live, never rewrite it
	}
	v := &vaults[0]
	if v.Generation != 0 || v.Status != VaultStatusActive || !isGenesisVault(v) {
		return false, nil
	}

	// THE GATE THAT KEEPS THIS FROM BEING A KEY-SUBSTITUTION PRIMITIVE.
	//
	// "Holds no value" is a point-in-time fact, not "was never used". A live,
	// never-rotated vault sits at exactly one Active genesis generation and reaches
	// zero UTXOs and zero supply every time the last outstanding withdrawal clears.
	// Without this, that window would let the owner key swap the vault's spending
	// primary for a self-generated one — and the deposit script is a bare
	// OP_IF <primary> OP_CHECKSIG (createP2WSHAddressWithBackup), so Bitcoin has no
	// notion of "this pubkey must belong to a TSS quorum". Every later deposit would
	// be unilaterally spendable by whoever supplied the replacement. Rotation cannot
	// do that — it routes through attestPrimaryKey — and this path must not become
	// the exception.
	//
	// So: a generation whose primary IS the ceremony output is FROZEN, and where a
	// ceremony output exists the only correction permitted is the one that makes the
	// generation AGREE with it. That grants no new power — the key was always going
	// to be the ceremony's. Only a generation with no ceremony key at all (the
	// legacy flat bootstrap, which never ran createKey and is the sole scenario
	// VR2-21 documents) stays freely correctable, and there the owner already chose
	// the key unilaterally.
	attested, hasActiveKey, readable := attestedGenerationPrimary(v.Generation)
	if !readable {
		return false, nil // an active ceremony key we cannot read — fail closed
	}
	if hasActiveKey {
		if v.Primary == attested {
			return false, nil // already agrees with the ceremony: immutable
		}
		if primary == nil || *primary != attested {
			return false, nil // the only permitted correction is "agree with the ceremony"
		}
	}

	changed := false
	if primary != nil && v.Primary != *primary {
		v.Primary = *primary
		changed = true
	}
	if backup != nil && v.Backup != *backup {
		v.Backup = *backup
		changed = true
	}
	if !changed {
		return false, nil
	}
	SaveVaultState(vaults, nextGen, activeGen)
	sdk.Log("gen0-corrected")
	return true, nil
}

// attestedGenerationPrimary reads the TSS ceremony's ACTIVE output for a
// generation.
//
// Returns (key, hasActiveKey, readable). `readable` is false only when there IS an
// active ceremony key whose pubkey cannot be decoded — callers must treat that as
// "do not proceed", so an unreadable keystore refuses a correction rather than
// permitting one. A generation with no active ceremony key at all is reported
// positively as (zero, false, true): that is the legacy flat bootstrap, not an
// error.
//
// This is deliberately narrower than attestPrimaryKey, which additionally requires
// a verified BRK-2 check-signature before ACTIVATING a generation. Nothing is
// being activated here — generation 0 is already Active — and requiring a
// check-signature would block precisely the legacy-bootstrap correction this
// serves, since a folded gen-0 never went through attestation in the first place.
func attestedGenerationPrimary(gen uint32) (key CompressedPubKey, hasActiveKey bool, readable bool) {
	parts := strings.Split(sdk.TssGetKey(VaultKeyId(gen)), ",")
	if len(parts) < 2 || parts[0] != tssKeyActiveStatus {
		return key, false, true // no active ceremony key for this generation
	}
	raw, derr := hex.DecodeString(parts[1])
	if derr != nil || len(raw) != 33 {
		return key, true, false
	}
	copy(key[:], raw)
	return key, true, true
}

// isGenesisVault reports whether a vault is a bootstrap (genesis) vault — one with
// no ancestor, marked by a self-referential predecessor. Rotation successors have
// Predecessor < Generation (the active gen they descend from), so this cleanly
// separates the two without special-casing generation 0.
func isGenesisVault(v *Vault) bool {
	return v.Predecessor == v.Generation
}

func firstVaultWithStatus(vaults VaultRegistry, status VaultStatus) int {
	for i := range vaults {
		if vaults[i].Status == status {
			return i
		}
	}
	return -1
}

// firstFundedVaultWithStatus is firstVaultWithStatus restricted to generations that still
// hold >=1 registry UTXO (per the `funded` set from fundedGenerations). migrateVault targets
// with it so an EMPTY superseded gen earlier in the registry can never shadow a FUNDED later
// gen of the same status (SHADOW R0). An empty gen stays fund-holding for late-deposit
// matching (NR-4/C-2) and is simply not a migrate TARGET; ReconcileRetiringVaults finalizes
// it to INACTIVE (SHADOW R1). Order and the "funded" notion match the lifecycle exactly.
//
// A nil `funded` means "treat every gen as funded": migrate passes nil when it SKIPS the
// registry scan because a shadow is impossible (<=1 superseded gen), making this behave
// exactly like firstVaultWithStatus on the normal path. This relies on fundedGenerations
// returning a NON-nil (possibly empty) map whenever it DID scan -- so a scanned
// all-empty state reads as "no funded gen" (membership miss), never as nil/all-funded.
//
// The newest goes first. While the next key waits, a vault with late payments only is left
// for after the change (same rule as the EVM bridge).
func firstFundedVaultWithStatus(vaults VaultRegistry, status VaultStatus, funded map[uint32]bool) int {
	keyWaits := firstVaultWithStatus(vaults, VaultStatusPending) >= 0
	for i := len(vaults) - 1; i >= 0; i-- {
		if vaults[i].Status == status && (funded == nil || funded[vaults[i].Generation]) &&
			!(keyWaits && holdsLateOnly(&vaults[i])) {
			return i
		}
	}
	return -1
}

// holdsLateOnly: what superseded v holds came in late, it was empty once
// (InactiveHeight). After 7 days one whose first sweeps are built counts as such too.
func holdsLateOnly(v *Vault) bool {
	return v.InactiveHeight != 0 || v.Status == VaultStatusDraining && currentLastHeight() >= v.RetiredHeight+7*144
}

func countVaultsWithStatus(vaults VaultRegistry, status VaultStatus) int {
	n := 0
	for i := range vaults {
		if vaults[i].Status == status {
			n++
		}
	}
	return n
}

// attestPrimaryKey verifies that `primary` is the actual TSS ceremony output for the
// generation's keyId. The contract trusts the TSS network's attestation, not the
// owner's submission: TssGetKey reads consensus-committed key state (deterministic —
// the keystore is written on the state-processing path), returning
// "status,pubkeyHex,algo". Requires status "active" and an exact 33-byte match. This
// is the anti-governance-attack guard (D-1): a compromised owner cannot activate a
// self-generated key, because it will not match the ceremony output.
func attestPrimaryKey(gen uint32, primary CompressedPubKey) error {
	raw := sdk.TssGetKey(VaultKeyId(gen))
	parts := strings.Split(raw, ",")
	if len(parts) < 2 || parts[0] != tssKeyActiveStatus {
		return ce.NewContractError(ce.ErrTransaction,
			"cannot activate generation: its TSS key is not active (keygen incomplete or missing) — attestation failed")
	}
	attested, derr := hex.DecodeString(parts[1])
	if derr != nil || len(attested) != 33 {
		return ce.NewContractError(ce.ErrTransaction, "cannot attest generation key: malformed TSS pubkey")
	}
	for i := 0; i < 33; i++ {
		if attested[i] != primary[i] {
			return ce.NewContractError(ce.ErrTransaction,
				"generation primary key does not match the TSS ceremony output (attestation failed)")
		}
	}
	// BRK-2 (check-SIGNATURE-before-activate, brick council FS3-1): agreement on a
	// pubkey (attested above) is NOT proof the fresh committee can SIGN with it.
	// When vault-rotation-v2 is chain-active the node appends a 4th field to
	// TssGetKey — the SignatureVerified flag ("1" iff a consensus-verified
	// check-signature with this key has landed). REQUIRE it: activating an
	// agreed-but-unsignable key would route funds into a vault only the single CSV
	// backup can spend. A node below v2 sends no 4th field, and that fails closed
	// too (checkSigVerified), so no generation activates before the network reports
	// the flag. The gen-0 fold of an existing deployment activates directly (never
	// through attest) and is unaffected; a genesis registration on a FRESH
	// deployment does flow through here, so a new contract can only register its
	// first vault once the network runs v2 (deploy after the floor rise).
	if !checkSigVerified(parts) {
		return ce.NewContractError(ce.ErrTransaction,
			"cannot activate generation: its TSS key has not produced a verified check-signature yet (BRK-2)")
	}
	return nil
}

// checkSigVerified reports whether a split TssGetKey response
// ("status,pubkey,algo[,flag[,reshared]]") carries a verified BRK-2
// check-signature: the 4th field is "1" iff a consensus-verified check-signature
// with this key has landed. A node below vault-rotation-v2 (consensus 0.8.0)
// sends no 4th field, and that fails closed too: activation must never route
// funds into a key nobody has proven it can sign with, whatever version the
// network runs. So no rotation can activate before the network reports the flag
// (mainnet: after its floor rise); the genesis fold activates directly and is
// not affected.
func checkSigVerified(parts []string) bool {
	return len(parts) >= 4 && parts[3] == "1"
}

// keyResharedSinceKeygen reports whether a split TssGetKey response carries the
// consensus 0.11.0 fifth field set: the key has been handed to a committee by a
// reshare at least once since the keygen that created it. Absent (a node below
// 0.11.0) or anything but "1" fails closed.
func keyResharedSinceKeygen(parts []string) bool {
	return len(parts) >= 5 && parts[0] == tssKeyActiveStatus && parts[4] == "1"
}

// activeKeyReshared reads the reshare flag of generation gen's TSS key.
func activeKeyReshared(gen uint32) bool {
	return keyResharedSinceKeygen(strings.Split(sdk.TssGetKey(VaultKeyId(gen)), ","))
}

// MintNextGeneration appends a new PENDING vault — the successor whose TSS key the
// caller must then request — and returns its generation + keyId. It folds any
// unmigrated legacy gen-0 FIRST (so a pre-migrate createKey can't diverge). Genesis
// (empty vault list on a truly fresh deploy) mints a self-referential vault at the
// next monotonic generation number; a rotation mints the next generation bound to
// the current active gen as predecessor (NN#12 lineage). It NEVER activates and
// NEVER mutates the active generation, so the live vault keeps signing.
//
// Guards (never-brick): at most ONE keygen in flight (refuse if a PENDING vault
// exists — discard a stalled one first); rotation requires EXACTLY ONE active vault.
func MintNextGeneration(height uint32) (uint32, string, error) {
	FoldLegacyGen0IfNeeded()
	vaults, nextGen, activeGen, err := LoadVaultState()
	if err != nil {
		return 0, "", err
	}

	if firstVaultWithStatus(vaults, VaultStatusPending) >= 0 {
		return 0, "", ce.NewContractError(ce.ErrTransaction,
			"a key generation is already in flight (a pending vault exists); discard or activate it before minting another")
	}

	gen := nextGen // monotonic: never reused, even across a discarded genesis
	var predecessor uint32
	var successorBackup CompressedPubKey // zero for genesis; pinned to the predecessor's for a rotation (F1)
	if len(vaults) == 0 {
		// GENESIS: no ancestor. Self-referential predecessor marks it.
		predecessor = gen
	} else {
		// ROTATION: exactly one active vault to bind lineage to.
		if countVaultsWithStatus(vaults, VaultStatusActive) != 1 {
			return 0, "", ce.NewContractError(ce.ErrTransaction,
				"cannot mint a successor: expected exactly one active vault to rotate from")
		}
		predecessor = activeGen
		// F1 (S1-close trust-boundary, HIGH): PIN the successor's BACKUP to the active
		// predecessor's backup. The backup is an operator CSV-recovery key, NOT a TSS
		// ceremony output, so activation can't attest it the way it attests the primary.
		// Left owner-chosen, a rotation could introduce an owner-controlled backup (the
		// real attested primary + a malicious backup); the owner could then `pause` to
		// block the committee's primary-path evacuation and, after the CSV window, drain
		// all post-rotation deposits via the backup branch. Carrying the predecessor's
		// backup forward makes it lineage-immutable (it traces to the genesis backup);
		// RegisterVaultKeys' set-once guard then REJECTS any different backup a
		// registerPublicKey would try to set. (Genesis keeps its owner-set backup = the
		// accepted deployer-trust residual G-1. A deliberate backup rotation must be a
		// separate operator-authenticated path — not owner-alone — out of scope here.)
		successorBackup = vaults[firstVaultWithStatus(vaults, VaultStatusActive)].Backup
	}

	vaults = append(vaults, Vault{
		Generation:    gen,
		Backup:        successorBackup,
		Status:        VaultStatusPending,
		Predecessor:   predecessor,
		CreatedHeight: height,
	})
	nextGen = gen + 1 // gen == the old nextGen, so this is strictly monotonic
	// activeGen is deliberately unchanged — the live vault keeps receiving deposits.
	SaveVaultState(vaults, nextGen, activeGen)
	return gen, VaultKeyId(gen), nil
}

// RegisterVaultKeys routes freshly-registered TSS pubkeys into the pending vault
// (whichever key(s) are provided; nil = not provided). Keys are SET-ONCE immutable:
// a second registration with a DIFFERENT key is rejected (re-submitting the same key
// is idempotent). For a GENESIS vault (self-predecessor) it activates immediately
// once both keys are set, no other active vault exists, and the primary attests to
// the TSS ceremony output — there is no predecessor to retire and no funds to sweep.
// Returns (targetGen, hasPending, isGenesis). No pending vault -> no-op; the caller
// keeps the legacy flat-key path.
func RegisterVaultKeys(primary, backup *CompressedPubKey, height uint32) (uint32, bool, bool, error) {
	FoldLegacyGen0IfNeeded()
	vaults, nextGen, activeGen, err := LoadVaultState()
	if err != nil {
		return 0, false, false, err
	}
	pendingIdx := firstVaultWithStatus(vaults, VaultStatusPending)
	if pendingIdx < 0 {
		return 0, false, false, nil
	}
	v := &vaults[pendingIdx]

	// Set-once immutability (D-1 / E overwrite): never silently replace a key.
	if primary != nil {
		if !isZeroKey(v.Primary) && v.Primary != *primary {
			return 0, false, false, ce.NewContractError(ce.ErrTransaction,
				"primary key already registered for this generation (immutable)")
		}
		v.Primary = *primary
	}
	if backup != nil {
		if !isZeroKey(v.Backup) && v.Backup != *backup {
			return 0, false, false, ce.NewContractError(ce.ErrTransaction,
				"backup key already registered for this generation (immutable)")
		}
		v.Backup = *backup
	}
	targetGen := v.Generation
	isGenesis := isGenesisVault(v)

	// Genesis auto-activate: self-predecessor, both keys real, no other active vault,
	// and the primary attests to the TSS ceremony.
	if isGenesis && !isZeroKey(v.Primary) && !isZeroKey(v.Backup) &&
		countVaultsWithStatus(vaults, VaultStatusActive) == 0 {
		if aerr := attestPrimaryKey(v.Generation, v.Primary); aerr != nil {
			return 0, false, false, aerr
		}
		v.Status = VaultStatusActive
		v.ActivatedHeight = height
		activeGen = v.Generation
	}
	SaveVaultState(vaults, nextGen, activeGen)
	return targetGen, true, isGenesis, nil
}

// pendingUnmapOnGeneration reports whether any in-flight USER unmap ("us-") still
// spends generation gen's inputs, returning the first such txid. It is the F1 guard
// for ActivatePendingGeneration: a gen must not retire while one of its unmaps could
// still be awaiting its TSS signature, because a retiring key's keysign is
// output-scoped to the successor and the unmap would be stranded (user debited
// forever, NN#3 wedging every later createKey). Migration sweeps ("ms-") are excluded
// - they are operator-driven and scope to the successor, so they are never stranded.
//
// Fail-closed: an unreadable spend registry, an undecodable "us-" record, or inputs
// that cannot be resolved all count as pending (refuse the rotation rather than risk
// stranding). The scan is bounded by MaxConcurrentPendingSpends (see
// refreshPendingSpendFloor) and runs once per activation (rare), not per block.
func pendingUnmapOnGeneration(gen uint32) (string, bool) {
	raw := sdk.StateGetObject(constants.TxSpendsRegistryKey)
	if raw == nil || *raw == "" {
		return "", false
	}
	list, err := UnmarshalTxSpendsRegistry([]byte(*raw))
	if err != nil {
		return "(unreadable txspends registry)", true
	}
	for _, txid := range list {
		usRaw := sdk.StateGetObject(constants.PendingUnmapPrefix + txid)
		if usRaw == nil || *usRaw == "" {
			continue // a migration sweep ("ms-"), not a user unmap
		}
		rec, derr := UnmarshalPendingUnmap([]byte(*usRaw))
		if derr != nil {
			return txid, true // fail-closed: cannot prove it is not stranded
		}
		inputs, ierr := getInputUtxos(rec.InputIds)
		if ierr != nil {
			return txid, true // fail-closed
		}
		for _, u := range inputs {
			if u.Generation == gen {
				return txid, true
			}
		}
	}
	return "", false
}

// ActivatePendingGeneration promotes the (keygen-complete, TSS-attested) pending
// vault to ACTIVE and retires the current active vault. The retired vault goes to
// RETIRING — it KEEPS its keys and its funds and can still be swept; it is NEVER
// purged here (purge is fund-gated in S5).
//
// Guards (never-brick): a pending vault must exist with BOTH real pubkeys; its
// primary must attest to the TSS ceremony (D-1); for a rotation the active-vault
// generation must agree with the counter and the successor's predecessor must equal
// the active gen (lineage); post-condition exactly ONE active vault. Any failure
// aborts the tx -> the live vault keeps working. Returns (activatedGen, retiredGen,
// hadPredecessor).
func ActivatePendingGeneration(height uint32, strandSweep bool) (uint32, uint32, bool, error) {
	FoldLegacyGen0IfNeeded()
	vaults, nextGen, activeGen, err := LoadVaultState()
	if err != nil {
		return 0, 0, false, err
	}
	pendingIdx := firstVaultWithStatus(vaults, VaultStatusPending)
	if pendingIdx < 0 {
		return 0, 0, false, ce.NewContractError(ce.ErrTransaction, "no pending vault to activate")
	}
	v := &vaults[pendingIdx]
	if isZeroKey(v.Primary) || isZeroKey(v.Backup) {
		return 0, 0, false, ce.NewContractError(ce.ErrTransaction,
			"pending vault has no registered keys yet (keygen incomplete) — cannot activate")
	}
	// Attest the primary against the TSS ceremony output (anti key-substitution).
	if aerr := attestPrimaryKey(v.Generation, v.Primary); aerr != nil {
		return 0, 0, false, aerr
	}
	// VR2-12 (pre-activation reshare): a ROTATION must not activate until the new key
	// has been reshared into a committee (same proof migrateVault already requires).
	// This moves the reshare BEFORE activation: the old generation stays ACTIVE and
	// serving withdrawals during the epoch-boundary reshare wait, so the user-facing
	// blackout shrinks to the sweep alone. Funds still enter only a reshared key
	// (migrateVault's gate is then already satisfied). Genesis has no predecessor and
	// cannot have reshared, so it is exempt, exactly as the BRK-2 check-sig gate exempts
	// it. Nodes reshare a pending key only from consensus 0.12.0 (VR2-12); below it, or
	// on a node that sends no reshare flag, a rotation cannot activate and the old
	// generation keeps serving. Deploy this where 0.12.0 is chain-active.
	if !isGenesisVault(v) && !activeKeyReshared(v.Generation) {
		return 0, 0, false, ce.NewContractError(ce.ErrTransaction,
			"cannot activate generation: its TSS key has not been reshared into a committee yet; "+
				"the old generation keeps serving until the reshare lands (VR2-12)")
	}
	newGen := v.Generation

	oldActiveIdx := firstVaultWithStatus(vaults, VaultStatusActive)
	hadPredecessor := oldActiveIdx >= 0
	var retiredGen uint32

	if isGenesisVault(v) {
		// Genesis: no ancestor to retire — there must be no active vault yet.
		if hadPredecessor {
			return 0, 0, false, ce.NewContractError(ce.ErrTransaction,
				"genesis vault cannot activate while an active vault already exists")
		}
	} else {
		// Rotation: the live active vault must exist, agree with the counter, and be
		// the successor's bound predecessor.
		if !hadPredecessor {
			return 0, 0, false, ce.NewContractError(ce.ErrTransaction,
				"cannot activate a successor: no active vault to retire")
		}
		if vaults[oldActiveIdx].Generation != activeGen {
			return 0, 0, false, ce.NewContractError(ce.ErrTransaction,
				"state inconsistency: active vault generation does not match the active-gen counter")
		}
		if v.Predecessor != activeGen {
			return 0, 0, false, ce.NewContractError(ce.ErrTransaction,
				"pending vault predecessor does not match the active generation (broken lineage)")
		}
	}

	if hadPredecessor {
		// F1: refuse to retire a generation that still has an in-flight USER unmap.
		// An unmap debits the user and builds its spend at HandleUnmap, but the TSS
		// signature is produced asynchronously by the node. The node output-scopes a
		// retiring key's keysign to its successor (node_f1_s3: before-activate scopeAllow,
		// after-activate scopeRefuse), so an unmap whose signature was NOT yet issued when
		// the gen retires can never be signed afterward - redriveSpend refuses rotated
		// inputs, migrateVault skips the reserved input, and NN#3 then blocks every later
		// createKey. The user stays debited forever and the whole rotation wedges. The
		// clean, proven path is settle-before-activate: confirmSpend (or redriveSpend then
		// confirm) every pending unmap on the active gen BEFORE cutting over. Fail-closed.
		if txid, pending := pendingUnmapOnGeneration(activeGen); pending {
			return 0, 0, false, ce.NewContractError(ce.ErrTransaction,
				"cannot activate: generation "+strconv.FormatUint(uint64(activeGen), 10)+
					" still has an in-flight unmap ("+txid+") whose signature may not be issued - "+
					"settle it first (confirmSpend, or redriveSpend then confirm) so it cannot be "+
					"stranded when the key retires (F1)")
		}
		// A sweep pays the vault in use when
		// it was built, and nodes sign only one to the vault in use now. Activating while one
		// is open would leave it unsigned, so activateKey waits until it has settled.
		if raw := sdk.StateGetObject(constants.MigrationSweepRegistryKey); raw != nil && *raw != "" && !strandSweep {
			return 0, 0, false, ce.NewContractError(ce.ErrTransaction,
				"cannot activate: the sweep of an older vault has not settled yet, activating now would strand it. "+
					"Wait for its confirmSpend, then activate again (only if it can never settle: {\"strand_sweep\":true})")
		}
		vaults[oldActiveIdx].Status = VaultStatusRetiring
		vaults[oldActiveIdx].RetiredHeight = height
		retiredGen = vaults[oldActiveIdx].Generation
	}

	v.Status = VaultStatusActive
	v.ActivatedHeight = height
	activeGen = newGen

	if countVaultsWithStatus(vaults, VaultStatusActive) != 1 {
		return 0, 0, false, ce.NewContractError(ce.ErrTransaction,
			"invariant violation: expected exactly one active vault after activation")
	}

	SaveVaultState(vaults, nextGen, activeGen)
	return newGen, retiredGen, hadPredecessor, nil
}

// DiscardPendingGeneration removes the single pending vault — the escape hatch for a
// keygen that stalled or failed. A pending vault has never been active and holds no
// funds, so discarding it is always safe; it lets the owner re-mint. It refuses to
// touch anything but a PENDING vault. NextGen is deliberately NOT rolled back:
// generation numbers are monotonic and never reused, so a re-mint gets a fresh
// number/keyId that cannot collide with a keygen that may have partially completed.
// Returns the discarded generation number.
func DiscardPendingGeneration() (uint32, error) {
	FoldLegacyGen0IfNeeded()
	vaults, nextGen, activeGen, err := LoadVaultState()
	if err != nil {
		return 0, err
	}
	pendingIdx := firstVaultWithStatus(vaults, VaultStatusPending)
	if pendingIdx < 0 {
		return 0, ce.NewContractError(ce.ErrTransaction, "no pending vault to discard")
	}
	discarded := vaults[pendingIdx].Generation
	vaults = append(vaults[:pendingIdx], vaults[pendingIdx+1:]...)
	SaveVaultState(vaults, nextGen, activeGen)
	return discarded, nil
}

// isFundHoldingStatus reports whether a vault generation holds — or may still
// receive — funds: active, retiring, or draining. It defines the generations that
// (a) stay deposit-address-matchable (S1.4 dual-generation crediting) and (b) are
// candidates for TSS-key renewal (RenewableVaultKeyIds, below).
//
// ★ These two sets share this STATUS predicate but are NOT identical: Renewable-
// VaultKeyIds further intersects with tssKeyIsRenewable (a key that has aged to
// `retired`/missing on the TSS side can't be renewed and is dropped), so the
// deposit-matchable set is a SUPERSET of the renewable set. The safety property is
// therefore "matched ⇒ RECOVERABLE", NOT "matched ⇒ renewable": funds credited to a
// matched gen are spendable via its PRIMARY key while that key is kept renewed
// (renewKey renews every fund-holding gen — the operational control), and are
// recoverable via the CSV BACKUP path regardless, because a gen's backup shares
// survive until it is PURGED (never-brick invariant #4). Keeping a funded gen's
// primary key alive until it is swept+empty is never-brick invariant #1 — enforced
// by renewKey + the fund-gated purge (S5), not by this predicate. Matching a
// late deposit is always strictly better than dropping it (dropped = uncredited
// loss; matched = credited + at-least-backup-recoverable).
//
// EXCLUSIONS: Pending (no keys yet) is excluded. Purged is excluded (shares destroyed
// → unspendable → its address must not be advertised). Inactive is INCLUDED (S5): an
// emptied-but-unpurged gen stays deposit-matchable so a late/in-flight deposit to its
// address is still credited (S1-DESIGN §5a-#4, the C-2/NR-4 fund-loss guard). Because
// Inactive is matchable, such a deposit re-tags a UTXO to the gen; the retire op
// (ReconcileRetiringVaults) then observes the gen is registry-non-empty and REVERTS it
// INACTIVE→DRAINING so the sweep re-engages ("match-until-purged" + revert-on-late-
// deposit). A gen only leaves the matchable set at PURGE, which is gated on registry-
// emptiness + grace, so no matchable gen can be purged out from under a live deposit.
func isFundHoldingStatus(s VaultStatus) bool {
	return s == VaultStatusActive || s == VaultStatusRetiring ||
		s == VaultStatusDraining || s == VaultStatusInactive
}

// hasSupersededGen reports whether ANY superseded (non-active) fund-holding generation
// currently exists — Retiring, Draining, or Inactive (isFundHoldingStatus minus Active).
// This is the "rotation is live" signal (V-1 build-map §4/§7): a pre-rotation / single-
// active-gen contract always returns false here, so any behavior gated on it (the
// mapping.go indexOutputs min-deposit floor) is BYTE-IDENTICAL to pre-slice behavior until
// the owner rotates for the first time — kept the deploy inert-until-rotation wherever
// possible. Mirrors (but is intentionally independent of) the equivalent inline
// computation in unmapping.go's getInputUtxoIds (D-1 unmap generation filter) — left
// separate to keep this slice's blast radius to the new call site only, rather than
// touching validated D-1 logic. MUST stay in lock-step with isFundHoldingStatus: if you
// add a status there, reconsider whether it belongs here too.
func hasSupersededGen(vaults VaultRegistry) bool {
	return countVaultsWithStatus(vaults, VaultStatusRetiring)+
		countVaultsWithStatus(vaults, VaultStatusDraining)+
		countVaultsWithStatus(vaults, VaultStatusInactive) > 0
}

// tssKeyIsRenewable reports whether the TSS key for keyId can be renewed WITHOUT
// aborting the tx. sdk.TssRenewKey traps on a retired key, a missing key, and an
// "active" key with no expiry; it does NOT trap on "active" (with expiry — every
// contract key has one, createKey epochs=365) nor on "deprecated" — for a deprecated
// (expired) key renewal REACTIVATES it, which is exactly the D-2 recovery. So the
// renewable set is {active, deprecated} (round-3 R3-1: "active"-only wrongly skipped a
// deprecated fund-holding key, defeating the recovery). TssGetKey returns
// "status,pubkey,algo" and never traps on a missing key (returns an empty status).
func tssKeyIsRenewable(keyId string) bool {
	parts := strings.Split(sdk.TssGetKey(keyId), ",")
	if len(parts) < 1 {
		return false
	}
	return parts[0] == tssKeyActiveStatus || parts[0] == tssKeyDeprecatedStatus
}

// RenewableVaultKeyIds returns the keyIds of every fund-holding vault (active +
// retiring + draining) whose TSS key can be renewed WITHOUT trapping — i.e. status
// active or deprecated. The pre-check is the error-isolation (round-2 H/I finding):
// sdk.TssRenewKey aborts the ENTIRE tx on any un-renewable key (missing / retired /
// active-no-expiry), so without filtering, one bad key in ANY generation would block
// renewing the active fund-signing key forever — the never-brick violation D-2 exists
// to prevent. Including "deprecated" restores renewal of an EXPIRED fund-holding key
// (R3-1). It also folds an unmigrated legacy gen-0 first so a pre-fold contract's
// gen-0 is covered.
func RenewableVaultKeyIds() (renewable []string, skipped []string, err error) {
	FoldLegacyGen0IfNeeded()
	vaults, _, _, lerr := LoadVaultState()
	if lerr != nil {
		return nil, nil, lerr
	}
	for i := range vaults {
		// Same fund-holding STATUS set as S1.4 deposit matching (isFundHoldingStatus),
		// then further filtered by tssKeyIsRenewable — so the renewable set is a SUBSET
		// of the deposit-matchable set (see isFundHoldingStatus: a matched gen's funds
		// stay recoverable via a renew-kept primary key or the CSV backup path, NOT
		// because the two sets are identical — they are not).
		if !isFundHoldingStatus(vaults[i].Status) {
			continue
		}
		keyId := VaultKeyId(vaults[i].Generation)
		if tssKeyIsRenewable(keyId) {
			renewable = append(renewable, keyId)
		} else {
			// L-1 (S1-close lifecycle): a fund-holding gen whose TSS key can't be renewed
			// (aged to `retired`/missing) is SKIPPED and RETURNED so the caller can surface
			// it — the never-brick #1 precursor (a retiring gen's primary about to die,
			// leaving its funds CSV-backup-only) must be visible, not a silent success.
			skipped = append(skipped, keyId)
		}
	}
	return renewable, skipped, nil
}

// ─────────────────────────────────────────────────────────────────────────────
// S5 — fund-gated retirement tail (DRAINING → INACTIVE → PURGED).
//
// S1 owns Pending→Active→Retiring; S2 owns Retiring→Draining (on a completed,
// confirmed sweep). This is the S5 consumer that migration.go deliberately left
// unbuilt ("producing INACTIVE in S2 — before this consumer exists — would drop the
// gen out of isFundHoldingStatus and reopen the C-2/NR-4 late-deposit loss"). It is
// invoked by the owner-only, pause-gated retireVault op.
//
// ★ S5.0 (this file): the CONTRACT state machine only. It performs NO TSS key
// destruction — a PURGED gen's shares still exist. Purging only removes the gen from
// the deposit-matchable set (address retired) and lets POA-1 release the committee's
// consensus bonds. The one irreversible, permanent-loss-capable step — node-side share
// destruction (S5.1), triggered by the PURGED status — carries its OWN independent
// zero-balance check there; this op never performs it and never waits on it (waiting
// would hold an emptied gen in INACTIVE forever and lock its committee's bonds).
// ─────────────────────────────────────────────────────────────────────────────

// ReconcileRetiringVaults reconciles every superseded generation's STATUS against the
// live UTXO registry + BTC block height. Owner-only, pause-gated (caller). Idempotent and
// deterministic: slice scans + keyed loads; the funded-gen set is a map used ONLY for
// lookups (never ranged), so every consensus-re-executing node computes the identical
// transitions at a given height.
//
// Per generation, at most ONE transition fires (mutually exclusive on current status):
//
//	DRAINING & registry-non-empty              -> stays DRAINING   (still funded; the sweep owns it)
//	DRAINING & registry-EMPTY                  -> INACTIVE          [leg (a): all known UTXOs swept+confirmed]
//	                                              (records the grace anchor, inactiveAnchor)
//	INACTIVE & registry-non-empty              -> DRAINING (REVERT) [match-until-purged: a late deposit re-funded it]
//	INACTIVE & registry-EMPTY & canPurgeGen    -> PURGED            [legs (a)+(c)+(d); (b) = purge retires the address]
//	INACTIVE & registry-EMPTY & !canPurgeGen   -> stays INACTIVE    (grace not yet elapsed / attestation absent)
//
// SAFETY — a registry-funded gen can NEVER be purged: the purge branch requires
// registry-EMPTY, and because INACTIVE is in isFundHoldingStatus, a late deposit to an
// emptied gen re-tags a UTXO to it (registry-non-empty) → the REVERT branch fires first →
// back to DRAINING → swept. So funds ever credited to a gen are never destroyed by a purge.
// PENDING/ACTIVE/PURGED gens are untouched here. A FUNDED RETIRING gen is untouched too and
// gets its Retiring→Draining flip from migrate's first tranche (S2, HandleMigrateVault); only
// an EMPTY Retiring gen is finalized here, straight to INACTIVE (SHADOW R1), the same as an
// empty DRAINING gen.
func ReconcileRetiringVaults(height uint32, networkMode string) (string, error) {
	grace := constants.VaultPurgeGraceBlocks(networkMode)
	FoldLegacyGen0IfNeeded()
	vaults, nextGen, activeGen, err := LoadVaultState()
	if err != nil {
		return "", err
	}
	funded, err := fundedGenerations(nil)
	if err != nil {
		return "", err
	}
	var toInactive, toDraining, toPurged []uint32
	for i := range vaults {
		v := &vaults[i]
		switch v.Status {
		case VaultStatusRetiring, VaultStatusDraining:
			// SHADOW R1: an EMPTY (registry-empty) superseded gen is finalized to INACTIVE,
			// for DRAINING (as before) AND for RETIRING. A gen that entered RETIRING already
			// empty never gets its RETIRING->DRAINING flip (HandleMigrateVault flips it only
			// after a tranche builds), so without this it would stay RETIRING forever: never
			// purged, its committee's POA-1 bond locked forever (the lock is status-based and
			// releases only at purge). A FUNDED Retiring gen is untouched (funded==true) and
			// still flips via migrate's first tranche. Safe exactly like the DRAINING leg: the
			// registry-empty gate, InactiveHeight anchor + purge grace (canPurgeGen), and
			// the Inactive->Draining revert on a late deposit keep an emptied gen matchable
			// until purge (NR-4/C-2). Two accepted limits, identical to the DRAINING leg:
			// (1) an unmapped L1 deposit present only on-chain at purge is an accepted
			// SPV-absence limit; (2) a late deposit that reverts a formerly-RETIRING gen takes
			// it to DRAINING; its sweep moves only the late deposit's value, into a successor
			// that has already passed its BRK-2 check-signature and its first reshare (the
			// migrateVault reshare gate).
			if !funded[v.Generation] {
				v.Status = VaultStatusInactive
				v.InactiveHeight = inactiveAnchor(v.InactiveHeight, height, grace)
				toInactive = append(toInactive, v.Generation)
			}
		case VaultStatusInactive:
			if funded[v.Generation] {
				// A late/reorg deposit re-funded an emptied gen — revert so the sweep
				// re-engages (AnyFundedSupersededGen / HandleMigrateVault only act on
				// RETIRING|DRAINING). PURGE-GRIEF-1: the grace anchor is KEPT; the next
				// emptying moves it only as far as the reorg margin needs (inactiveAnchor).
				v.Status = VaultStatusDraining
				toDraining = append(toDraining, v.Generation)
			} else if canPurgeGen(v, height, grace) {
				v.Status = VaultStatusPurged
				toPurged = append(toPurged, v.Generation)
			}
		}
	}
	// Always persist (matches every other lifecycle op; also persists any fold). The
	// active-gen / next-gen counters are passed through unchanged — retire never touches
	// the ACTIVE generation (it is never DRAINING/INACTIVE).
	SaveVaultState(vaults, nextGen, activeGen)
	return retireResultString(toInactive, toDraining, toPurged), nil
}

// fundedGenerations returns the set of vault generations that currently hold at least one
// UTXO in the registry. The returned map is for keyed LOOKUPS only (never ranged) →
// determinism-safe. Mirrors AnyFundedSupersededGen's scan (loadUtxo per registry entry).
// An empty/absent registry → empty set (every superseded gen is then registry-empty).
// Coins in skip do not count (nil: all count).
func fundedGenerations(skip map[uint16]struct{}) (map[uint32]bool, error) {
	funded := make(map[uint32]bool)
	utxoState := sdk.StateGetObject(constants.UtxoRegistryKey)
	if utxoState == nil || len(*utxoState) == 0 {
		return funded, nil
	}
	utxos, err := UnmarshalUtxoRegistry([]byte(*utxoState))
	if err != nil {
		return nil, ce.NewContractError(ce.ErrStateAccess, "error decoding utxo registry: "+err.Error())
	}
	for i := range utxos {
		if _, out := skip[utxos[i].Id]; out {
			continue
		}
		u, lerr := loadUtxo(utxos[i].Id)
		if lerr != nil {
			return nil, lerr
		}
		funded[u.Generation] = true
	}
	return funded, nil
}

// canPurgeGen reports whether an emptied INACTIVE gen may transition to PURGED. A purge
// retires the gen's address out of the deposit-matchable set; it destroys NO keys and moves
// NO funds (S5.0 is state-machine only — see the header). It gates on what the contract can
// prove on-chain, and ONLY on that:
//
//	(a) registry-empty — the caller's precondition (the INACTIVE && !funded branch).
//	(c) grace ≥ reorg depth: height ≥ InactiveHeight + VaultPurgeGraceBlocks (~30 days on
//	    mainnet, 144 blocks elsewhere; the anchor keeps every emptying at least
//	    VaultPurgeReorgBlocks behind). Guarded by a hard fail-closed check that InactiveHeight is set (non-zero):
//	    never purge a gen that did not pass DRAINING→INACTIVE under this op. Overflow-safe
//	    (subtract after the ≥).
//
// (b) address-retirement is intrinsic to the PURGE transition itself (Purged ∉
// isFundHoldingStatus). Through all of INACTIVE the gen stays fund-matchable, so a late
// deposit re-funds it → the REVERT branch returns it to DRAINING → swept. The only residual
// is a coin sent to the address and never SPV-submitted within the grace window (a stray
// deposit to a retired address): the accepted SPV-absence limitation. Purge deliberately
// does NOT wait on an independent zero-balance oracle — no such writer exists, so gating on
// it would hold every superseded gen in INACTIVE forever and lock its committee's consensus
// bonds (POA-1) permanently. The one irreversible step — node-side share destruction (S5.1)
// — carries its own independent zero-balance check there, if and when it is built; it is not
// this op.
//
// A late confirm of an abandoned migration sweep whose successor is THIS gen is NOT handled
// here (an earlier design held the purge with an asc- counter until the sweep settled, which
// bond-locked the successor forever when the sweep could never confirm — the common abandon
// case). It is handled at settle instead: settleAbandonedSweep indexes the output only while
// the successor is still fund-holding and no-ops onto a purged successor. So purge is free to
// proceed on grace, and a never-confirming abandoned sweep holds nothing.
func canPurgeGen(v *Vault, height, grace uint32) bool {
	if v.InactiveHeight == 0 {
		return false // fail-closed: no grace anchor recorded
	}
	if height < v.InactiveHeight || height-v.InactiveHeight < grace {
		return false // grace window not yet elapsed
	}
	return true
}

// inactiveAnchor is the purge-grace anchor recorded when a generation (re)empties at
// height (PURGE-GRIEF-1). The first emptying anchors at height. A re-emptying after a
// late deposit keeps the earlier anchor, moved forward only so the purge still waits
// VaultPurgeReorgBlocks after this emptying: purge at max(first + grace, last + margin).
// With grace == margin (testnets, regtest) that is exactly the old restart-the-clock rule.
func inactiveAnchor(prev, height, grace uint32) uint32 {
	if prev == 0 {
		return height
	}
	if height+constants.VaultPurgeReorgBlocks > grace {
		if floor := height + constants.VaultPurgeReorgBlocks - grace; floor > prev {
			return floor
		}
	}
	return prev
}

// retireResultString renders a deterministic human-readable summary of the transitions a
// single retireVault call performed (vault-index order). Purely informational return value.
func retireResultString(toInactive, toDraining, toPurged []uint32) string {
	if len(toInactive) == 0 && len(toDraining) == 0 && len(toPurged) == 0 {
		return "retire: no generation transitions"
	}
	result := "retire:"
	if len(toInactive) > 0 {
		result += " inactivated=" + joinGens(toInactive)
	}
	if len(toDraining) > 0 {
		result += " reverted-to-draining=" + joinGens(toDraining)
	}
	if len(toPurged) > 0 {
		result += " purged=" + joinGens(toPurged)
	}
	return result
}

func joinGens(gens []uint32) string {
	parts := make([]string, len(gens))
	for i, g := range gens {
		parts[i] = strconv.FormatUint(uint64(g), 10)
	}
	return strings.Join(parts, ",")
}

// Proof of Concept VSC Smart Contract in Golang
//
// Build command: tinygo build -o main.wasm -gc=custom -scheduler=none -panic=trap -no-debug -target=wasm-unknown main.go
// Inspect Output: wasmer inspect main.wasm
// Run command (only works w/o SDK imports): wasmedge run main.wasm entrypoint 0
//
// Caveats:
// - Go routines, channels, and defer are disabled
// - panic() always halts the program, since you can't recover in a deferred function call
// - must import sdk or build fails
// - to mark a function as a valid entrypoint, it must be manually exported (//go:wasmexport <entrypoint-name>)
//
// TODO:
// - when panic()ing, call `env.abort()` instead of executing the unreachable WASM instruction
// - Remove _initalize() export & double check not necessary

package main

import (
	"btc-mapping-contract/contract/blocklist"
	"btc-mapping-contract/contract/constants"
	ce "btc-mapping-contract/contract/contracterrors"
	"btc-mapping-contract/contract/mapping"
	_ "btc-mapping-contract/sdk" // ensure sdk is imported
	"encoding/hex"
	"slices"
	"strconv"
	"strings"

	"btc-mapping-contract/sdk"

	"github.com/CosmWasm/tinyjson"
)

// passed via ldflags, will compile for testnet when set to "testnet"
var NetworkMode string

func checkOracle() {
	env := sdk.GetEnv()
	caller := env.Caller.String()
	if caller == constants.OracleAddress {
		return
	}
	if constants.IsTestnet(NetworkMode) && caller == *sdk.GetEnvKey("contract.owner") {
		// PR32-1: a posting-only signature makes the owner the Caller, so comparing Caller to
		// the owner alone let a posting signer through this admin gate on testnet/regtest.
		// checkAdmin already guards its owner branch this way; checkOracle must match.
		requireOwnerActive(env)
		return
	}
	ce.CustomAbort(
		ce.NewContractError(ce.ErrNoPermission, "this action must be performed by a contract administrator"),
	)
}

func checkAdmin() {
	env := sdk.GetEnv()
	caller := env.Caller.String()
	if caller == constants.OracleAddress {
		return
	}
	if caller == *sdk.GetEnvKey("contract.owner") {
		requireOwnerActive(env)
		return
	}
	ce.CustomAbort(
		ce.NewContractError(ce.ErrNoPermission, "this action must be performed by a contract administrator"),
	)
}

// requireOwnerActive aborts unless the owner signed this transaction with active
// authority. Comparing Caller to the owner alone let a posting-only signature pass
// the owner and admin gates, because a posting signer becomes the Caller. The
// caller of this helper has already checked that Caller is the owner. Mirrors
// checkAuth in mapping/utils.go.
func requireOwnerActive(env sdk.Env) {
	if !slices.Contains(env.Sender.RequiredAuths, env.Caller) {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrNoPermission, "owner action requires active authority (posting authority cannot authorize it)"),
		)
	}
}

// checkOperator authorizes the four OPERATIONAL vault ops (migrateVault,
// retireVault, writeOffDust, redriveSpend). The owner always qualifies; an
// optional vault operator DID (VaultOperatorKey) qualifies too, so an off-chain
// driver can complete a rotation without holding the owner key. This grants NO
// governance power — pause/router/key-registration remain checkOwner-only. Every
// op behind this guard is deterministic and self-validating regardless of caller
// (a sweep must pay the committed successor, retire is fund-gated, dust write-off
// is gated on provable un-sweepability, redrive only raises the fee on an
// already-authorized spend), so a compromised operator key cannot move funds
// anywhere except toward the successor vault the committee already elected.
func checkOperator() {
	env := sdk.GetEnv()
	caller := env.Caller.String()
	if caller == *sdk.GetEnvKey("contract.owner") {
		// 18p: this was the only one of the four gates that let the owner
		// through without checking active authority -- checkOwner, checkAdmin
		// and checkOracle all call requireOwnerActive on their owner branch.
		// A posting-only signature makes the owner the Caller, so a posting
		// key alone could drive migrateVault, retireVault, writeOffDust and
		// redriveSpend. Posting keys are handled far more loosely than active
		// keys (they sign ordinary social ops), so this materially widened the
		// blast radius of a leaked key even though the ops themselves are
		// self-validating.
		requireOwnerActive(env)
		return
	}
	if op := sdk.StateGetObject(constants.VaultOperatorKey); op != nil && *op != "" && caller == *op {
		// The operator is TYPICALLY a did:pkh identity, which has no posting
		// variant -- such a DID never appears in a Hive tx's required_auths at
		// all, so requiring active auth unconditionally here would break the
		// operator path outright. But the operator may also be set to a hive:
		// account (setVaultOperator accepts one), and that configuration IS
		// exposed to exactly the gap closed above. So the check applies to
		// hive: operators only.
		if strings.HasPrefix(*op, "hive:") && !slices.Contains(env.Sender.RequiredAuths, env.Caller) {
			ce.CustomAbort(
				ce.NewContractError(ce.ErrNoPermission, "vault operator action requires active authority (posting authority cannot authorize it)"),
			)
		}
		return
	}
	ce.CustomAbort(
		ce.NewContractError(ce.ErrNoPermission, "action must be performed by the contract owner or the vault operator"),
	)
}

func checkOwner() {
	env := sdk.GetEnv()
	if env.Caller.String() != *sdk.GetEnvKey("contract.owner") {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrNoPermission, "action must be performed by the contract owner"),
		)
	}
	requireOwnerActive(env)
}

// checkNoReentry refuses an export that writes any of the eight whole-state
// blobs while one of our own external contract calls is still outstanding
// (MAP-CEI / 15a). Applied to exactly the ten exports that call SaveToState;
// see constants.ExternalCallGuardKey for why the token exports are left open.
func checkNoReentry(op string) {
	if mapping.InExternalCallGuard() {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrTransaction,
				"re-entrant "+op+" refused: an external contract call from this contract is still in progress"),
		)
	}
}

func checkNotPaused() {
	s := sdk.StateGetObject(constants.PausedKey)
	if s != nil && *s == "1" {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrTransaction, "contract is paused"),
		)
	}
	// A theft report pauses the contract until the owner lifts it (clearTheftHalt).
	if mapping.TheftHalted() {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrTransaction, "contract is paused: a theft from its vault was proven. Nothing was taken from your balance"),
		)
	}
}

//go:wasmexport seedBlocks
func SeedBlocks(blockSeedInput *string) *string {
	checkAdmin()

	var seedParams blocklist.SeedBlocksParams
	err := tinyjson.Unmarshal([]byte(*blockSeedInput), &seedParams)
	if err != nil {
		ce.CustomAbort(ce.WrapContractError(ce.ErrJson, err, "error unmarshalling seed blocks input"))
	}

	newLastHeight, err := blocklist.HandleSeedBlocks(seedParams, constants.IsTestnet(NetworkMode))
	if err != nil {
		ce.CustomAbort(err)
	}

	// Fresh deployments start at the latest migration version so they skip all
	// migrations. Only set it when UNSET (a truly fresh deploy) — a reseed of an
	// already-deployed (possibly upgraded-but-unmigrated) contract must NOT jam the
	// version forward, or it would permanently disable the pending migrations (E-1).
	if v := sdk.StateGetObject(constants.MigrateVersionKey); v == nil || *v == "" {
		sdk.StateSetObject(constants.MigrateVersionKey, constants.LatestMigrateVersion)
	}

	// TOPUP-REPLAY-1: a fresh deploy pins the floor at its seed height, so it
	// never has an unset-floor window at all.
	mapping.InitTopUpProvenanceFloor(newLastHeight)

	outMsg := "last height: " + strconv.FormatUint(uint64(newLastHeight), 10)
	return &outMsg
}

// initPruning sets the prune floor for contracts deployed before pruning was
// added. Must be called once by the contract owner after a code upgrade.
// The floor should be the original seed height (the lowest block header
// stored in state). After this, addBlocks will automatically prune old headers.
//
//go:wasmexport initPruning
func InitPruning(input *string) *string {
	checkAdmin()

	floor, err := strconv.ParseUint(*input, 10, 32)
	if err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "expected block height as integer string"))
	}

	existing := sdk.StateGetObject(constants.PruneFloorKey)
	if existing != nil && *existing != "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "prune floor already set"))
	}

	sdk.StateSetObject(constants.PruneFloorKey, strconv.FormatUint(floor, 10))
	sdk.StateSetObject(constants.SeedHeightKey, strconv.FormatUint(floor, 10))

	return mapping.StrPtr("prune floor set to " + strconv.FormatUint(floor, 10))
}

// setMaxUnmapPerBlock tunes the BTC-C3 per-Hive-block withdrawal cap.
// Argument is a non-negative integer string in sats. Setting 0
// disables the rate limit; any positive value caps the aggregate
// finalAmt across all unmaps in a single Hive block. Operators
// should set this proportional to TVL — at very low TVL the
// default 1 BTC / block (= 1200 BTC/hour worst-case drain) is
// loose; tighten as TVL grows.
//
//go:wasmexport setMaxUnmapPerBlock
func SetMaxUnmapPerBlock(input *string) *string {
	checkAdmin()
	if input == nil || *input == "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "expected sats-per-block as integer string"))
	}
	v, err := strconv.ParseInt(strings.TrimSpace(*input), 10, 64)
	if err != nil || v < 0 {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "expected non-negative integer sats-per-block"))
	}
	sdk.StateSetObject(constants.MaxUnmapPerBlockKey, strconv.FormatInt(v, 10))
	if v == 0 {
		return mapping.StrPtr("max unmap per block disabled (rate limit off)")
	}
	return mapping.StrPtr("max unmap per block set to " + strconv.FormatInt(v, 10) + " sats")
}

// prune removes old block headers beyond the retention window.
// Can be called independently of addBlocks to reduce state size.
// Returns the number of headers pruned and the current prune floor.
//
//go:wasmexport prune
func Prune(_ *string) *string {
	checkAdmin()

	lastHeight, err := blocklist.LastHeightFromState()
	if err != nil {
		ce.CustomAbort(ce.WrapContractError(ce.ErrStateAccess, err, "error reading last block height"))
	}

	pruned := blocklist.PruneOldHeaders(lastHeight)

	return mapping.StrPtr(
		"pruned " + strconv.Itoa(pruned) + " headers, last height: " + strconv.FormatUint(uint64(lastHeight), 10),
	)
}

//go:wasmexport addBlocks
func AddBlocks(addBlocksInput *string) *string {
	checkOracle()

	var addBlocksObj blocklist.AddBlocksParams
	err := tinyjson.Unmarshal([]byte(*addBlocksInput), &addBlocksObj)
	if err != nil {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput),
		)
	}

	blockHeaders, err := blocklist.DivideHeaderList(&addBlocksObj.Blocks)
	if err != nil {
		ce.CustomAbort(
			ce.WrapContractError(ce.ErrInput, err, "error parsing block headers"),
		)
	}

	// TOPUP-REPLAY-1: read the tip BEFORE the relay, so the floor can be pinned
	// at the first height this relay ADDS rather than at the batch tip. Pinning
	// at the tip stranded a deposit mined after activation whenever the first
	// relay carried more than one header (lordbutterfly, reviewing #39).
	// HandleAddBlocks does not persist the height itself -- LastHeightToState
	// below does -- but this is read first so the ordering cannot drift.
	tipBeforeRelay, tipErr := blocklist.LastHeightFromState()

	var resultBuilder strings.Builder
	lastHeight, err := blocklist.HandleAddBlocks(blockHeaders, NetworkMode)
	if err != nil {
		ce.CustomAbort(err)
	}
	resultBuilder.WriteString("last height: " + strconv.FormatUint(uint64(lastHeight), 10))

	blocklist.LastHeightToState(lastHeight)

	// TOPUP-REPLAY-1: pin the fee-reserve provenance floor on the first relay
	// after this code goes live. No-op once set.
	floorInitHeight := lastHeight
	if tipErr == nil && tipBeforeRelay < lastHeight {
		floorInitHeight = tipBeforeRelay + 1
	}
	mapping.InitTopUpProvenanceFloor(floorInitHeight)

	// update base fee rate, do this after blocks because blocks more likely to fail
	systemSupply, err := mapping.SupplyFromState()
	if err != nil {
		ce.CustomAbort(err)
	}
	// LatestFee is a signed int64: a zero or negative value (e.g. an oracle
	// integer-underflow bug) counts as 1, so a corrupt BaseFeeRate is never
	// persisted; it matches the consumption-side clampedFeeRate lower bound of 1.
	// What is stored is the median of the last three reports (BTC-FEE-SPIKE-1).
	systemSupply.BaseFeeRate = mapping.NextBaseFeeRate(systemSupply.BaseFeeRate, addBlocksObj.LatestFee)
	mapping.SaveSupplyToState(systemSupply)
	resultBuilder.WriteString(", base fee: " + strconv.FormatInt(systemSupply.BaseFeeRate, 10) +
		" (oracle: " + strconv.FormatInt(addBlocksObj.LatestFee, 10) + ")")

	return mapping.StrPtr(resultBuilder.String())
}

//go:wasmexport replaceBlock
func ReplaceBlock(input *string) *string {
	checkAdmin()

	blockBytes, err := hex.DecodeString(*input)
	if err != nil {
		ce.CustomAbort(ce.WrapContractError(ce.ErrInvalidHex, err, "error decoding replacement block hex"))
	}
	if len(blockBytes) != 80 {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "expected exactly 80 bytes (one block header)"))
	}

	var header blocklist.BlockHeaderBytes
	copy(header[:], blockBytes)

	height, err := blocklist.HandleReplaceBlock(header, NetworkMode)
	if err != nil {
		ce.CustomAbort(err)
	}

	outMsg := "replaced block at height: " + strconv.FormatUint(uint64(height), 10)
	return &outMsg
}

// replaceBlocks handles multi-block reorgs by replacing the top N blocks at once.
// Input is a concatenated hex string of 80-byte block headers, ordered lowest-to-highest.
// The first header replaces lastHeight-(N-1), the last replaces lastHeight.
//
//go:wasmexport replaceBlocks
func ReplaceBlocks(input *string) *string {
	checkAdmin()

	blockHeaders, err := blocklist.DivideHeaderList(input)
	if err != nil {
		ce.CustomAbort(ce.WrapContractError(ce.ErrInput, err, "error parsing replacement block headers"))
	}

	height, err := blocklist.HandleReplaceBlocks(blockHeaders, NetworkMode)
	if err != nil {
		ce.CustomAbort(err)
	}

	outMsg := "replaced " + strconv.Itoa(len(blockHeaders)) + " blocks, tip at height: " + strconv.FormatUint(uint64(height), 10)
	return &outMsg
}

//go:wasmexport map
func Map(incomingTx *string) *string {
	checkNoReentry("map")
	checkNotPaused()
	var mapInstructions mapping.MapParams
	err := tinyjson.Unmarshal([]byte(*incomingTx), &mapInstructions)
	if err != nil {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput),
		)
	}

	publicKeys, err := loadPublicKeys()
	if err != nil {
		ce.CustomAbort(err)
	}

	contractState, err := mapping.InitializeMappingState(publicKeys, NetworkMode, mapInstructions.Instructions...)
	if err != nil {
		ce.CustomAbort(err)
	}

	err = contractState.HandleMap(mapInstructions.TxData)
	if err != nil {
		ce.CustomAbort(err)
	}

	err = contractState.SaveToState()
	if err != nil {
		ce.CustomAbort(err)
	}

	return mapping.StrPtr("0")
}

// Withdraws BTC from the caller's own balance to a Bitcoin address.
// The `from` field is ignored — unmaps always draw from the caller's balance.
//
//go:wasmexport unmap
func Unmap(tx *string) *string {
	var unmapInstructions mapping.TransferParams
	err := tinyjson.Unmarshal([]byte(*tx), &unmapInstructions)
	if err != nil {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput),
		)
	}

	// Enforce: unmap always uses caller as source
	unmapInstructions.From = ""

	doUnmap(&unmapInstructions)
	return mapping.StrPtr("0")
}

// Withdraws BTC from a third-party account that has approved the caller.
// Requires the `from` account to have set an allowance for the caller via `approve`.
//
//go:wasmexport unmapFrom
func UnmapFrom(tx *string) *string {
	var unmapInstructions mapping.TransferParams
	err := tinyjson.Unmarshal([]byte(*tx), &unmapInstructions)
	if err != nil {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput),
		)
	}

	doUnmap(&unmapInstructions)
	return mapping.StrPtr("0")
}

func doUnmap(instructions *mapping.TransferParams) {
	// Guarded here rather than on the two exports above: `unmap` and
	// `unmapFrom` both funnel through this helper, and it is the thing that
	// calls SaveToState, so one check covers both and cannot drift from them.
	checkNoReentry("unmap")

	checkNotPaused()
	if len(instructions.To) < 26 {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrInput, "invalid destination address ["+instructions.To+"]"),
		)
	}

	publicKeys, err := loadPublicKeys()
	if err != nil {
		ce.CustomAbort(err)
	}

	contractState, err := mapping.IntializeContractState(publicKeys, NetworkMode)
	if err != nil {
		ce.CustomAbort(ce.Prepend(err, "error initializing contract state"))
	}

	err = contractState.HandleUnmap(instructions)
	if err != nil {
		ce.CustomAbort(err)
	}
	err = contractState.SaveToState()
	if err != nil {
		ce.CustomAbort(err)
	}
}

// Returns sats that a failed deposit swap refunded to a Bitcoin address back to that
// address on Bitcoin (miner fee from the amount). PERMISSIONLESS: the destination is the
// address itself and the amount is at most what was refunded to it, so any caller may pay
// the RC for it; the address's owner does not need any. Input: the Bitcoin address.
// PAUSE-GATED like unmap.
//
// proveSender (SENDER-REFUND-1): anyone proves a deposit's sending address (an
// SPV proof of the transaction its first input spends). Before the deposit is
// mapped it is recorded for map; after, the deposit's held refund goes home to
// that address. PAUSE-GATED like map.
//
//go:wasmexport proveSender
func ProveSender(input *string) *string {
	checkNoReentry("proveSender")
	checkNotPaused()
	if input == nil || *input == "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "proveSender requires a payload"))
	}
	var p mapping.ProveSenderParams
	if err := tinyjson.Unmarshal([]byte(*input), &p); err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput))
	}
	publicKeys, err := loadPublicKeys()
	if err != nil {
		ce.CustomAbort(err)
	}
	contractState, err := mapping.IntializeContractState(publicKeys, NetworkMode)
	if err != nil {
		ce.CustomAbort(ce.Prepend(err, "error initializing contract state"))
	}
	sender, err := contractState.HandleProveSender(&p)
	if err != nil {
		ce.CustomAbort(err)
	}
	if err := contractState.SaveToState(); err != nil {
		ce.CustomAbort(err)
	}
	return &sender
}

//go:wasmexport sendHome
func SendHome(input *string) *string {
	checkNoReentry("sendHome")
	checkNotPaused()
	if input == nil || *input == "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "sendHome requires the Bitcoin address"))
	}
	publicKeys, err := loadPublicKeys()
	if err != nil {
		ce.CustomAbort(err)
	}
	contractState, err := mapping.IntializeContractState(publicKeys, NetworkMode)
	if err != nil {
		ce.CustomAbort(ce.Prepend(err, "error initializing contract state"))
	}
	if err := contractState.HandleSendHome(*input); err != nil {
		ce.CustomAbort(err)
	}
	if err := contractState.SaveToState(); err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr("0")
}

// Moves a held deposit (a swap without a usable refund_to that did not complete, or an
// instruction the contract cannot carry out) to the account its sender proves. OWNER
// ONLY. Input: "o=<txid>:<vout>&to=<user address>". Moves no BTC, so not pause-gated.
//
//go:wasmexport releaseHold
func ReleaseHold(input *string) *string {
	checkNoReentry("releaseHold")
	// BTC-RELEASEHOLD-POSTING-1: the owner with ACTIVE authority, like every
	// other owner export. HandleReleaseHold compared only the Caller, which a
	// posting-only signature also sets, so the owner's posting key could move
	// any held deposit to an account of its choice.
	checkOwner()
	if input == nil || *input == "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "releaseHold requires o=<txid>:<vout>&to=<address>"))
	}
	if err := mapping.HandleReleaseHold(*input, sdk.GetEnv().Caller.String(), *sdk.GetEnvKey("contract.owner")); err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr("0")
}

// Builds queued withdrawals (WQ-1) whose coins are free again. PERMISSIONLESS: it only
// builds withdrawals the contract already accepted, through the same path as unmap, and
// the caller pays for it. confirmSpend already does this after every settle; this is for
// when no settle is coming (for example after an unpause). PAUSE-GATED like unmap.
//
//go:wasmexport drainUnmapQueue
func DrainUnmapQueue(_ *string) *string {
	checkNoReentry("drainUnmapQueue")
	checkNotPaused()
	publicKeys, err := loadPublicKeys()
	if err != nil {
		ce.CustomAbort(err)
	}
	contractState, err := mapping.IntializeContractState(publicKeys, NetworkMode)
	if err != nil {
		ce.CustomAbort(ce.Prepend(err, "error initializing contract state"))
	}
	result := contractState.HandleDrainUnmapQueue()
	if err := contractState.SaveToState(); err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr(result)
}

// Cancels a queued withdrawal (WQ-1) that has not been built yet and returns its escrow to
// the account that queued it. Input: the sequence number from the "unmapq|seq=" log. The
// account that queued it or the owner may cancel. NOT pause-gated: it moves no BTC and only
// returns a user's own escrow to their balance.
//
//go:wasmexport cancelUnmap
func CancelUnmap(input *string) *string {
	checkNoReentry("cancelUnmap")
	if input == nil || *input == "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "cancelUnmap requires the queued withdrawal's sequence number"))
	}
	publicKeys, err := loadPublicKeys()
	if err != nil {
		ce.CustomAbort(err)
	}
	contractState, err := mapping.IntializeContractState(publicKeys, NetworkMode)
	if err != nil {
		ce.CustomAbort(ce.Prepend(err, "error initializing contract state"))
	}
	if err := contractState.HandleCancelQueuedUnmap(*input, *sdk.GetEnvKey("contract.owner")); err != nil {
		ce.CustomAbort(err)
	}
	if err := contractState.SaveToState(); err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr("0")
}

// Transfers funds from the Caller (immediate caller of the contract).
// The `from` field is ignored — transfers always draw from the caller's balance.
//
//go:wasmexport transfer
func Transfer(tx *string) *string {
	checkNotPaused()
	var transferInstructions mapping.TransferParams
	err := tinyjson.Unmarshal([]byte(*tx), &transferInstructions)
	if err != nil {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput),
		)
	}

	// Enforce: transfer always uses caller as source
	transferInstructions.From = ""

	err = mapping.HandleTransfer(&transferInstructions)
	if err != nil {
		ce.CustomAbort(err)
	}

	return mapping.StrPtr("0")
}

// Draws funds from a third-party account that has approved the caller.
// Requires the `from` account to have set an allowance for the caller via `approve`.
//
//go:wasmexport transferFrom
func TransferFrom(tx *string) *string {
	checkNotPaused()
	var drawInstructions mapping.TransferParams
	err := tinyjson.Unmarshal([]byte(*tx), &drawInstructions)
	if err != nil {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput),
		)
	}

	err = mapping.HandleTransfer(&drawInstructions)
	if err != nil {
		ce.CustomAbort(err)
	}

	return mapping.StrPtr("0")
}

// Sets a spending allowance for a spender contract to use the caller's tokens.
//
//go:wasmexport approve
func Approve(input *string) *string {
	checkNotPaused()
	env := sdk.GetEnv()
	var params mapping.AllowanceParams
	err := tinyjson.Unmarshal([]byte(*input), &params)
	if err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput))
	}
	if params.Spender == "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "spender address required"))
	}
	amount, err := strconv.ParseInt(params.Amount, 10, 64)
	if err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "invalid amount value"))
	}
	if amount < 0 {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "allowance amount must be non-negative"))
	}
	if params.Spender == env.Caller.String() {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "cannot approve self as spender"))
	}
	if err := mapping.HandleApprove(env.Caller.String(), params.Spender, amount); err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr("0")
}

// Increases the spending allowance for a spender contract.
//
//go:wasmexport increaseAllowance
func IncreaseAllowance(input *string) *string {
	checkNotPaused()
	env := sdk.GetEnv()
	var params mapping.AllowanceParams
	err := tinyjson.Unmarshal([]byte(*input), &params)
	if err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput))
	}
	if params.Spender == "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "spender address required"))
	}
	amount, err := strconv.ParseInt(params.Amount, 10, 64)
	if err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "invalid amount value"))
	}
	if amount <= 0 {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "amount must be positive"))
	}
	err = mapping.HandleIncreaseAllowance(env.Caller.String(), params.Spender, amount)
	if err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr("0")
}

// Decreases the spending allowance for a spender contract.
//
//go:wasmexport decreaseAllowance
func DecreaseAllowance(input *string) *string {
	checkNotPaused()
	env := sdk.GetEnv()
	var params mapping.AllowanceParams
	err := tinyjson.Unmarshal([]byte(*input), &params)
	if err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput))
	}
	if params.Spender == "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "spender address required"))
	}
	amount, err := strconv.ParseInt(params.Amount, 10, 64)
	if err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "invalid amount value"))
	}
	if amount <= 0 {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "amount must be positive"))
	}
	err = mapping.HandleDecreaseAllowance(env.Caller.String(), params.Spender, amount)
	if err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr("0")
}

// Confirms a pending spend transaction by verifying its Merkle inclusion proof,
// then promoting the unconfirmed change UTXOs at the specified output indices
// to the confirmed pool.
//
//go:wasmexport confirmSpend
func ConfirmSpend(input *string) *string {
	checkNoReentry("confirmSpend")
	// BRK-4b (brick council FS-1/V-8): the pause check is applied INSIDE
	// HandleConfirmSpend, which EXEMPTS a confirm of an already-pending spend (in
	// the TxSpends registry) — reconciling an already-authorized, already-broadcast
	// spend moves no new funds, and freezing it merely strands an in-flight
	// migration/withdrawal. A confirm of any other tx stays pause-gated.
	var params mapping.ConfirmSpendParams
	err := tinyjson.Unmarshal([]byte(*input), &params)
	if err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput))
	}
	// MAP-SIZE-1: either encoding (the handler decodes it and refuses both at once). A
	// vault spend of more than ~15 coins (a sweep: up to MaxMigrationInputs) passes the
	// node's 8 KB payload cap in hex, so it can be proven only in raw_tx_b64.
	if params.TxData == nil || (params.TxData.RawTxHex == "" && params.TxData.RawTxB64 == "") {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "tx_data.raw_tx_hex or tx_data.raw_tx_b64 required"))
	}

	publicKeys, err := loadPublicKeys()
	if err != nil {
		ce.CustomAbort(err)
	}

	contractState, err := mapping.IntializeContractState(publicKeys, NetworkMode)
	if err != nil {
		ce.CustomAbort(err)
	}

	err = contractState.HandleConfirmSpend(params.TxData, params.Indices)
	if err != nil {
		ce.CustomAbort(err)
	}

	err = contractState.SaveToState()
	if err != nil {
		ce.CustomAbort(err)
	}

	return mapping.StrPtr("0")
}

//go:wasmexport reportUnauthorizedSpend
func ReportUnauthorizedSpend(input *string) *string {
	// M1.1b (Build-Map §5b; THORChain SlashVault-derived): PERMISSIONLESS + NOT pause-gated
	// (a theft during a pause must still halt; the op moves no funds — it only SPV-proves an
	// unauthorised spend of a registered vault UTXO and, if so, trips the deterministic
	// BtcTheftHaltKey the node's keysign gate reads). Reuses the confirmSpend params shape
	// (tx_data + unused indices) so no new tinyjson marshaler is needed — only TxData is read.
	var params mapping.ConfirmSpendParams
	err := tinyjson.Unmarshal([]byte(*input), &params)
	if err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput))
	}
	// MAP-SIZE-1: either encoding (the handler decodes it and refuses both at once). A
	// vault spend of more than ~15 coins (a sweep: up to MaxMigrationInputs) passes the
	// node's 8 KB payload cap in hex, so it can be proven only in raw_tx_b64.
	if params.TxData == nil || (params.TxData.RawTxHex == "" && params.TxData.RawTxB64 == "") {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "tx_data.raw_tx_hex or tx_data.raw_tx_b64 required"))
	}
	publicKeys, err := loadPublicKeys()
	if err != nil {
		ce.CustomAbort(err)
	}
	contractState, err := mapping.IntializeContractState(publicKeys, NetworkMode)
	if err != nil {
		ce.CustomAbort(err)
	}
	if err := contractState.HandleReportUnauthorizedSpend(params.TxData); err != nil {
		ce.CustomAbort(err)
	}
	// The halt flag (if tripped) is written directly to state inside the handler; there is no
	// cs mutation to persist, so no SaveToState (mirrors the direct-flag idiom of pause()).
	return mapping.StrPtr("0")
}

//go:wasmexport clearTheftHalt
func ClearTheftHalt(_ *string) *string {
	// Owner-only (like pause/unpause): the M1.1b auto-trip is permissionless, but CLEARING it
	// — resuming BTC keysign after a detected theft — is a deliberate governance action.
	checkOwner()
	mapping.AcknowledgeTheftEvidence()
	sdk.StateDeleteObject(constants.BtcTheftHaltKey)
	return mapping.StrPtr("theft halt cleared")
}

//go:wasmexport topUpFeeReserve
func TopUpFeeReserve(input *string) *string {
	checkNoReentry("topUpFeeReserve")
	// Operator-funded migration fee reserve (council FeeSupply lens). PERMISSIONLESS +
	// NOT pause-gated: it only SPV-proves a real BTC deposit to the active vault and
	// credits FeeSupply by it (conservation-preserving; moves no funds OUT), so anyone may
	// fund the reserve to un-wedge a fee-starved rotation, even during a pause. The
	// migration fee-shortage abort writes no state, so a top-up lets the next migrateVault
	// tranche continue automatically — migration can never terminally brick on fees. Reuses
	// the confirmSpend params shape (tx_data + unused indices) so no new marshaler is needed.
	var params mapping.ConfirmSpendParams
	err := tinyjson.Unmarshal([]byte(*input), &params)
	if err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput))
	}
	// MAP-SIZE-1: either encoding (the handler decodes it and refuses both at once). A
	// vault spend of more than ~15 coins (a sweep: up to MaxMigrationInputs) passes the
	// node's 8 KB payload cap in hex, so it can be proven only in raw_tx_b64.
	if params.TxData == nil || (params.TxData.RawTxHex == "" && params.TxData.RawTxB64 == "") {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "tx_data.raw_tx_hex or tx_data.raw_tx_b64 required"))
	}
	publicKeys, err := loadPublicKeys()
	if err != nil {
		ce.CustomAbort(err)
	}
	contractState, err := mapping.IntializeContractState(publicKeys, NetworkMode)
	if err != nil {
		ce.CustomAbort(err)
	}
	if err := contractState.HandleTopUpFeeReserve(params.TxData); err != nil {
		ce.CustomAbort(err)
	}
	if err := contractState.SaveToState(); err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr("0")
}

// Pauses all token operations (map, unmap, transfer, approve, confirmSpend).
// Admin/owner operations remain available while paused.
//
//go:wasmexport pause
func Pause(_ *string) *string {
	checkOwner()
	sdk.StateSetObject(constants.PausedKey, "1")
	return mapping.StrPtr("contract paused")
}

// Resumes all token operations after a pause.
//
//go:wasmexport unpause
func Unpause(_ *string) *string {
	checkOwner()
	sdk.StateDeleteObject(constants.PausedKey)
	return mapping.StrPtr("contract unpaused")
}

//go:wasmexport migrate
func Migrate(_ *string) *string {
	checkOwner()

	versionPtr := sdk.StateGetObject(constants.MigrateVersionKey)
	version := ""
	if versionPtr != nil {
		version = *versionPtr
	}
	// Compare migration versions NUMERICALLY (council F3, 4-lens). A lexicographic
	// string compare (`version < "2"`) misfires at v10+ ("10" < "2" is TRUE) → it
	// re-enters an already-applied migration block and REGRESSES the version counter,
	// which would re-run the NON-IDEMPOTENT v1 registry re-key → fund corruption.
	// Empty (unmigrated) → 0 → runs v1 then v2. A NON-EMPTY but non-numeric value is
	// unexpected (only this contract writes mv, always a decimal) → treat it as beyond
	// all known migrations (skip everything) so a corrupt value can NEVER re-run the
	// non-idempotent v1 (council N-1 hardening — defense-in-depth even though unreachable).
	curVer := 0
	if version != "" {
		parsed, err := strconv.Atoi(version)
		if err != nil || parsed < 0 {
			parsed = 1 << 30 // garbage / negative → beyond any real version → skip all migrations
		}
		curVer = parsed
	}

	// --- v1: migrate UTXO registry from 9-byte (uint8 ID + int64) to 8-byte
	// (uint16 ID + uint48) entries, and counter from 2 bytes to 4 bytes.
	// Old confirmed pool: 64–255 → new: 1024–65535 (offset +960).
	// Old unconfirmed pool: 0–63 → unchanged (0–1023 range, same IDs).
	// Individual UTXO blobs (u-<id>) are re-keyed to match the new hex IDs.
	if curVer < 1 {
		// Read old-format registry (9 bytes/entry: 1-byte ID + 8-byte amount BE)
		regRaw := sdk.StateGetObject(constants.UtxoRegistryKey)
		if regRaw != nil && len(*regRaw) > 0 {
			oldData := []byte(*regRaw)
			if len(oldData)%9 == 0 {
				entryCount := len(oldData) / 9
				newRegistry := make(mapping.UtxoRegistry, entryCount)
				for i := 0; i < entryCount; i++ {
					oldId := uint16(oldData[i*9])
					amount := int64(uint64(oldData[i*9+1])<<56 | uint64(oldData[i*9+2])<<48 |
						uint64(oldData[i*9+3])<<40 | uint64(oldData[i*9+4])<<32 |
						uint64(oldData[i*9+5])<<24 | uint64(oldData[i*9+6])<<16 |
						uint64(oldData[i*9+7])<<8 | uint64(oldData[i*9+8]))

					// Map old ID to new ID
					newId := oldId
					if oldId >= constants.OldUtxoConfirmedPoolStart {
						newId = oldId - constants.OldUtxoConfirmedPoolStart + constants.UtxoConfirmedPoolStart
					}
					newRegistry[i] = mapping.UtxoRegistryEntry{Id: newId, Amount: amount}

					// Re-key the UTXO blob: copy from old key to new key, delete old
					oldKey := constants.UtxoPrefix + strconv.FormatUint(uint64(oldId), 16)
					newKey := constants.UtxoPrefix + strconv.FormatUint(uint64(newId), 16)
					if oldKey != newKey {
						blob := sdk.StateGetObject(oldKey)
						if blob != nil && *blob != "" {
							sdk.StateSetObject(newKey, *blob)
							sdk.StateDeleteObject(oldKey)
						}
					}
				}
				// Write new-format registry (8 bytes/entry)
				sdk.StateSetObject(constants.UtxoRegistryKey, string(mapping.MarshalUtxoRegistry(newRegistry)))
			}
		}

		// Migrate counter from 2 bytes [uint8, uint8] to 4 bytes [uint16 BE, uint16 BE]
		counterRaw := sdk.StateGetObject(constants.UtxoLastIdKey)
		if counterRaw != nil && len(*counterRaw) == 2 {
			oldBytes := []byte(*counterRaw)
			oldConfirmed := uint16(oldBytes[0])
			oldUnconfirmed := uint16(oldBytes[1])

			newConfirmed := oldConfirmed
			if oldConfirmed >= constants.OldUtxoConfirmedPoolStart {
				newConfirmed = oldConfirmed - constants.OldUtxoConfirmedPoolStart + constants.UtxoConfirmedPoolStart
			}

			var buf [4]byte
			buf[0] = byte(newConfirmed >> 8)
			buf[1] = byte(newConfirmed)
			buf[2] = byte(oldUnconfirmed >> 8)
			buf[3] = byte(oldUnconfirmed)
			sdk.StateSetObject(constants.UtxoLastIdKey, string(buf[:]))
		}

		sdk.StateSetObject(constants.MigrateVersionKey, "1")
		sdk.Log("migrate|v=1")
	}

	// --- v2: S1 dual-generation vault state model. Fold the legacy single-slot
	// key (pubkey/backupkey) into generation 0 of the append-only vault list.
	// The legacy slots are KEPT readable (defense). The fold is idempotent and
	// fail-safe (never overwrites a populated list, never folds an absent/short
	// key). It is EXTRACTED into mapping.FoldLegacyGen0IfNeeded so the key ceremony
	// (createKey/etc.) runs the SAME fold before minting — that closes the B-1
	// window where a createKey BEFORE migrate on an upgraded funded deploy would
	// mint a divergent gen-0 and strand every legacy UTXO. UTXO generation tagging
	// is automatic: pre-S1 UTXO blobs read as Generation 0 (see UnmarshalUtxo).
	if curVer < 2 {
		if mapping.FoldLegacyGen0IfNeeded() {
			sdk.Log("migrate|v=2|fold_gen0")
		} else {
			sdk.Log("migrate|v=2|no_fold")
		}
		sdk.StateSetObject(constants.MigrateVersionKey, "2")
	}

	result := "migrated to v" + *sdk.StateGetObject(constants.MigrateVersionKey)
	return &result
}

//go:wasmexport getInfo
func GetInfo(_ *string) *string {
	return mapping.StrPtr(`{"name":"Bitcoin","symbol":"BTC","decimals":"8"}`)
}

func loadPublicKeys() (mapping.PublicKeys, error) {
	primaryRaw := *sdk.StateGetObject(constants.PrimaryPublicKeyStateKey)
	if primaryRaw == "" {
		return mapping.PublicKeys{}, ce.NewContractError(ce.ErrInitialization, "no registered public key")
	}
	backupRaw := *sdk.StateGetObject(constants.BackupPublicKeyStateKey)

	var keys mapping.PublicKeys
	if len(primaryRaw) != 33 {
		return keys, ce.NewContractError(ce.ErrInitialization, "stored primary key is not 33 bytes")
	}
	copy(keys.Primary[:], primaryRaw)
	if len(backupRaw) != 33 {
		return keys, ce.NewContractError(ce.ErrInitialization, "stored backup key is not 33 bytes")
	}
	copy(keys.Backup[:], backupRaw)
	return keys, nil
}

func validateAndDecodeKey(keyHex string) (mapping.CompressedPubKey, error) {
	key, err := mapping.DecodeCompressedPubKey(keyHex)
	if err != nil {
		return key, ce.WrapContractError(ce.ErrInput, err, "invalid compressed public key")
	}
	return key, nil
}

//go:wasmexport registerPublicKey
func RegisterPublicKey(keyStr *string) *string {
	checkOwner()

	var keys mapping.RegisterKeyParams
	err := tinyjson.Unmarshal([]byte(*keyStr), &keys)
	if err != nil {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput),
		)
	}

	// Decode whichever key(s) were provided up front (split primary/backup
	// registration is allowed — either may be empty).
	var primaryPtr, backupPtr *mapping.CompressedPubKey
	if keys.PrimaryPubKey != "" {
		key, err := validateAndDecodeKey(keys.PrimaryPubKey)
		if err != nil {
			ce.CustomAbort(ce.Prepend(err, "error registering primary public key"))
		}
		primaryPtr = &key
	}
	if keys.BackupPubKey != "" {
		key, err := validateAndDecodeKey(keys.BackupPubKey)
		if err != nil {
			ce.CustomAbort(ce.Prepend(err, "error registering backup public key"))
		}
		backupPtr = &key
	}

	// S1.3: route the key(s) into the PENDING vault createKey minted. For a GENESIS
	// vault (the bootstrap key, self-referential predecessor) this activates it once
	// both keys are set + the primary attests to the TSS ceremony. isGenesis (not the
	// gen NUMBER) tells us whether to also write the legacy flat keys (back-compat /
	// the empty-list fallback): a rotation successor leaves the flat gen-0 keys
	// untouched, so the spend path keeps resolving per-generation keys from the vault
	// list. Keys are set-once immutable inside RegisterVaultKeys.
	height, _ := blocklist.LastHeightFromState()
	targetGen, hasPending, isGenesis, err := mapping.RegisterVaultKeys(primaryPtr, backupPtr, height)
	if err != nil {
		ce.CustomAbort(err)
	}
	writeFlat := !hasPending || isGenesis

	// VR2-21: whether a MISTYPED key pair can still be replaced. This used to be
	// `constants.IsTestnet(NetworkMode)` — a build flag, which asked the wrong
	// question in both directions: it let a testnet operator re-point the keys of a
	// FUNDED contract, and it refused a mainnet operator a correction even when the
	// contract was provably empty. The pair is correctable exactly while no coins are
	// riding on it, and that is the same rule on every network.
	//
	// Read ONCE, before any write, so both key slots decide on identical state.
	correctable := mapping.VaultKeysCorrectable()

	// VR2-21 (second gap, found on devnet): the flat slots may MIRROR the active
	// generation's keys but must never DISAGREE with them.
	//
	// The value gate above is not sufficient on its own. Once the genesis
	// generation has activated there is no pending vault left, so RegisterVaultKeys
	// returns a clean no-op instead of refusing — and on an EMPTY contract
	// `correctable` is true, so a second registerPublicKey with a different key
	// silently overwrote the flat slot while the vault list kept the real one.
	//
	// That divergence is not cosmetic. It is exactly the state the devnet ledger
	// recorded as leaving a generation unactivatable even after the correct key was
	// restored: the vault list is the source of truth for address derivation, but a
	// flat slot disagreeing with it poisons activation downstream.
	//
	// So: while an Active generation holds the authoritative pair, a flat write is
	// permitted only if it agrees with that pair. This is what makes the regtest
	// build behave like mainnet, where the flat slots were never rewritable at all.
	// ORDER MATTERS. The generation is corrected FIRST, then the flat slots are made
	// to agree with the result.
	//
	// RegisterVaultKeys ran FoldLegacyGen0IfNeeded above, which froze the PREVIOUS
	// flat pair into vaults[0] on this very call. Reading the active generation
	// before correcting it would therefore compare the incoming key against the very
	// mistake being corrected, and refuse the correction — so the mirror rule has to
	// look at the CORRECTED generation, not the folded one.
	//
	// The correction is itself narrow: only a lone, Active, genesis generation, only
	// while the contract holds no value, and where a TSS ceremony key exists only to
	// make the generation AGREE with it.
	genZeroCorrected := false
	if writeFlat {
		corrected, cerr := mapping.CorrectGenesisVaultKeys(primaryPtr, backupPtr)
		if cerr != nil {
			ce.CustomAbort(cerr)
		}
		genZeroCorrected = corrected
	}
	activePrimary, activeBackup, haveActiveGen := mapping.ActiveGenerationKeys()

	var resultBuilder strings.Builder

	if primaryPtr != nil {
		if writeFlat {
			existingPrimary := sdk.StateGetObject(constants.PrimaryPublicKeyStateKey)
			mirrorsActive := !haveActiveGen || *primaryPtr == activePrimary
			if mirrorsActive && (*existingPrimary == "" || correctable) {
				sdk.StateSetObject(constants.PrimaryPublicKeyStateKey, string(primaryPtr[:]))
				resultBuilder.WriteString("set primary key to: " + keys.PrimaryPubKey)
			} else {
				resultBuilder.WriteString("primary key already registered: " + hex.EncodeToString([]byte(*existingPrimary)))
			}
		} else {
			resultBuilder.WriteString("set primary key for generation " + strconv.FormatUint(uint64(targetGen), 10))
		}
	}

	if backupPtr != nil {
		if resultBuilder.Len() > 0 {
			resultBuilder.WriteString(", ")
		}
		if writeFlat {
			existingBackup := sdk.StateGetObject(constants.BackupPublicKeyStateKey)
			mirrorsActive := !haveActiveGen || *backupPtr == activeBackup
			if mirrorsActive && (*existingBackup == "" || correctable) {
				sdk.StateSetObject(constants.BackupPublicKeyStateKey, string(backupPtr[:]))
				resultBuilder.WriteString("set backup key to: " + keys.BackupPubKey)
			} else {
				resultBuilder.WriteString("backup key already registered: " + hex.EncodeToString([]byte(*existingBackup)))
			}
		} else {
			resultBuilder.WriteString("set backup key for generation " + strconv.FormatUint(uint64(targetGen), 10))
		}
	}

	if genZeroCorrected {
		resultBuilder.WriteString(" (generation 0 corrected)")
	}

	return mapping.StrPtr(resultBuilder.String())
}

//go:wasmexport createKey
func CreateKey(_ *string) *string {
	// leave this as owner always
	checkOwner()

	// NN#3 (S2-close completeness F-1): refuse a new key generation while any superseded
	// (retiring/draining) generation still holds funds — else multiple funded old keys
	// pile up, defeating rotation's purpose (each live key is a reconstruction target).
	// Drain the prior generation (migrateVault) first. Genesis / a clean rotation passes
	// trivially (no funded superseded gen). Registry-based (S5 hardens with SPV).
	funded, nn3err := mapping.AnyFundedSupersededGen()
	if nn3err != nil {
		ce.CustomAbort(nn3err)
	}
	if funded {
		ce.CustomAbort(ce.NewContractError(ce.ErrTransaction,
			"cannot create a new key while a superseded generation still holds funds — drain it (migrateVault) first (NN#3)"))
	}

	// S1.3: mint the NEXT generation as a pending vault (genesis mints gen-0),
	// bound to the active generation as predecessor, then request its TSS key. The
	// live vault is untouched — it keeps receiving deposits and signing until an
	// explicit activateKey cuts over. Refuses if a keygen is already in flight.
	height, _ := blocklist.LastHeightFromState() // 0 pre-genesis (no blocks yet) is fine
	gen, keyId, err := mapping.MintNextGeneration(height)
	if err != nil {
		ce.CustomAbort(err)
	}
	sdk.TssCreateKey(keyId, "ecdsa", 365)
	return mapping.StrPtr("minted generation " + strconv.FormatUint(uint64(gen), 10) + ", key id: " + keyId + " (awaiting keygen)")
}

//go:wasmexport renewKey
func RenewKey(_ *string) *string {
	// leave this as owner always
	checkOwner()

	// S1.3 (D-2): renew every fund-holding generation's key — active AND retiring — so
	// a retiring generation that still custodies unswept funds cannot have its TSS key
	// expire out from under it (never-brick). RenewableVaultKeyIds filters to keys that
	// are currently "active" (round-2 fix): sdk.TssRenewKey ABORTS THE WHOLE TX on any
	// un-renewable key, so renewing a bad key would block renewing every OTHER key —
	// including the live active one. It also folds an unmigrated legacy gen-0 first.
	keyIds, skipped, err := mapping.RenewableVaultKeyIds()
	if err != nil {
		ce.CustomAbort(err)
	}
	for _, keyId := range keyIds {
		sdk.TssRenewKey(keyId, 365)
	}
	result := "renewed keys: " + strings.Join(keyIds, ",")
	if len(skipped) > 0 {
		// L-1: surface fund-holding gens whose key could NOT be renewed (retired/missing)
		// — a never-brick #1 warning, not a silent success. Space-separated so the
		// renewed (comma-joined) list stays unambiguous.
		sdk.Log("warn|renew-skipped|" + strings.Join(skipped, " "))
		result += "; skipped (unrenewable, fund-holding): " + strings.Join(skipped, " ")
	}
	return mapping.StrPtr(result)
}

//go:wasmexport activateKey
func ActivateKey(input *string) *string {
	// leave this as owner always
	checkOwner()

	// S1.3: cut over to the pending generation. Its predecessor moves to RETIRING
	// (keeps keys + funds, still fully spendable); it is NEVER purged here (S5 purges
	// only after funds are gone). Aborts on incomplete keygen or broken lineage,
	// leaving the live vault untouched.
	height, _ := blocklist.LastHeightFromState()
	activated, retired, hadPredecessor, err := mapping.ActivatePendingGeneration(height, input != nil && strings.Contains(*input, `"strand_sweep":true`))
	if err != nil {
		ce.CustomAbort(err)
	}
	if hadPredecessor {
		return mapping.StrPtr("activated generation " + strconv.FormatUint(uint64(activated), 10) +
			"; generation " + strconv.FormatUint(uint64(retired), 10) + " now retiring")
	}
	return mapping.StrPtr("activated generation " + strconv.FormatUint(uint64(activated), 10))
}

//go:wasmexport discardPendingKey
func DiscardPendingKey(_ *string) *string {
	// leave this as owner always
	checkOwner()

	// S1.3 never-brick escape: drop a stalled/failed pending keygen so the owner can
	// re-mint. Only ever removes a PENDING vault (which holds no funds); the
	// generation number is not reused.
	discarded, err := mapping.DiscardPendingGeneration()
	if err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr("discarded pending generation " + strconv.FormatUint(uint64(discarded), 10))
}

//go:wasmexport migrateVault
func MigrateVault(_ *string) *string {
	checkNoReentry("migrateVault")
	// Owner or the appointed vault operator (see checkOperator): an operational op
	// an off-chain driver must be able to call. NN#1 still constrains the destination
	// regardless of caller.
	checkOperator()

	// S2: sweep one tranche of a retiring/draining generation's confirmed UTXOs to the
	// successor (active) vault. PAUSE-GATED (S2-close completeness F-2 / V-8): confirmSpend
	// — the only path that promotes a sweep's output — is itself pause-gated, so sweeping
	// during a pause would strand the unconfirmed output (worse if the pause outlasts
	// header retention → the confirm proof is pruned). Keep migration consistent with
	// confirm. True evacuation-during-pause (exempt BOTH sides for a whitelisted evac key)
	// is the deferred V-8 design (S3). NN#1 still constrains the destination regardless.
	checkNotPaused()
	publicKeys, err := loadPublicKeys()
	if err != nil {
		ce.CustomAbort(err)
	}
	contractState, err := mapping.IntializeContractState(publicKeys, NetworkMode)
	if err != nil {
		ce.CustomAbort(ce.Prepend(err, "error initializing contract state"))
	}
	result, err := contractState.HandleMigrateVault()
	if err != nil {
		ce.CustomAbort(err)
	}
	err = contractState.SaveToState()
	if err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr(result)
}

//go:wasmexport redriveSpend
func RedriveSpend(input *string) *string {
	checkNoReentry("redriveSpend")
	// L7-01: owner or the appointed vault operator (see checkOperator), like
	// migrateVault. A re-drive can only RAISE the fee on an already-authorized spend,
	// so it is safe for the operator to trigger.
	checkOperator()
	// PAUSE-GATED (spec v2 D5): a re-drive SIGNS a new replacement spend + adjusts the fee
	// reserve — a NEW spend authorization, not a mere reconciliation, so a pause gates it
	// (confirmSpend's settle stays pause-exempt). The owner controls both; unpause to re-drive.
	checkNotPaused()
	if input == nil || *input == "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "redriveSpend requires the stuck txid"))
	}
	publicKeys, err := loadPublicKeys()
	if err != nil {
		ce.CustomAbort(err)
	}
	contractState, err := mapping.IntializeContractState(publicKeys, NetworkMode)
	if err != nil {
		ce.CustomAbort(ce.Prepend(err, "error initializing contract state"))
	}
	result, err := contractState.HandleRedrive(*input)
	if err != nil {
		ce.CustomAbort(err)
	}
	err = contractState.SaveToState()
	if err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr(result)
}

//go:wasmexport abandonSweep
func AbandonSweep(input *string) *string {
	checkNoReentry("abandonSweep")
	// H-2 (VR2-27): PERMISSIONLESS. Every condition is on-chain state (a single legacy
	// input, re-driven at least once, unconfirmed SweepAbandonBlocks after its latest build,
	// the write-off covered by the reserve surplus), so no trusted caller is needed, the
	// way Chainflip aborts a broadcast no authority can land. PAUSE-GATED: it deletes a
	// registry entry and debits the reserve; the late settle of an abandoned sweep stays
	// pause-exempt in confirmSpend.
	checkNotPaused()
	if input == nil || *input == "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "abandonSweep requires the stuck sweep txid"))
	}
	publicKeys, err := loadPublicKeys()
	if err != nil {
		ce.CustomAbort(err)
	}
	contractState, err := mapping.IntializeContractState(publicKeys, NetworkMode)
	if err != nil {
		ce.CustomAbort(ce.Prepend(err, "error initializing contract state"))
	}
	result, err := contractState.HandleAbandonStuckSweep(*input)
	if err != nil {
		ce.CustomAbort(err)
	}
	err = contractState.SaveToState()
	if err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr(result)
}

//go:wasmexport retireVault
func RetireVault(_ *string) *string {
	// Owner or the appointed vault operator (see checkOperator). retireVault is
	// fund-gated (it only advances a DRAINED generation), so the operator cannot
	// retire a gen that still holds funds.
	checkOperator()

	// S5.0: reconcile the superseded-generation lifecycle tail (DRAINING→INACTIVE→PURGED)
	// against the live UTXO registry + BTC height. PAUSE-GATED (like migrateVault): a purge
	// retires a gen's address out of the deposit-matchable set and — via S5.1 — signals TSS
	// share destruction, exactly the irreversible actions that must NOT proceed during an
	// emergency pause. This op performs NO key destruction itself; it only drives contract
	// status. Idempotent: a call with nothing to transition writes the (unchanged) registry
	// and returns "no generation transitions".
	checkNotPaused()
	// ABORT (do not proceed at height 0) if the block height is unavailable. height=0
	// would anchor a DRAINING→INACTIVE transition at InactiveHeight=0, which the
	// canPurgeGen fail-closed guard then treats as "never inactivated" — permanently
	// stranding that gen (safe-but-stuck). Fail loudly instead of relying on a guard in
	// another function (S5 council L-1, flagged by 3 lenses). A real DRAINING gen cannot
	// coexist with height==0 (S2 requires seeded blocks), so this never fires in practice.
	height, err := blocklist.LastHeightFromState()
	if err != nil {
		ce.CustomAbort(ce.Prepend(err, "retireVault: block height unavailable"))
	}
	result, err := mapping.ReconcileRetiringVaults(height, NetworkMode)
	if err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr(result)
}

//go:wasmexport writeOffDust
func WriteOffDust(_ *string) *string {
	checkNoReentry("writeOffDust")
	// Owner or the appointed vault operator (see checkOperator). Gated on provable
	// un-sweepability inside HandleWriteOffDust, so the operator cannot write off a
	// residual that could still be swept economically.
	checkOperator()

	// V-1 dust-escape fix: force-retire a superseded generation's residual that is
	// provably un-sweepable at the fixed minimum fee rate (see dust_writeoff.go). PAUSE-
	// GATED (like migrateVault/retireVault): this op deletes registry UTXOs and debits
	// Supply, exactly the kind of state mutation that must not proceed during an
	// emergency pause.
	checkNotPaused()

	publicKeys, err := loadPublicKeys()
	if err != nil {
		ce.CustomAbort(err)
	}
	contractState, err := mapping.IntializeContractState(publicKeys, NetworkMode)
	if err != nil {
		ce.CustomAbort(ce.Prepend(err, "error initializing contract state"))
	}
	// ABORT if the block height is unavailable (mirrors retireVault: fail loudly rather
	// than proceed with an ambiguous height, even though this op's own logic does not
	// consume height today — see HandleWriteOffDust's doc comment).
	height, err := blocklist.LastHeightFromState()
	if err != nil {
		ce.CustomAbort(ce.Prepend(err, "writeOffDust: block height unavailable"))
	}
	result, err := contractState.HandleWriteOffDust(height)
	if err != nil {
		ce.CustomAbort(err)
	}
	err = contractState.SaveToState()
	if err != nil {
		ce.CustomAbort(err)
	}
	return mapping.StrPtr(result)
}

//go:wasmexport setVaultOperator
func SetVaultOperator(input *string) *string {
	// Owner-only: appointing the operator is a governance act (the operator gains the
	// four operational vault ops). Unlike registerRouter this is deliberately
	// REPLACEABLE, not set-once — governance must be able to ROTATE the operator key
	// (or revoke it) without redeploying. An empty input clears the operator, so only
	// the owner can drive the rotation again.
	checkOwner()

	operator := ""
	if input != nil {
		operator = strings.TrimSpace(*input)
	}

	if operator == "" {
		sdk.StateDeleteObject(constants.VaultOperatorKey)
		return mapping.StrPtr("cleared vault operator (owner-only rotation)")
	}

	// Light shape check: the operator must be a VSC caller identity — either a Hive
	// account ("hive:...", e.g. a dedicated ops account) or a DID ("did:...", e.g. the
	// mapping-bot's did:pkh:eip155:...). Reject obvious garbage so a typo cannot
	// silently lock out the operator path — but do not over-constrain beyond that.
	if !strings.HasPrefix(operator, "hive:") && !strings.HasPrefix(operator, "did:") {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrInput, "vault operator must be a hive: account or a did: identity", ce.MsgBadInput),
		)
	}

	sdk.StateSetObject(constants.VaultOperatorKey, operator)
	return mapping.StrPtr("set vault operator to: " + operator)
}

//go:wasmexport registerRouter
func RegisterRouter(input *string) *string {
	checkOwner()

	var router mapping.RouterContract
	err := tinyjson.Unmarshal([]byte(*input), &router)
	if err != nil {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrInput, err.Error(), ce.MsgBadInput),
		)
	}

	var resultBuilder strings.Builder

	if router.ContractId != "" {
		existingRouter := sdk.StateGetObject(constants.RouterContractIdKey)
		// VR2-20: set-once on EVERY network, testnet and regtest included.
		//
		// The other two set-once keys relaxed for testnet (primary/backup public
		// keys) are re-derived from the vault list on every init, so re-pointing
		// them does not stick. This one has no such backstop: it is read straight
		// off state on the deposit path, where a swap-tagged deposit credits the
		// contract itself with the freshly mapped amount and then grants the
		// registered router an ALLOWANCE over exactly that credit. Re-pointing it
		// therefore handed an arbitrary contract a live spend authority over real
		// deposits, and a router that returns a plausible non-zero amount_out is
		// treated as SUCCESS — so the theft commits rather than rolling back.
		if *existingRouter == "" {
			sdk.StateSetObject(constants.RouterContractIdKey, router.ContractId)
			resultBuilder.WriteString("set router contract ID to: " + router.ContractId)
		} else {
			resultBuilder.WriteString("router contract ID already registered: " + *existingRouter)
		}
	}

	return mapping.StrPtr(resultBuilder.String())
}

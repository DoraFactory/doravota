package app

import (
	"encoding/json"
	"fmt"
	"log"
	"slices"

	"github.com/DoraFactory/doravota/app/wasmarchive"
	tmproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cosmos/cosmos-sdk/codec"
	servertypes "github.com/cosmos/cosmos-sdk/server/types"
	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	slashingtypes "github.com/cosmos/cosmos-sdk/x/slashing/types"
	"github.com/cosmos/cosmos-sdk/x/staking"
	stakingtypes "github.com/cosmos/cosmos-sdk/x/staking/types"
	upgradetypes "github.com/cosmos/cosmos-sdk/x/upgrade/types"
	ibc "github.com/cosmos/ibc-go/v11/modules/core"
	channeltypes "github.com/cosmos/ibc-go/v11/modules/core/04-channel/types"
	host "github.com/cosmos/ibc-go/v11/modules/core/24-host"
	ibcexported "github.com/cosmos/ibc-go/v11/modules/core/exported"
	ibckeeper "github.com/cosmos/ibc-go/v11/modules/core/keeper"
)

// ExportAppStateAndValidators exports the state of the application for a genesis
// file.
func (app *App) ExportAppStateAndValidators(
	forZeroHeight bool,
	jailAllowedAddrs []string,
	modulesToExport []string,
) (servertypes.ExportedApp, error) {
	// as if they could withdraw from the start of the next block
	ctx := app.NewContextLegacy(true, tmproto.Header{Height: app.LastBlockHeight()})

	// Check the selected height before zero-height preparation or concurrent
	// SDK genesis workers. Both IBC layouts report consensus version 8.
	if len(modulesToExport) == 0 || slices.Contains(modulesToExport, ibcexported.ModuleName) {
		if !ctx.KVStore(app.keys[upgradetypes.StoreKey]).Has([]byte(pqcSLHMarker)) {
			return servertypes.ExportedApp{}, fmt.Errorf("cannot export IBC at height %d before %s: use the dorad binary matching that height (v1.2.0 immediately before the upgrade)", ctx.BlockHeight(), PQCSLHUpgradeName)
		}
		store := ctx.KVStore(app.keys[ibcexported.StoreKey])
		it := storetypes.KVStorePrefixIterator(store, []byte(host.KeyNextSeqSendPrefix+"//"))
		legacy := it.Valid()
		it.Close()
		if legacy {
			return servertypes.ExportedApp{}, fmt.Errorf("cannot export IBC at height %d: legacy send sequences remain after %s", ctx.BlockHeight(), PQCSLHUpgradeName)
		}
	}

	// We export at last height + 1, because that's the height at which
	// Tendermint will start InitChain.
	height := app.LastBlockHeight() + 1
	if forZeroHeight {
		if err := app.PQCAuthKeeper.ValidateZeroHeightExport(ctx); err != nil {
			return servertypes.ExportedApp{}, err
		}
		height = 0
		app.prepForZeroHeightGenesis(ctx, jailAllowedAddrs)
	}

	includeArchive := len(modulesToExport) == 0 || slices.Contains(modulesToExport, wasmarchive.GenesisKey)
	archiveOnly := len(modulesToExport) == 1 && modulesToExport[0] == wasmarchive.GenesisKey
	modulesToExport = slices.DeleteFunc(slices.Clone(modulesToExport), func(s string) bool { return s == wasmarchive.GenesisKey })
	genState := map[string]json.RawMessage{}
	var err error
	if !archiveOnly {
		genState, err = app.mm.ExportGenesisForModules(ctx, app.appCodec, modulesToExport)
	}
	if err != nil {
		return servertypes.ExportedApp{}, err
	}
	if includeArchive {
		raw, err := wasmarchive.ExportGenesis(ctx, app.keys[wasmarchive.StoreKey])
		if err != nil {
			return servertypes.ExportedApp{}, err
		}
		genState[wasmarchive.GenesisKey] = raw
	}
	appState, err := json.MarshalIndent(genState, "", "  ")
	if err != nil {
		return servertypes.ExportedApp{}, err
	}

	validators, err := staking.WriteValidators(ctx, app.StakingKeeper)
	return servertypes.ExportedApp{
		AppState:        appState,
		Validators:      validators,
		Height:          height,
		ConsensusParams: app.BaseApp.GetConsensusParams(ctx),
	}, err
}

// prepForZeroHeightGenesis prepares for a fresh genesis
//
// NOTE zero height genesis is a temporary feature which will be deprecated
// in favour of export at a block height
func (app *App) prepForZeroHeightGenesis(ctx sdk.Context, jailAllowedAddrs []string) {
	applyAllowedAddrs := false

	// check if there is a allowed address list
	if len(jailAllowedAddrs) > 0 {
		applyAllowedAddrs = true
	}

	allowedAddrsMap := make(map[string]bool)

	for _, addr := range jailAllowedAddrs {
		_, err := sdk.ValAddressFromBech32(addr)
		if err != nil {
			log.Fatal(err)
		}
		allowedAddrsMap[addr] = true
	}

	/* Just to be safe, assert the invariants on current state. */

	/* Handle fee distribution state. */

	// withdraw all validator commission
	if err := app.StakingKeeper.IterateValidators(ctx, func(_ int64, val stakingtypes.ValidatorI) (stop bool) {
		_, _ = app.DistrKeeper.WithdrawValidatorCommission(ctx, sdk.MustValAddressFromBech32(val.GetOperator()))
		return false
	}); err != nil {
		panic(err)
	}

	// withdraw all delegator rewards
	dels, err := app.StakingKeeper.GetAllDelegations(ctx)
	if err != nil {
		panic(err)
	}
	for _, delegation := range dels {
		valAddr, err := sdk.ValAddressFromBech32(delegation.ValidatorAddress)
		if err != nil {
			panic(err)
		}

		delAddr := sdk.MustAccAddressFromBech32(delegation.DelegatorAddress)

		_, _ = app.DistrKeeper.WithdrawDelegationRewards(ctx, delAddr, valAddr)
	}

	// clear validator slash events
	app.DistrKeeper.DeleteAllValidatorSlashEvents(ctx)

	// clear validator historical rewards
	app.DistrKeeper.DeleteAllValidatorHistoricalRewards(ctx)

	// set context height to zero
	height := ctx.BlockHeight()
	ctx = ctx.WithBlockHeight(0)

	// reinitialize all validators
	if err := app.StakingKeeper.IterateValidators(ctx, func(_ int64, val stakingtypes.ValidatorI) (stop bool) {
		valAddr := sdk.MustValAddressFromBech32(val.GetOperator())
		// donate any unwithdrawn outstanding reward fraction tokens to the community pool
		scraps, err := app.DistrKeeper.GetValidatorOutstandingRewardsCoins(ctx, valAddr)
		if err != nil {
			panic(err)
		}
		feePool, err := app.DistrKeeper.FeePool.Get(ctx)
		if err != nil {
			panic(err)
		}
		feePool.CommunityPool = feePool.CommunityPool.Add(scraps...)
		if err := app.DistrKeeper.FeePool.Set(ctx, feePool); err != nil {
			panic(err)
		}

		if err := app.DistrKeeper.Hooks().AfterValidatorCreated(ctx, valAddr); err != nil {
			panic(err)
		}
		return false
	}); err != nil {
		panic(err)
	}

	// reinitialize all delegations
	for _, del := range dels {
		valAddr, err := sdk.ValAddressFromBech32(del.ValidatorAddress)
		if err != nil {
			panic(err)
		}
		delAddr := sdk.MustAccAddressFromBech32(del.DelegatorAddress)

		if err := app.DistrKeeper.Hooks().BeforeDelegationCreated(ctx, delAddr, valAddr); err != nil {
			// never called as BeforeDelegationCreated always returns nil
			panic(fmt.Errorf("error while incrementing period: %w", err))
		}

		if err := app.DistrKeeper.Hooks().AfterDelegationModified(ctx, delAddr, valAddr); err != nil {
			// never called as AfterDelegationModified always returns nil
			panic(fmt.Errorf("error while creating a new delegation period record: %w", err))
		}
	}

	// reset context height
	ctx = ctx.WithBlockHeight(height)

	/* Handle staking state. */

	// iterate through redelegations, reset creation height
	if err := app.StakingKeeper.IterateRedelegations(ctx, func(_ int64, red stakingtypes.Redelegation) (stop bool) {
		for i := range red.Entries {
			red.Entries[i].CreationHeight = 0
		}
		if err := app.StakingKeeper.SetRedelegation(ctx, red); err != nil {
			panic(err)
		}
		return false
	}); err != nil {
		panic(err)
	}

	// iterate through unbonding delegations, reset creation height
	if err := app.StakingKeeper.IterateUnbondingDelegations(ctx, func(_ int64, ubd stakingtypes.UnbondingDelegation) (stop bool) {
		for i := range ubd.Entries {
			ubd.Entries[i].CreationHeight = 0
		}
		if err := app.StakingKeeper.SetUnbondingDelegation(ctx, ubd); err != nil {
			panic(err)
		}
		return false
	}); err != nil {
		panic(err)
	}

	// Iterate through validators by power descending, reset bond heights, and
	// update bond intra-tx counters.
	store := ctx.KVStore(app.GetKey(stakingtypes.StoreKey))
	iter := storetypes.KVStoreReversePrefixIterator(store, stakingtypes.ValidatorsKey)
	counter := int16(0)

	for ; iter.Valid(); iter.Next() {
		addr := sdk.ValAddress(stakingtypes.AddressFromValidatorsKey(iter.Key()))
		validator, err := app.StakingKeeper.GetValidator(ctx, addr)
		if err != nil {
			panic(err)
		}

		validator.UnbondingHeight = 0
		if applyAllowedAddrs && !allowedAddrsMap[addr.String()] {
			validator.Jailed = true
		}

		if err := app.StakingKeeper.SetValidator(ctx, validator); err != nil {
			panic(err)
		}
		counter++
	}

	if err := iter.Close(); err != nil {
		app.Logger().Error("error while closing the key-value store reverse prefix iterator: ", err)
		return
	}

	_, err = app.StakingKeeper.ApplyAndReturnValidatorSetUpdates(ctx)
	if err != nil {
		log.Fatal(err)
	}

	/* Handle slashing state. */

	// reset start height on signing infos
	if err := app.SlashingKeeper.IterateValidatorSigningInfos(
		ctx,
		func(addr sdk.ConsAddress, info slashingtypes.ValidatorSigningInfo) (stop bool) {
			info.StartHeight = 0
			if err := app.SlashingKeeper.SetValidatorSigningInfo(ctx, addr, info); err != nil {
				panic(err)
			}
			return false
		},
	); err != nil {
		panic(err)
	}
}

// v11.3.0 stops iterating v1 sequences on the first v2 key in the shared
// nextSequenceSend/ prefix. Preserve both sets in mixed-state exports.
type ibcExportModule struct {
	ibc.AppModule
	keeper *ibckeeper.Keeper
}

func (m ibcExportModule) ExportGenesis(ctx sdk.Context, cdc codec.JSONCodec) json.RawMessage {
	state := ibc.ExportGenesis(ctx, *m.keeper)
	v1 := &state.ChannelGenesis
	if len(v1.SendSequences) != len(v1.Channels) {
		v1.SendSequences = make([]channeltypes.PacketSequence, 0, len(v1.Channels))
		for _, ch := range v1.Channels {
			seq, found := m.keeper.ChannelKeeper.GetNextSequenceSend(ctx, ch.PortId, ch.ChannelId)
			if !found || seq == 0 {
				panic(fmt.Errorf("missing IBC send sequence for %s/%s", ch.PortId, ch.ChannelId))
			}
			v1.SendSequences = append(v1.SendSequences, channeltypes.NewPacketSequence(ch.PortId, ch.ChannelId, seq))
		}
	}
	return cdc.MustMarshalJSON(state)
}

package app_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"cosmossdk.io/log/v2"
	dbm "github.com/cosmos/cosmos-db"
	"github.com/cosmos/cosmos-sdk/baseapp"
	simtestutil "github.com/cosmos/cosmos-sdk/testutil/sims"
	"github.com/stretchr/testify/require"

	"cosmossdk.io/core/header"
	"encoding/binary"
	"github.com/DoraFactory/doravota/app"
	aminoUpgrade "github.com/DoraFactory/doravota/app/upgrades/amino"
	"github.com/DoraFactory/doravota/app/upgrades/sdk055"
	"github.com/DoraFactory/doravota/app/wasmarchive"
	pqctypes "github.com/DoraFactory/doravota/x/pqcauth/types"
	abci "github.com/cometbft/cometbft/abci/types"
	tmproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cosmos/cosmos-sdk/types/module"
	upgrade "github.com/cosmos/cosmos-sdk/x/upgrade"
	upgradetypes "github.com/cosmos/cosmos-sdk/x/upgrade/types"
)

// The actual application must recognize the exact proposal/Cosmovisor name.
func TestVersionedUpgradeHandlerRegistration(t *testing.T) {
	opts := simtestutil.AppOptionsMap{}
	db := dbm.NewMemDB()
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	instance := app.New(log.NewNopLogger(), db, nil, true, map[int64]bool{},
		simulationHome(t, opts), 0, app.MakeEncodingConfig(), opts,
		baseapp.SetChainID("upgrade-name-test"))
	for _, name := range []string{"0.3.1", "0.4.0", "0.4.2", "0.4.3", "0.4.4", "0.5.0", "v1.0.0", "v1.0.1", "v1.1.0", "v1.2.0"} {
		require.True(t, instance.UpgradeKeeper.HasHandler(name), name)
	}
	require.False(t, instance.UpgradeKeeper.HasHandler("wasm-retirement"))
	// The superseded unprefixed candidate name must not activate this release.
	require.False(t, instance.UpgradeKeeper.HasHandler("1.0.0"))
	require.False(t, instance.UpgradeKeeper.HasHandler("v0.5.0"))
	require.False(t, instance.UpgradeKeeper.HasHandler("sdk-v0.53-bridge"))
}

// A completed legacy upgrade must pass the SDK downgrade check without
// re-running its handler or changing the module version map.
func TestCompletedLegacyUpgradeRemainsRecognized(t *testing.T) {
	for _, name := range []string{"0.3.1", "0.4.0", "0.4.2", "0.4.3", "0.4.4", "v1.0.0", "v1.0.1", "v1.1.0", "v1.2.0"} {
		t.Run(name, func(t *testing.T) {
			a := policyTestApp(t)
			ctx := a.NewContextLegacy(true, tmproto.Header{}).WithHeaderInfo(header.Info{Height: 101})
			// The SDK's persisted done-key format is prefix, big-endian height, name.
			key := make([]byte, 9+len(name))
			key[0] = upgradetypes.DoneByte
			binary.BigEndian.PutUint64(key[1:9], 100)
			copy(key[9:], name)
			ctx.KVStore(a.GetKey(upgradetypes.StoreKey)).Set(key, []byte{1})
			before := module.VersionMap{"legacy-test-sentinel": 7}
			require.NoError(t, a.UpgradeKeeper.SetModuleVersionMap(ctx, before))
			response, err := upgrade.PreBlocker(ctx, a.UpgradeKeeper)
			require.NoError(t, err)
			require.False(t, response.IsConsensusParamsChanged())
			after, err := a.UpgradeKeeper.GetModuleVersionMap(ctx)
			require.NoError(t, err)
			require.Equal(t, before, after)
			completed, height, err := a.UpgradeKeeper.GetLastCompletedUpgrade(ctx)
			require.NoError(t, err)
			require.Equal(t, name, completed)
			require.EqualValues(t, 100, height)
			// Negative control: an unregistered completed plan must fail the same check.
			ctx.KVStore(a.GetKey(upgradetypes.StoreKey)).Delete(key)
			missingName := name + "-unregistered"
			missingKey := append(append([]byte{}, key[:9]...), []byte(missingName)...)
			ctx.KVStore(a.GetKey(upgradetypes.StoreKey)).Set(missingKey, []byte{1})
			a.UpgradeKeeper.SetDowngradeVerified(false)
			_, err = upgrade.PreBlocker(ctx, a.UpgradeKeeper)
			require.ErrorContains(t, err, "upgrade handler is missing for "+missingName)
		})
	}
}

// The release version and scheduled activation name must match on both networks.
func TestPQCValidationReleasePlan(t *testing.T) {
	raw, err := os.ReadFile("../VERSION")
	require.NoError(t, err)
	name := strings.TrimSpace(string(raw))
	require.Equal(t, app.PQCValidationUpgradeName, name)
	instance := policyTestApp(t)
	require.False(t, instance.UpgradeKeeper.HasHandler("v1.1.1"))
	require.True(t, instance.UpgradeKeeper.HasHandler(name))
	// Historical migration identities must not be renamed to the new candidate.
	require.Equal(t, "v1.0.1", aminoUpgrade.UpgradeName)
	require.Equal(t, "v1.0.0", sdk055.UpgradeName)
	require.Equal(t, "v1.0.0", wasmarchive.UpgradeName)
	require.Equal(t, "v1.1.0", app.PQCAuthUpgradeName)
}

func TestPQCValidationUpgradeBoundary(t *testing.T) {
	c := newPQCChain(t)
	a := c.app
	ctx := a.NewNextBlockContext(tmproto.Header{ChainID: "policy-test", Height: 20}).WithHeaderInfo(header.Info{Height: 20})
	store := ctx.KVStore(a.GetKey(upgradetypes.StoreKey))
	store.Delete([]byte("vota/pqcauth/validation/v1.2.0"))
	before, err := a.UpgradeKeeper.GetModuleVersionMap(ctx)
	require.NoError(t, err)
	params := a.PQCAuthKeeper.GetParams(ctx)
	_, err = a.PreBlocker(ctx, nil)
	require.ErrorContains(t, err, app.PQCValidationUpgradeName)
	plan := upgradetypes.Plan{Name: app.PQCValidationUpgradeName, Height: 21}
	require.NoError(t, a.UpgradeKeeper.ScheduleUpgrade(ctx, plan))
	_, err = a.PreBlocker(ctx, nil)
	require.ErrorContains(t, err, app.PQCValidationUpgradeName)
	ctx = ctx.WithBlockHeight(21).WithHeaderInfo(header.Info{Height: 21})
	_, err = a.PreBlocker(ctx, nil)
	require.NoError(t, err)
	done, err := a.UpgradeKeeper.GetDoneHeight(ctx, plan.Name)
	require.NoError(t, err)
	require.EqualValues(t, 21, done)
	after, err := a.UpgradeKeeper.GetModuleVersionMap(ctx)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, params, a.PQCAuthKeeper.GetParams(ctx))
	ctx = ctx.WithBlockHeight(22).WithHeaderInfo(header.Info{Height: 22})
	_, err = a.PreBlocker(ctx, nil)
	require.NoError(t, err)
}

func TestPQCValidationRequiresMarkerInUpgradeBlock(t *testing.T) {
	a := newPQCChain(t).app
	ctx := a.NewNextBlockContext(tmproto.Header{ChainID: "policy-test", Height: 20}).WithHeaderInfo(header.Info{Height: 20})
	ctx.KVStore(a.GetKey(upgradetypes.StoreKey)).Delete([]byte("vota/pqcauth/validation/v1.2.0"))
	plan := upgradetypes.Plan{Name: app.PQCValidationUpgradeName, Height: 21}
	require.NoError(t, a.UpgradeKeeper.ScheduleUpgrade(ctx, plan))
	// A handler reporting success without writing the marker must fail at H.
	a.UpgradeKeeper.SetUpgradeHandler(plan.Name, func(_ context.Context, _ upgradetypes.Plan, versions module.VersionMap) (module.VersionMap, error) {
		return versions, nil
	})
	ctx = ctx.WithBlockHeight(plan.Height).WithHeaderInfo(header.Info{Height: plan.Height})
	_, err := a.PreBlocker(ctx, nil)
	require.ErrorContains(t, err, "activation marker missing after pre-block")
}

func TestPQCValidationRequiresInitializedParams(t *testing.T) {
	a := newPQCChain(t).app
	ctx := a.NewNextBlockContext(tmproto.Header{ChainID: "policy-test", Height: 21}).WithHeaderInfo(header.Info{Height: 21})
	upgrades := ctx.KVStore(a.GetKey(upgradetypes.StoreKey))
	marker := []byte("vota/pqcauth/validation/v1.2.0")
	upgrades.Delete(marker)
	for _, data := range []string{`{}`, `{"pqcauth":null}`} {
		_, err := a.InitChainer(ctx, &abci.RequestInitChain{AppStateBytes: []byte(data)})
		require.ErrorContains(t, err, "missing pqcauth genesis")
		require.False(t, upgrades.Has(marker))
	}

	paramsStore := ctx.KVStore(a.GetKey(pqctypes.StoreKey))
	plan := upgradetypes.Plan{Name: app.PQCValidationUpgradeName, Height: 21}
	paramsStore.Delete(pqctypes.ParamsKey)
	require.ErrorContains(t, a.UpgradeKeeper.ApplyUpgrade(ctx, plan), "missing persisted pqcauth parameters")
	require.False(t, upgrades.Has(marker))
	paramsStore.Set(pqctypes.ParamsKey, []byte{0xff})
	require.Error(t, a.UpgradeKeeper.ApplyUpgrade(ctx, plan))
	require.False(t, upgrades.Has(marker))
}

func TestPQCSLHUpgradeRequiresScheduledHeightAndCalibratedFloor(t *testing.T) {
	a := newPQCChain(t).app
	ctx := a.NewNextBlockContext(tmproto.Header{ChainID: "policy-test", Height: 20}).WithHeaderInfo(header.Info{Height: 20})
	ctx = ctx.WithConsensusParams(a.GetConsensusParams(ctx))
	ctx.KVStore(a.GetKey(upgradetypes.StoreKey)).Delete([]byte("vota/pqcauth/validation/slh-dsa-sha2-128s"))
	before := a.PQCAuthKeeper.GetParams(ctx)
	require.Zero(t, before.SlhVerificationGasFloor)
	_, err := a.PreBlocker(ctx, nil)
	require.ErrorContains(t, err, app.PQCSLHUpgradeName)
	plan := upgradetypes.Plan{Name: app.PQCSLHUpgradeName, Height: 21}
	require.NoError(t, a.UpgradeKeeper.ScheduleUpgrade(ctx, plan))
	_, err = a.PreBlocker(ctx, nil)
	require.ErrorContains(t, err, app.PQCSLHUpgradeName)
	ctx = ctx.WithBlockHeight(plan.Height).WithHeaderInfo(header.Info{Height: plan.Height})
	_, err = a.PreBlocker(ctx, nil)
	if pqctypes.MinimumSLHVerificationGas == 0 {
		require.ErrorContains(t, err, "calibrated")
		require.Equal(t, before, a.PQCAuthKeeper.GetParams(ctx))
		return
	}
	require.NoError(t, err)
	before.SlhVerificationGasFloor = pqctypes.MinimumSLHVerificationGas
	require.Equal(t, before, a.PQCAuthKeeper.GetParams(ctx))
	done, err := a.UpgradeKeeper.GetDoneHeight(ctx, plan.Name)
	require.NoError(t, err)
	require.Equal(t, plan.Height, done)
}

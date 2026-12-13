package app_test

import (
	"io"
	"testing"
	"time"

	"github.com/DoraFactory/doravota/app"
	pqcauth "github.com/DoraFactory/doravota/x/pqcauth"
	pqctypes "github.com/DoraFactory/doravota/x/pqcauth/types"
	abci "github.com/cometbft/cometbft/abci/types"
	tmproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cosmos/cosmos-sdk/store/v2/snapshots"
	snapshottypes "github.com/cosmos/cosmos-sdk/store/v2/snapshots/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	upgradetypes "github.com/cosmos/cosmos-sdk/x/upgrade/types"
	"github.com/stretchr/testify/require"
)

func TestPendingRotationAtSLHUpgrade(t *testing.T) {
	params := pqctypes.DefaultParams()
	params.GovernanceSafetyDelayBlocks = 4
	c := newPQCChain(t, params)
	old, next := reviewEnroll(t, c)
	owner := sdk.AccAddress(c.key.PubKey().Address())
	voteHeight := c.height + 1
	ctx := c.app.NewNextBlockContext(tmproto.Header{Height: voteHeight, ChainID: "policy-test", Time: c.stamp.Add(time.Duration(voteHeight) * time.Second)})
	request := c.app.PQCAuthKeeper.GetParams(ctx)
	request.VerificationGas = pqctypes.MinimumSLHVerificationGas + 100
	priceHeight := voteHeight + int64(params.GovernanceSafetyDelayBlocks)
	upgradeHeight := voteHeight + 1
	authority := c.app.PQCAuthKeeper.Authority()
	plan := upgradetypes.Plan{Name: app.PQCSLHUpgradeName, Height: upgradeHeight}
	seedPQCReadyProposal(t, c, ctx, 10,
		&pqctypes.MsgUpdateParams{Authority: authority, Params: request},
		&upgradetypes.MsgSoftwareUpgrade{Authority: authority, Plan: plan},
	)
	c.app.SimWriteState()
	pk, proof := reviewProof(t, c, next, 3, pqctypes.KeyRole_KEY_ROLE_SIGNING, pqctypes.PurposeRotateSigning, 1, pqctypes.RotateProofContext)
	r := c.block(t, c.tx(t, c.key, old, &pqctypes.MsgRotateKey{Owner: owner.String(), ExpectedNewKeyId: 3, NewAlgorithm: next.Algorithm(), NewPublicKey: pk, NewKeyProof: proof}))
	require.Zero(t, r.Code, r.Log)
	before := c.app.NewContext(true).WithBlockHeight(c.height)
	scheduled, err := c.app.UpgradeKeeper.GetUpgradePlan(before)
	require.NoError(t, err)
	require.Equal(t, plan, scheduled)
	policy, ok := c.app.PQCAuthKeeper.GetAccountPolicy(before, owner)
	require.True(t, ok)
	require.EqualValues(t, upgradeHeight, policy.PendingEffectiveHeight)
	queued := c.app.PQCAuthKeeper.GetParams(before)
	require.Zero(t, queued.SlhVerificationGasFloor)
	require.NotNil(t, queued.Pending)
	require.EqualValues(t, priceHeight, queued.PendingActivationHeight)
	require.Equal(t, request.VerificationGas, queued.Pending.VerificationGas)
	// Mirror the absence of the new binary marker on a pre-upgrade store.
	ctx = c.app.NewNextBlockContext(tmproto.Header{Height: upgradeHeight, ChainID: "policy-test"})
	ctx.KVStore(c.app.GetKey(upgradetypes.StoreKey)).Delete([]byte("vota/pqcauth/validation/slh-dsa-sha2-128s/ibc-v11.3.0"))
	c.app.SimWriteState()
	c.block(t, nil)
	ctx = c.app.NewContext(true).WithBlockHeight(upgradeHeight)
	assertPrices := func(mlPrice, slhPrice uint64) {
		t.Helper()
		stored := c.app.PQCAuthKeeper.GetParams(c.app.NewContext(true))
		require.Equal(t, pqctypes.MinimumSLHVerificationGas, stored.SlhVerificationGasFloor)
		ml, err := stored.VerificationGasFor(pqctypes.Algorithm_ALGORITHM_ML_DSA_65)
		require.NoError(t, err)
		require.Equal(t, mlPrice, ml)
		slh, err := stored.VerificationGasFor(pqctypes.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S)
		require.NoError(t, err)
		require.Equal(t, slhPrice, slh)
	}
	upgraded := c.app.PQCAuthKeeper.GetParams(ctx)
	require.Equal(t, queued.Pending, upgraded.Pending)
	require.Equal(t, queued.PendingActivationHeight, upgraded.PendingActivationHeight)
	assertPrices(params.VerificationGas, pqctypes.MinimumSLHVerificationGas)
	key, activePolicy, ok := c.app.PQCAuthKeeper.GetActiveSigningKey(ctx, owner)
	require.True(t, ok)
	require.EqualValues(t, 3, key.KeyId)
	require.Equal(t, policy.PendingPolicyVersion, activePolicy.PolicyVersion)
	msg := selectionSend(c.key, c.other)
	bad := recheckResult(t, c, c.tx(t, c.key, old, msg), abci.CheckTxType_New)
	require.NotZero(t, bad.Code)
	r = c.block(t, c.tx(t, c.key, next, msg))
	require.Zero(t, r.Code, r.Log)
	for c.height < priceHeight {
		assertPrices(params.VerificationGas, pqctypes.MinimumSLHVerificationGas)
		c.block(t, nil)
	}
	assertPrices(request.VerificationGas, request.VerificationGas)
	require.Nil(t, c.app.PQCAuthKeeper.GetParams(c.app.NewContext(true)).Pending)
}

func TestSLHRecoverySurvivesGenesisAndSnapshot(t *testing.T) {
	p := minimumCapacityParams()
	p.SlhVerificationGasFloor = pqctypes.MinimumSLHVerificationGas
	c := newPQCChain(t, p)
	signing := lifecycleFactor(t, c, pqctypes.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S)
	recovery := capacityFactor(t, c)
	owner := sdk.AccAddress(c.key.PubKey().Address())
	r := c.block(t, c.tx(t, c.key, nil, lifecycleRegister(t, c, signing, recovery)))
	require.Zero(t, r.Code, r.Log)
	c.block(t, nil)
	next := lifecycleFactor(t, c, signing.Algorithm())
	pub, proof := reviewProof(t, c, next, 3, pqctypes.KeyRole_KEY_ROLE_SIGNING, pqctypes.PurposeRecoverSigning, 1, pqctypes.RecoveryKeyProofContext)
	msg := &pqctypes.MsgRecoverKey{Owner: owner.String(), RecoveryKeyId: 2, ExpectedNewSigningKeyId: 3, ExpectedRecoveryDelayBlocks: p.RecoveryDelayBlocks, NewSigningAlgorithm: next.Algorithm(), NewSigningPublicKey: pub, NewSigningKeyProof: proof}
	r = c.block(t, capacityPayerTx(t, c, msg, nil, nil, recovery))
	require.Zero(t, r.Code, r.Log)
	height := c.height
	expected := pqcauth.ExportGenesis(c.app.NewContext(true).WithBlockHeight(height), c.app.PQCAuthKeeper)
	compare := func(target *app.App, ctx sdk.Context) {
		require.Equal(t, expected, pqcauth.ExportGenesis(ctx.WithBlockHeight(height), target.PQCAuthKeeper))
		for _, step := range []struct {
			offset int64
			id     uint64
		}{{1, 1}, {int64(p.RecoveryDelayBlocks), 3}} {
			key, _, ok := target.PQCAuthKeeper.GetActiveSigningKey(ctx.WithBlockHeight(height+step.offset), owner)
			require.True(t, ok)
			require.Equal(t, step.id, key.KeyId)
		}
	}
	exported, err := c.app.ExportAppStateAndValidators(false, nil, nil)
	require.NoError(t, err)
	require.Equal(t, height+1, exported.Height)
	restored := policyTestApp(t)
	// The block cap may have been lowered independently after activation.
	exported.ConsensusParams.Block.MaxGas = 1000
	_, err = restored.InitChain(&abci.RequestInitChain{ChainId: "policy-test", InitialHeight: exported.Height, Time: c.stamp, ConsensusParams: &exported.ConsensusParams, AppStateBytes: exported.AppState})
	require.NoError(t, err)
	compare(restored, restored.NewContext(false))
	importedChain := *c
	importedChain.app = restored
	importedChain.block(t, nil)
	require.Equal(t, exported.Height, restored.LastBlockHeight())

	target := policyTestApp(t)
	chunks := make(chan io.ReadCloser)
	streamErr := make(chan error, 1)
	go func() {
		writer := snapshots.NewStreamWriter(chunks)
		err := c.app.CommitMultiStore().Snapshot(uint64(height), writer)
		if closeErr := writer.Close(); err == nil {
			err = closeErr
		}
		streamErr <- err
	}()
	reader, err := snapshots.NewStreamReader(chunks)
	require.NoError(t, err)
	defer reader.Close()
	_, err = target.CommitMultiStore().Restore(uint64(height), snapshottypes.CurrentFormat, reader)
	require.NoError(t, err)
	require.NoError(t, <-streamErr)
	require.Equal(t, c.app.LastCommitID(), target.LastCommitID())
	compare(target, target.NewUncachedContext(true, tmproto.Header{ChainID: "policy-test", Height: height}))
	snapshotChain := *c
	snapshotChain.app = target
	snapshotChain.block(t, nil)
	require.Equal(t, height+1, target.LastBlockHeight())
}

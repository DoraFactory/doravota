package keeper

import (
	"testing"

	"github.com/DoraFactory/doravota/x/pqcauth/types"
	tmproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/stretchr/testify/require"
)

func TestGovernanceCapacityUsesCurrentConsensusGas(t *testing.T) {
	for _, limit := range []int64{30_000_000, 30_000_001, -1, 0} {
		k, ctx := setupKeeper(t, 10)
		ctx = ctx.WithConsensusParams(tmproto.ConsensusParams{Block: &tmproto.BlockParams{MaxGas: limit}})
		p := types.DefaultParams()
		require.NoError(t, k.SetParams(ctx, p))
		requested := p
		requested.VerificationGas = types.AbsoluteMaxVerificationGas
		_, err := NewMsgServer(k).UpdateParams(ctx, &types.MsgUpdateParams{Authority: k.Authority(), Params: requested})
		if limit == 30_000_000 || limit == 0 {
			require.ErrorContains(t, err, "block max_gas")
			require.Equal(t, p, k.GetParams(ctx))
		} else {
			require.NoError(t, err)
		}
	}
}

func TestCapacityPreflightPreservesEmergencyGovernance(t *testing.T) {
	k, ctx := setupKeeper(t, 10)
	ctx = ctx.WithConsensusParams(tmproto.ConsensusParams{Block: &tmproto.BlockParams{MaxGas: 600_000_000}})
	p := types.DefaultParams()
	require.NoError(t, k.SetParams(ctx, p))
	p.EmergencyMode = types.EmergencyMode_EMERGENCY_MODE_PAUSE_NEW_KEYS
	_, err := NewMsgServer(k).UpdateParams(ctx, &types.MsgUpdateParams{Authority: k.Authority(), Params: p})
	require.NoError(t, err, "handler, not the caller, assigns emergency expiration")
	// An independently lowered block cap must not make parameter normalization
	// fail and halt the chain at the next BeginBlock.
	ctx = ctx.WithBlockHeight(11).WithConsensusParams(tmproto.ConsensusParams{Block: &tmproto.BlockParams{MaxGas: 1}})
	_, err = k.NormalizeParams(ctx)
	require.NoError(t, err)
	requested := k.GetParams(ctx).Effective(ctx.BlockHeight())
	requested.EmergencyMode = types.EmergencyMode_EMERGENCY_MODE_PAUSE_PQC_TRANSACTIONS
	requested.EmergencyExpiresHeight = 0
	_, err = NewMsgServer(k).UpdateParams(ctx, &types.MsgUpdateParams{Authority: k.Authority(), Params: requested})
	require.NoError(t, err, "an emergency-only update must remain possible after a block gas reduction")

	// Also exercise exact cancellation, rather than rescheduling an emergency
	// whose expiration is set by the handler.
	k2, ctx2 := setupKeeper(t, 10)
	ctx2 = ctx2.WithConsensusParams(tmproto.ConsensusParams{Block: &tmproto.BlockParams{MaxGas: 1}})
	active := types.DefaultParams()
	require.NoError(t, k2.SetParams(ctx2, active))
	restrictive := active
	restrictive.EnforcementMode = types.EnforcementMode_ENFORCEMENT_MODE_REQUIRED_FOR_REGISTERED
	_, err = NewMsgServer(k2).UpdateParams(ctx2, &types.MsgUpdateParams{Authority: k2.Authority(), Params: restrictive})
	require.NoError(t, err)
	require.NotNil(t, k2.GetParams(ctx2).Pending)
	response, err := NewMsgServer(k2).UpdateParams(ctx2, &types.MsgUpdateParams{Authority: k2.Authority(), Params: active})
	require.NoError(t, err)
	require.Zero(t, response.ActivationHeight)
	require.Nil(t, k2.GetParams(ctx2).Pending)
}

func TestSLHGovernanceReservesLifecycleGas(t *testing.T) {
	k, ctx := setupKeeper(t, 10)
	ctx = ctx.WithConsensusParams(tmproto.ConsensusParams{Block: &tmproto.BlockParams{MaxGas: 100_000}})
	p := types.DefaultParams()
	p.SlhVerificationGasFloor = types.MinimumSLHVerificationGas
	require.NoError(t, k.SetParams(ctx, p))
	requested := p
	requested.VerificationGas++
	_, err := NewMsgServer(k).UpdateParams(ctx, &types.MsgUpdateParams{Authority: k.Authority(), Params: requested})
	require.ErrorIs(t, err, types.ErrInvalidParams)
	require.Equal(t, p, k.GetParams(ctx))
}

func TestGovernancePreservesSLHFloor(t *testing.T) {
	// Use a valid non-minimum floor so both an increase and a decrease are
	// independently valid genesis prices but forbidden governance changes.
	const floor = types.MinimumSLHVerificationGas + 1
	for _, emergency := range []bool{false, true} {
		k, ctx := setupKeeper(t, 10)
		p := types.DefaultParams()
		requested := p
		requested.SlhVerificationGasFloor = floor
		update := &types.MsgUpdateParams{Authority: k.Authority(), Params: requested, EmergencyOnly: emergency}
		require.NoError(t, k.SetParams(ctx, p))
		_, err := NewMsgServer(k).UpdateParams(ctx, update)
		require.ErrorContains(t, err, "floor is immutable")
		require.Equal(t, p, k.GetParams(ctx), "governance cannot enable SLH on a legacy chain")

		p.SlhVerificationGasFloor = floor
		require.NoError(t, k.SetParams(ctx, p))
		if emergency {
			update.Params.EmergencyMode = types.EmergencyMode_EMERGENCY_MODE_PAUSE_NEW_KEYS
		} else {
			update.Params.EnforcementMode = types.EnforcementMode_ENFORCEMENT_MODE_REQUIRED_FOR_REGISTERED
		}
		for _, price := range []uint64{floor + 1, floor - 1} {
			update.Params.SlhVerificationGasFloor = price
			_, err := NewMsgServer(k).UpdateParams(ctx, update)
			require.ErrorContains(t, err, "floor is immutable")
			require.Equal(t, p, k.GetParams(ctx))
		}
		update.Params.SlhVerificationGasFloor = 0 // omitted in the protobuf used by older clients
		res, err := NewMsgServer(k).UpdateParams(ctx, update)
		require.NoError(t, err)
		require.Greater(t, res.ActivationHeight, uint64(ctx.BlockHeight()))
		require.Equal(t, floor, k.GetParams(ctx).SlhVerificationGasFloor)
		effective, err := k.NormalizeParams(ctx.WithBlockHeight(int64(res.ActivationHeight)))
		require.NoError(t, err)
		require.Equal(t, floor, effective.SlhVerificationGasFloor)
		require.Equal(t, update.Params.EnforcementMode, effective.EnforcementMode)
		require.Equal(t, update.Params.EmergencyMode, effective.EmergencyMode)
	}
}

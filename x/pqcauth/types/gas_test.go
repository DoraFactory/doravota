package types

import (
	"math"
	"testing"

	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"

	"github.com/stretchr/testify/require"
)

func TestEstimateVerificationGas(t *testing.T) {
	estimate, err := EstimateVerificationGas(DefaultParams(), 2, 3)
	require.NoError(t, err)
	require.Equal(t, uint64(2), estimate.SignatureVerifications)
	require.Equal(t, uint64(3), estimate.ProofVerifications)
	require.Equal(t, uint64(1_500), estimate.SignatureGas)
	require.Equal(t, uint64(2_250), estimate.ProofGas)
	require.Equal(t, uint64(3_750), estimate.Total)
}

func TestEstimateVerificationGasUsesSafeEffectiveDefaults(t *testing.T) {
	params := DefaultParams()
	params.VerificationGas = math.MaxUint64
	estimate, err := EstimateVerificationGas(params, 1, 1)
	require.NoError(t, err)
	require.Equal(t, DefaultVerificationGas, estimate.SignatureGas)
	require.Equal(t, DefaultVerificationGas, estimate.ProofGas)
}

func TestEstimateVerificationGasRejectsOverflow(t *testing.T) {
	_, err := EstimateVerificationGas(DefaultParams(), math.MaxUint64, 0)
	require.ErrorIs(t, err, ErrInvalidParams)

	params := DefaultParams()
	params.VerificationGas = AbsoluteMaxVerificationGas
	count := math.MaxUint64 / AbsoluteMaxVerificationGas
	_, err = EstimateVerificationGas(params, count, count)
	require.ErrorIs(t, err, ErrInvalidParams)
}

func TestSLHActivationAndMixedVerificationPrices(t *testing.T) {
	const floor = uint64(25_000) // illustrative fixture price
	legacy := DefaultParams()
	auth, kv := authtypes.DefaultParams(), storetypes.KVGasConfig()
	const nonCryptoBudget = 32*1024*10 + 2*1000 + 128*1000 + 64*1024*3 + 32*2000 + 32*1024*30
	_, err := EstimateMixedVerificationGas(legacy, 1, 1, 1, 1)
	require.ErrorIs(t, err, ErrUnsupportedAlgorithm)
	_, err = legacy.WithSLHVerificationGasFloor(0, -1, auth, kv)
	require.ErrorIs(t, err, ErrInvalidParams)
	_, err = legacy.WithSLHVerificationGasFloor(floor, int64(3*floor+nonCryptoBudget-1), auth, kv)
	require.ErrorIs(t, err, ErrInvalidParams)
	p, err := legacy.WithSLHVerificationGasFloor(floor, int64(3*floor+nonCryptoBudget), auth, kv)
	require.NoError(t, err)
	estimate, err := EstimateMixedVerificationGas(p, 1, 2, 2, 1)
	require.NoError(t, err)
	require.Equal(t, DefaultVerificationGas+2*floor, estimate.SignatureGas)
	require.Equal(t, 2*DefaultVerificationGas+floor, estimate.ProofGas)
	_, err = EstimateMixedVerificationGas(p, 0, 0, math.MaxUint64, 0)
	require.ErrorIs(t, err, ErrInvalidParams)
	p.VerificationGas = 2 * floor
	price, err := p.VerificationGasFor(Algorithm_ALGORITHM_SLH_DSA_SHA2_128S)
	require.NoError(t, err)
	require.Equal(t, p.VerificationGas, price)
	pending := legacy.AsScheduled()
	pending.VerificationGas = 2 * floor
	legacy.Pending, legacy.PendingActivationHeight = &pending, 100
	_, err = legacy.WithSLHVerificationGasFloor(floor, int64(3*floor+nonCryptoBudget), auth, kv)
	require.ErrorIs(t, err, ErrInvalidParams)
	p, err = legacy.WithSLHVerificationGasFloor(floor, -1, auth, kv)
	require.NoError(t, err)
	require.Equal(t, legacy.Pending, p.Pending)
}

package types

import (
	"math"
	"testing"

	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"

	"github.com/stretchr/testify/require"
)

func TestPQCVerificationPriceCapacity(t *testing.T) {
	p := DefaultParams()
	p.VerificationGas = AbsoluteMaxVerificationGas
	require.NoError(t, p.Validate())
	require.Error(t, p.ValidateVerificationGasCapacity(30_000_000))
	require.NoError(t, p.ValidateVerificationGasCapacity(30_000_001))
	require.NoError(t, p.ValidateVerificationGasCapacity(-1))
	require.Error(t, p.ValidateVerificationGasCapacity(0))
	p.VerificationGas = math.MaxUint64
	require.Error(t, p.ValidateVerificationGasCapacity(math.MaxInt64))
}

func TestCalibratedFloorAndCapacity(t *testing.T) {
	genesis := DefaultGenesisState()
	genesis.Params.SlhVerificationGasFloor = MinimumSLHVerificationGas - 1
	require.ErrorIs(t, ValidateGenesis(*genesis), ErrInvalidParams)
	genesis.Params.SlhVerificationGasFloor = MinimumSLHVerificationGas
	require.NoError(t, ValidateGenesis(*genesis))
	auth, kv := authtypes.DefaultParams(), storetypes.KVGasConfig()
	require.NoError(t, genesis.Params.ValidateLifecycleGasCapacity(3_000_000, auth, kv))
	auth.TxSizeCostPerByte = math.MaxUint64
	require.ErrorIs(t, genesis.Params.ValidateLifecycleGasCapacity(math.MaxInt64, auth, kv), ErrInvalidParams)
	auth = authtypes.DefaultParams()
	kv.WriteCostPerByte = math.MaxUint64
	require.ErrorIs(t, genesis.Params.ValidateLifecycleGasCapacity(math.MaxInt64, auth, kv), ErrInvalidParams)
}

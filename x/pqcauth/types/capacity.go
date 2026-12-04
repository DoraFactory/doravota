package types

import (
	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
)

// ValidateVerificationGasCapacity preserves the original governance API.
func (p Params) ValidateVerificationGasCapacity(maxBlockGas int64) error {
	if err := p.ValidateGovernanceUpdate(); err != nil {
		return err
	}
	return p.ValidateLifecycleGasCapacity(maxBlockGas, authtypes.DefaultParams(), storetypes.KVGasConfig())
}

// ValidateLifecycleGasCapacity checks price changes and upgrade activation,
// never the block execution path. It does not charge a fee or limit a tx.
func (p Params) ValidateLifecycleGasCapacity(maxBlockGas int64, auth authtypes.Params, kv storetypes.GasConfig) error {
	if maxBlockGas < 0 {
		return nil
	}
	price := max(p.EffectiveVerificationGas(), p.SlhVerificationGasFloor)
	if p.Pending != nil {
		price = max(price, p.Pending.VerificationGas)
	}

	remaining := uint64(maxBlockGas)
	// Three PQC authorizations cover a register, rotate or recover with a
	// protected fee payer. The original ML-only check left one unit spare.
	if remaining == 0 || price > (remaining-1)/3 {
		return ErrInvalidParams.Wrap("verification price leaves no room for lifecycle work in current block max_gas")
	}
	if p.SlhVerificationGasFloor == 0 {
		return nil
	}
	remaining -= 3 * price
	// Reference envelope for a direct, two-account lifecycle transaction.
	// 32 KiB accommodates three 7856-byte factors, two public keys and
	// SDK framing. Store allowances cover account/fee, key-history and policy
	// work. These are capacity budgets, not per-transaction consensus limits.
	for _, cost := range []struct{ count, unit uint64 }{
		{32 << 10, auth.TxSizeCostPerByte},
		{2, auth.SigVerifyCostSecp256k1},
		{128, max(kv.ReadCostFlat, kv.HasCost, kv.IterNextCostFlat)},
		{64 << 10, kv.ReadCostPerByte},
		{32, max(kv.WriteCostFlat, kv.DeleteCost)},
		{32 << 10, kv.WriteCostPerByte},
	} {
		if cost.unit > remaining/cost.count {
			return ErrInvalidParams.Wrap("full lifecycle transaction budget exceeds block max_gas")
		}
		remaining -= cost.count * cost.unit
	}
	return nil
}

// WithSLHVerificationGasFloor applies the scheduled upgrade to legacy state.
func (p Params) WithSLHVerificationGasFloor(floor uint64, maxBlockGas int64, auth authtypes.Params, kv storetypes.GasConfig) (Params, error) {
	if p.SlhVerificationGasFloor != 0 || floor == 0 {
		return Params{}, ErrInvalidParams.Wrap("SLH activation requires legacy parameters and a calibrated nonzero gas floor")
	}
	p.SlhVerificationGasFloor = floor
	if err := p.Validate(); err != nil {
		return Params{}, err
	}
	if err := p.ValidateLifecycleGasCapacity(maxBlockGas, auth, kv); err != nil {
		return Params{}, err
	}
	return p, nil
}

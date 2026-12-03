package types

import "fmt"

// ValidateVerificationGasCapacity is a governance-only price sanity check,
// not a transaction or block verification quota. Two proofs plus a protected
// payer's authorization must leave room for the rest of a lifecycle tx.
// It never runs in BeginBlock or on unchanged emergency/cancellation requests.
func (p Params) ValidateVerificationGasCapacity(maxBlockGas int64) error {
	if err := p.ValidateGovernanceUpdate(); err != nil {
		return err
	}
	return p.validateLifecycleCapacity(maxBlockGas)
}

func (p Params) validateLifecycleCapacity(maxBlockGas int64) error {
	if maxBlockGas < 0 {
		return nil
	}
	const lifecycleVerifications uint64 = 3
	if maxBlockGas == 0 || max(p.EffectiveVerificationGas(), p.SlhVerificationGasFloor) > (uint64(maxBlockGas)-1)/lifecycleVerifications {
		return fmt.Errorf("%w: verification price leaves no room for lifecycle work in current block max_gas", ErrInvalidParams)
	}
	return nil
}

// WithSLHVerificationGasFloor is used only at the coordinated upgrade.
// The pending governance price, if any, must fit on its activation too.
func (p Params) WithSLHVerificationGasFloor(floor uint64, maxBlockGas int64) (Params, error) {
	if p.SlhVerificationGasFloor != 0 || floor == 0 {
		return Params{}, ErrInvalidParams.Wrap("SLH activation requires legacy parameters and a calibrated nonzero gas floor")
	}
	p.SlhVerificationGasFloor = floor
	if err := p.Validate(); err != nil {
		return Params{}, err
	}
	if err := p.validateLifecycleCapacity(maxBlockGas); err != nil {
		return Params{}, err
	}
	if p.Pending != nil {
		future := p
		future.ApplyScheduled(*p.Pending)
		if err := future.validateLifecycleCapacity(maxBlockGas); err != nil {
			return Params{}, err
		}
	}
	return p, nil
}

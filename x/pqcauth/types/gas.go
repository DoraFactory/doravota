package types

import (
	"fmt"
	"math/bits"
)

// VerificationGasEstimate is the deterministic cryptographic portion of a
// pqcauth gas estimate. Transaction bytes, SDK message execution, and store
// reads/writes remain accounted for by the normal SDK simulation path.
type VerificationGasEstimate struct {
	SignatureVerifications uint64 `json:"signature_verifications"`
	ProofVerifications     uint64 `json:"proof_verifications"`
	SignatureGas           uint64 `json:"signature_gas"`
	ProofGas               uint64 `json:"proof_gas"`
	Total                  uint64 `json:"total"`
}

// MinimumSLHVerificationGas is set from verification benchmarks before release.
// Zero prevents the coordinated upgrade from enabling an unpriced verifier.
const MinimumSLHVerificationGas uint64 = 0

func (p Params) VerificationGasFor(algorithm Algorithm) (uint64, error) {
	if !p.IsAlgorithmAllowed(algorithm) {
		return 0, ErrUnsupportedAlgorithm.Wrapf("%d", algorithm)
	}
	price := p.EffectiveVerificationGas()
	if algorithm == Algorithm_ALGORITHM_SLH_DSA_SHA2_128S {
		price = max(price, p.SlhVerificationGasFloor)
	}
	return price, nil
}

// EstimateVerificationGas preserves the original ML-only count API.
func EstimateVerificationGas(params Params, signatures, proofs uint64) (VerificationGasEstimate, error) {
	return EstimateMixedVerificationGas(params, signatures, proofs, 0, 0)
}

func EstimateMixedVerificationGas(params Params, mlSignatures, mlProofs, slhSignatures, slhProofs uint64) (VerificationGasEstimate, error) {
	mlPrice := params.EffectiveVerificationGas()
	var slhPrice uint64
	if slhSignatures != 0 || slhProofs != 0 {
		price, err := params.VerificationGasFor(Algorithm_ALGORITHM_SLH_DSA_SHA2_128S)
		if err != nil {
			return VerificationGasEstimate{}, err
		}
		slhPrice = price
	}
	sigGas, err := mixedGas(mlSignatures, mlPrice, slhSignatures, slhPrice)
	if err != nil {
		return VerificationGasEstimate{}, err
	}
	proofGas, err := mixedGas(mlProofs, mlPrice, slhProofs, slhPrice)
	if err != nil {
		return VerificationGasEstimate{}, err
	}
	total, carry := bits.Add64(sigGas, proofGas, 0)
	if carry != 0 {
		return VerificationGasEstimate{}, fmt.Errorf("%w: total verification gas overflows uint64", ErrInvalidParams)
	}
	// All nonzero counts are priced above one, so a checked cost also bounds their sum.
	return VerificationGasEstimate{
		SignatureVerifications: mlSignatures + slhSignatures,
		ProofVerifications:     mlProofs + slhProofs,
		SignatureGas:           sigGas,
		ProofGas:               proofGas,
		Total:                  total,
	}, nil
}

func mixedGas(mlCount, mlPrice, slhCount, slhPrice uint64) (uint64, error) {
	mlHigh, ml := bits.Mul64(mlCount, mlPrice)
	slhHigh, slh := bits.Mul64(slhCount, slhPrice)
	total, carry := bits.Add64(ml, slh, 0)
	if mlHigh != 0 || slhHigh != 0 || carry != 0 {
		return 0, fmt.Errorf("%w: verification gas overflows uint64", ErrInvalidParams)
	}
	return total, nil
}

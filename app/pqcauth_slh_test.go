package app_test

import (
	"context"
	"testing"

	pqcclient "github.com/DoraFactory/doravota/x/pqcauth/client"
	pqccrypto "github.com/DoraFactory/doravota/x/pqcauth/crypto"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
	abci "github.com/cometbft/cometbft/abci/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/stretchr/testify/require"
)

type testSLHSigner struct{ publicKey, privateKey []byte }

func (s testSLHSigner) Algorithm() types.Algorithm {
	return types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S
}
func (s testSLHSigner) PublicKey(context.Context) ([]byte, error) { return s.publicKey, nil }
func (s testSLHSigner) Sign(_ context.Context, msg, domain []byte) ([]byte, error) {
	return pqccrypto.Sign(pqccrypto.AlgorithmSLHDSASHA2128s, s.privateKey, msg, domain)
}

func lifecycleFactor(t *testing.T, c *pqcChain, algo types.Algorithm) pqcclient.PQCSigner {
	t.Helper()
	if algo == types.Algorithm_ALGORITHM_ML_DSA_65 {
		return capacityFactor(t, c)
	}
	pub, priv, err := pqccrypto.GenerateKey(pqccrypto.AlgorithmSLHDSASHA2128s, nil)
	require.NoError(t, err)
	return testSLHSigner{pub, priv}
}

func lifecycleRegister(t *testing.T, c *pqcChain, signing, recovery pqcclient.PQCSigner) *types.MsgRegisterKey {
	t.Helper()
	pub, proof := reviewProof(t, c, signing, 1, types.KeyRole_KEY_ROLE_SIGNING, types.PurposeRegisterSigning, 0, types.RegisterProofContext)
	rpub, rproof := reviewProof(t, c, recovery, 2, types.KeyRole_KEY_ROLE_RECOVERY, types.PurposeRegisterRecovery, 0, types.RegisterProofContext)
	return &types.MsgRegisterKey{Owner: sdk.AccAddress(c.key.PubKey().Address()).String(), ExpectedSigningKeyId: 1, SelfEnforce: true, SigningAlgorithm: signing.Algorithm(), SigningPublicKey: pub, SigningKeyProof: proof, RecoveryAlgorithm: recovery.Algorithm(), RecoveryPublicKey: rpub, RecoveryKeyProof: rproof}
}

func TestPQCAuthCrossAlgorithmLifecycle(t *testing.T) {
	algorithms := []types.Algorithm{types.Algorithm_ALGORITHM_ML_DSA_65, types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S}
	for i, signAlg := range algorithms {
		for j, recoveryAlg := range algorithms {
			t.Run(signAlg.String()+"/"+recoveryAlg.String(), func(t *testing.T) {
				params := minimumCapacityParams()
				params.SlhVerificationGasFloor = types.MinimumSLHVerificationGas
				const blockGas = 3_000_000 // matches GasWanted in capacityPayerTx
				c := newPQCChainWithBlockGas(t, blockGas, params)
				owner := sdk.AccAddress(c.key.PubKey().Address())
				ownerKey := c.key
				c.key = c.other
				payer := lifecycleFactor(t, c, signAlg)
				payerRecovery := lifecycleFactor(t, c, recoveryAlg)
				enroll := c.block(t, c.tx(t, c.key, nil, lifecycleRegister(t, c, payer, payerRecovery)))
				require.Zero(t, enroll.Code, enroll.Log)
				c.block(t, nil)
				c.key = ownerKey

				signing := lifecycleFactor(t, c, signAlg)
				recovery := lifecycleFactor(t, c, recoveryAlg)
				submit := func(raw []byte) {
					t.Helper()
					require.LessOrEqual(t, len(raw), 32<<10)
					gas, _, err := c.app.Simulate(raw)
					require.NoError(t, err)
					check, err := c.app.CheckTx(&abci.RequestCheckTx{Tx: raw})
					require.NoError(t, err)
					require.Zero(t, check.Code, check.Log)
					result := c.block(t, raw)
					require.Zero(t, result.Code, result.Log)
					// The configuration must admit the actual wire bytes and both reported gas costs.
					ctx := c.app.NewContext(true)
					for _, used := range []int64{int64(gas.GasUsed), result.GasUsed} {
						require.ErrorIs(t, params.ValidateLifecycleGasCapacity(used-1, c.app.AccountKeeper.GetParams(ctx), ctx.KVGasConfig()), types.ErrInvalidParams)
					}
					c.block(t, nil)
				}
				policyVersion := func() uint64 {
					policy, found := c.app.PQCAuthKeeper.GetEffectiveAccountPolicy(c.app.NewContext(true).WithBlockHeight(c.height+1), owner)
					require.True(t, found)
					return policy.PolicyVersion
				}
				register := lifecycleRegister(t, c, signing, recovery)
				submit(capacityPayerTx(t, c, register, nil, payer, nil))
				rotated := lifecycleFactor(t, c, algorithms[1-i])
				pub, proof := reviewProof(t, c, rotated, 3, types.KeyRole_KEY_ROLE_SIGNING, types.PurposeRotateSigning, policyVersion(), types.RotateProofContext)
				rotate := &types.MsgRotateKey{Owner: owner.String(), ExpectedNewKeyId: 3, NewAlgorithm: rotated.Algorithm(), NewPublicKey: pub, NewKeyProof: proof}
				submit(capacityPayerTx(t, c, rotate, signing, payer, nil))
				newRecovery := lifecycleFactor(t, c, algorithms[1-j])
				pub, proof = reviewProof(t, c, newRecovery, 4, types.KeyRole_KEY_ROLE_RECOVERY, types.PurposeRotateRecovery, policyVersion(), types.RotateRecoveryContext)
				rotateRecovery := &types.MsgRotateRecoveryKey{Owner: owner.String(), ExpectedNewKeyId: 4, NewAlgorithm: newRecovery.Algorithm(), NewPublicKey: pub, NewKeyProof: proof}
				submit(capacityPayerTx(t, c, rotateRecovery, rotated, payer, nil))

				replacement := lifecycleFactor(t, c, recoveryAlg) // always distinct from newRecovery's algorithm
				pub, proof = reviewProof(t, c, replacement, 5, types.KeyRole_KEY_ROLE_SIGNING, types.PurposeRecoverSigning, policyVersion(), types.RecoveryKeyProofContext)
				recover := &types.MsgRecoverKey{Owner: owner.String(), RecoveryKeyId: 4, ExpectedNewSigningKeyId: 5, ExpectedRecoveryDelayBlocks: 2, NewSigningAlgorithm: replacement.Algorithm(), NewSigningPublicKey: pub, NewSigningKeyProof: proof}
				bad := capacityPayerTx(t, c, recover, nil, payer, replacement)
				check, err := c.app.CheckTx(&abci.RequestCheckTx{Tx: bad})
				require.NoError(t, err)
				require.NotZero(t, check.Code)
				submit(capacityPayerTx(t, c, recover, nil, payer, newRecovery))
				c.block(t, nil)
				submit(capacityPayerTx(t, c, selectionSend(c.key, c.other), replacement, payer, nil))
			})
		}
	}
}

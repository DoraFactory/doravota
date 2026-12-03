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

func TestPQCAuthCrossAlgorithmLifecycle(t *testing.T) {
	algorithms := []types.Algorithm{types.Algorithm_ALGORITHM_ML_DSA_65, types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S}
	for i, signAlg := range algorithms {
		for j, recoveryAlg := range algorithms {
			t.Run(signAlg.String()+"/"+recoveryAlg.String(), func(t *testing.T) {
				params := minimumCapacityParams()
				params.SlhVerificationGasFloor = 25_000
				c := newPQCChain(t, params)
				owner := sdk.AccAddress(c.key.PubKey().Address())
				ownerKey := c.key
				c.key = c.other
				payer, _ := reviewEnroll(t, c)
				c.key = ownerKey

				signing := lifecycleFactor(t, c, signAlg)
				recovery := lifecycleFactor(t, c, recoveryAlg)
				submit := func(raw []byte) {
					t.Helper()
					_, _, err := c.app.Simulate(raw)
					require.NoError(t, err)
					check, err := c.app.CheckTx(&abci.RequestCheckTx{Tx: raw})
					require.NoError(t, err)
					require.Zero(t, check.Code, check.Log)
					result := c.block(t, raw)
					require.Zero(t, result.Code, result.Log)
					c.block(t, nil)
				}
				policyVersion := func() uint64 {
					policy, found := c.app.PQCAuthKeeper.GetEffectiveAccountPolicy(c.app.NewContext(true).WithBlockHeight(c.height+1), owner)
					require.True(t, found)
					return policy.PolicyVersion
				}
				pub, proof := reviewProof(t, c, signing, 1, types.KeyRole_KEY_ROLE_SIGNING, types.PurposeRegisterSigning, 0, types.RegisterProofContext)
				rpub, rproof := reviewProof(t, c, recovery, 2, types.KeyRole_KEY_ROLE_RECOVERY, types.PurposeRegisterRecovery, 0, types.RegisterProofContext)
				register := &types.MsgRegisterKey{Owner: owner.String(), ExpectedSigningKeyId: 1, SelfEnforce: true, SigningAlgorithm: signAlg, SigningPublicKey: pub, SigningKeyProof: proof, RecoveryAlgorithm: recoveryAlg, RecoveryPublicKey: rpub, RecoveryKeyProof: rproof}
				submit(capacityPayerTx(t, c, register, nil, payer, nil))
				rotated := lifecycleFactor(t, c, algorithms[1-i])
				pub, proof = reviewProof(t, c, rotated, 3, types.KeyRole_KEY_ROLE_SIGNING, types.PurposeRotateSigning, policyVersion(), types.RotateProofContext)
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

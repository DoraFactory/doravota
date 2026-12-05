package app_test

import (
	"context"
	"sort"
	"testing"

	pqcclient "github.com/DoraFactory/doravota/x/pqcauth/client"
	pqccrypto "github.com/DoraFactory/doravota/x/pqcauth/crypto"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
	abci "github.com/cometbft/cometbft/abci/types"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	txtypes "github.com/cosmos/cosmos-sdk/types/tx"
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
	const ml, slh = types.Algorithm_ALGORITHM_ML_DSA_65, types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S
	for _, tc := range []struct {
		name                                               string
		signing, recovery, rotatedSigning, rotatedRecovery types.Algorithm
	}{
		{"ML-ML/to-SLH-SLH", ml, ml, slh, slh},
		{"ML-SLH/to-SLH-ML", ml, slh, slh, ml},
		{"SLH-ML/to-ML-SLH", slh, ml, ml, slh},
		{"SLH-SLH/to-ML-ML", slh, slh, ml, ml},
		{"all-SLH", slh, slh, slh, slh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := minimumCapacityParams()
			params.SlhVerificationGasFloor = types.MinimumSLHVerificationGas
			const blockGas = 3_000_000 // matches GasWanted in capacityPayerTx
			c := newPQCChainWithBlockGas(t, blockGas, params)
			owner := sdk.AccAddress(c.key.PubKey().Address())
			ownerKey := c.key
			c.key = c.other
			payer := lifecycleFactor(t, c, tc.signing)
			payerRecovery := lifecycleFactor(t, c, tc.recovery)
			enroll := c.block(t, c.tx(t, c.key, nil, lifecycleRegister(t, c, payer, payerRecovery)))
			require.Zero(t, enroll.Code, enroll.Log)
			c.block(t, nil)
			c.key = ownerKey

			signing := lifecycleFactor(t, c, tc.signing)
			recovery := lifecycleFactor(t, c, tc.recovery)
			ctx := c.app.NewContext(true)
			auth := c.app.AccountKeeper.GetParams(ctx)
			budget := lifecycleGasBudget(t, c, params, blockGas)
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
				require.LessOrEqual(t, gas.GasUsed, uint64(budget))
				require.LessOrEqual(t, result.GasUsed, int64(budget))
				if tc.name == "all-SLH" {
					count := requireSLHLifecycleWire(t, c, raw)
					minimum := uint64(len(raw))*auth.TxSizeCostPerByte + uint64(count)*types.MinimumSLHVerificationGas
					require.GreaterOrEqual(t, gas.GasUsed, minimum)
					require.GreaterOrEqual(t, result.GasUsed, int64(minimum))
					t.Logf("TxRaw=%d PQC credentials=%d simulation gas=%d delivery gas=%d budget=%d", len(raw), count, gas.GasUsed, result.GasUsed, budget)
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
			rotated := lifecycleFactor(t, c, tc.rotatedSigning)
			pub, proof := reviewProof(t, c, rotated, 3, types.KeyRole_KEY_ROLE_SIGNING, types.PurposeRotateSigning, policyVersion(), types.RotateProofContext)
			rotate := &types.MsgRotateKey{Owner: owner.String(), ExpectedNewKeyId: 3, NewAlgorithm: rotated.Algorithm(), NewPublicKey: pub, NewKeyProof: proof}
			submit(capacityPayerTx(t, c, rotate, signing, payer, nil))
			newRecovery := lifecycleFactor(t, c, tc.rotatedRecovery)
			pub, proof = reviewProof(t, c, newRecovery, 4, types.KeyRole_KEY_ROLE_RECOVERY, types.PurposeRotateRecovery, policyVersion(), types.RotateRecoveryContext)
			rotateRecovery := &types.MsgRotateRecoveryKey{Owner: owner.String(), ExpectedNewKeyId: 4, NewAlgorithm: newRecovery.Algorithm(), NewPublicKey: pub, NewKeyProof: proof}
			submit(capacityPayerTx(t, c, rotateRecovery, rotated, payer, nil))

			replacement := lifecycleFactor(t, c, tc.recovery)
			pub, proof = reviewProof(t, c, replacement, 5, types.KeyRole_KEY_ROLE_SIGNING, types.PurposeRecoverSigning, policyVersion(), types.RecoveryKeyProofContext)
			recover := &types.MsgRecoverKey{Owner: owner.String(), RecoveryKeyId: 4, ExpectedNewSigningKeyId: 5, ExpectedRecoveryDelayBlocks: 2, NewSigningAlgorithm: replacement.Algorithm(), NewSigningPublicKey: pub, NewSigningKeyProof: proof}
			bad := capacityPayerTx(t, c, recover, nil, payer, replacement)
			check, err := c.app.CheckTx(&abci.RequestCheckTx{Tx: bad})
			require.NoError(t, err)
			if replacement.Algorithm() == newRecovery.Algorithm() {
				require.Equal(t, types.ErrUnauthorized.ABCICode(), check.Code, check.Log)
				require.Contains(t, check.Log, "invalid recovery signature")
			} else {
				require.Equal(t, types.ErrInvalidKeyProof.ABCICode(), check.Code, check.Log)
				require.Contains(t, check.Log, "recovery signature length")
			}
			submit(capacityPayerTx(t, c, recover, nil, payer, newRecovery))
			c.block(t, nil)
			submit(capacityPayerTx(t, c, selectionSend(c.key, c.other), replacement, payer, nil))
			if tc.name == "all-SLH" {
				// Both rotated-out SLH roles can be revoked using the recovered key.
				for _, id := range []uint64{1, 2} {
					r := c.block(t, c.tx(t, c.key, replacement, &types.MsgRevokeKey{Owner: owner.String(), KeyId: id}))
					require.Zero(t, r.Code, r.Log)
					key, found := c.app.PQCAuthKeeper.GetKey(c.app.NewContext(true), owner, id)
					require.True(t, found)
					require.Equal(t, types.KeyStatus_KEY_STATUS_REVOKED, key.Status)
				}
				audit := c.app.PQCAuthKeeper.AuditState(c.app.NewContext(true).WithBlockHeight(c.height), 100)
				require.True(t, audit.Consistent, "%+v", audit.Issues)
			}
		})
	}
}

func lifecycleGasBudget(t *testing.T, c *pqcChain, params types.Params, blockGas int) int {
	t.Helper()
	ctx := c.app.NewContext(true)
	auth, kv := c.app.AccountKeeper.GetParams(ctx), ctx.KVGasConfig()
	budget := sort.Search(blockGas+1, func(candidate int) bool {
		return params.ValidateLifecycleGasCapacity(int64(candidate), auth, kv) == nil
	})
	require.LessOrEqual(t, budget, blockGas)
	return budget
}

func requireSLHLifecycleWire(t *testing.T, c *pqcChain, raw []byte) int {
	t.Helper()
	tx, err := c.app.TxConfig().TxDecoder()(raw)
	require.NoError(t, err)
	wire := tx.(interface{ GetProtoTx() *txtypes.Tx }).GetProtoTx()
	require.Len(t, wire.Signatures, 2)
	require.Len(t, wire.AuthInfo.SignerInfos, 2)
	payer := sdk.AccAddress(c.other.PubKey().Address()).String()
	require.Equal(t, payer, wire.AuthInfo.Fee.Payer)
	require.Len(t, wire.Body.ExtensionOptions, 1)
	option := wire.Body.ExtensionOptions[0]
	require.Equal(t, types.ExtensionPQCAuthTypeURL, option.TypeUrl)
	var ext types.ExtensionPQCAuth
	require.NoError(t, ext.Unmarshal(option.Value))
	require.Len(t, tx.GetMsgs(), 1)
	var proofs [][]byte
	switch msg := tx.GetMsgs()[0].(type) {
	case *types.MsgRegisterKey:
		proofs = [][]byte{msg.SigningKeyProof, msg.RecoveryKeyProof}
	case *types.MsgRotateKey:
		proofs = [][]byte{msg.NewKeyProof}
	case *types.MsgRotateRecoveryKey:
		proofs = [][]byte{msg.NewKeyProof}
	case *types.MsgRecoverKey:
		proofs = [][]byte{msg.NewSigningKeyProof, msg.RecoverySignature}
	}
	count := 2 // owner and payer for the final transfer
	if len(proofs) > 0 {
		count = 3
	}
	require.Len(t, ext.Signatures, count-len(proofs))
	payerEntry := ext.Signatures[len(ext.Signatures)-1]
	require.Equal(t, payer, payerEntry.Signer)
	require.EqualValues(t, 1, payerEntry.SignerIndex)
	_, size, err := pqccrypto.Sizes(pqccrypto.AlgorithmSLHDSASHA2128s)
	require.NoError(t, err)
	for _, entry := range ext.Signatures {
		require.Equal(t, types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S, entry.Algorithm)
		require.Len(t, entry.Signature, size)
	}
	for _, proof := range proofs {
		require.Len(t, proof, size)
	}
	return count
}

func TestPQCAuthRecheckAfterCrossAlgorithmRotation(t *testing.T) {
	const ml, slh = types.Algorithm_ALGORITHM_ML_DSA_65, types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S
	for _, pair := range [][2]types.Algorithm{{ml, slh}, {slh, ml}} {
		t.Run(pair[0].String()+"-to-"+pair[1].String(), func(t *testing.T) {
			params := minimumCapacityParams()
			params.SlhVerificationGasFloor = types.MinimumSLHVerificationGas
			c := newPQCChain(t, params)
			owner := sdk.AccAddress(c.key.PubKey().Address())
			old, next := lifecycleFactor(t, c, pair[0]), lifecycleFactor(t, c, pair[1])
			r := c.block(t, c.tx(t, c.key, nil, lifecycleRegister(t, c, old, capacityFactor(t, c))))
			require.Zero(t, r.Code, r.Log)
			c.block(t, nil)
			pub, proof := reviewProof(t, c, next, 3, types.KeyRole_KEY_ROLE_SIGNING, types.PurposeRotateSigning, 1, types.RotateProofContext)
			rotate := c.tx(t, c.key, old, &types.MsgRotateKey{Owner: owner.String(), ExpectedNewKeyId: 3, NewAlgorithm: pair[1], NewPublicKey: pub, NewKeyProof: proof})
			// Admission of the rotation reserves sequence N. The queued send at N+1
			// still uses the old factor because the rotation has not executed.
			pending := selectionTx(t, c, []cryptotypes.PrivKey{c.key}, []pqcclient.PQCSigner{old}, []uint64{1}, nil, selectionSend(c.key, c.other))
			tx, err := c.app.TxConfig().TxDecoder()(pending)
			require.NoError(t, err)
			sequence := tx.(interface{ GetProtoTx() *txtypes.Tx }).GetProtoTx().AuthInfo.SignerInfos[0].Sequence
			selectionCheck(t, c, [][]byte{rotate, pending})
			r = c.block(t, rotate)
			require.Zero(t, r.Code, r.Log)
			c.block(t, nil)
			ctx := c.app.NewContext(true).WithBlockHeight(c.height)
			key, _, ok := c.app.PQCAuthKeeper.GetActiveSigningKey(ctx, owner)
			require.True(t, ok)
			require.Equal(t, pair[1], key.Algorithm)
			require.Equal(t, sequence, c.app.AccountKeeper.GetAccount(ctx, owner).GetSequence())
			rc := recheckResult(t, c, pending, abci.CheckTxType_Recheck)
			require.Equal(t, types.ErrInvalidExtension.ABCICode(), rc.Code, rc.Log)
			require.Equal(t, types.ErrInvalidExtension.Codespace(), rc.Codespace)
			require.Contains(t, rc.Log, "key or policy mismatch")
		})
	}
}

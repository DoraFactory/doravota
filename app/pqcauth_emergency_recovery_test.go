package app_test

import (
	"context"
	"testing"

	pqcante "github.com/DoraFactory/doravota/x/pqcauth/ante"
	pqcclient "github.com/DoraFactory/doravota/x/pqcauth/client"
	pqckeeper "github.com/DoraFactory/doravota/x/pqcauth/keeper"
	pqctypes "github.com/DoraFactory/doravota/x/pqcauth/types"
	abci "github.com/cometbft/cometbft/abci/types"
	tmproto "github.com/cometbft/cometbft/proto/tendermint/types"
	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	txtypes "github.com/cosmos/cosmos-sdk/types/tx"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	authsigning "github.com/cosmos/cosmos-sdk/x/auth/signing"
	"github.com/stretchr/testify/require"
)

// Keep normal KV metering and isolate the two explicit PQC charges on cancellation.
type cancelVerificationMeter struct {
	storetypes.GasMeter
	charges []uint64
}

func (m *cancelVerificationMeter) ConsumeGas(amount uint64, descriptor string) {
	m.GasMeter.ConsumeGas(amount, descriptor)
	if descriptor == "pqcauth transaction signature verification" {
		m.charges = append(m.charges, amount)
	}
}

func requireCancelVerificationGas(t *testing.T, c *pqcChain, raw []byte) {
	t.Helper()
	require.Equal(t, 2, requireSLHLifecycleWire(t, c, raw))
	tx, err := c.app.TxConfig().TxDecoder()(raw)
	require.NoError(t, err)
	ctx, _ := c.app.GetContextForCheckTx(raw).WithBlockHeight(c.height + 1).CacheContext()
	meter := &cancelVerificationMeter{GasMeter: storetypes.NewInfiniteGasMeter()}
	verifier := pqcante.NewVerifyPQCDecorator(c.app.PQCAuthKeeper, c.app.AccountKeeper)
	_, err = verifier.AnteHandle(ctx.WithGasMeter(meter), tx, false,
		func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) { return ctx, nil })
	require.NoError(t, err)
	const price = pqctypes.MinimumSLHVerificationGas
	require.Equal(t, []uint64{price, price}, meter.charges)
}

func TestPQCAuthFullPauseProtectedRecoveryPayer(t *testing.T) {
	const pause, pauseNew = pqctypes.EmergencyMode_EMERGENCY_MODE_PAUSE_PQC_TRANSACTIONS, pqctypes.EmergencyMode_EMERGENCY_MODE_PAUSE_NEW_KEYS
	for _, tc := range []struct {
		name                                     string
		protectedPayer, omitFactor, selfPay, slh bool
		mode                                     pqctypes.EmergencyMode
		invalid                                  string
	}{
		{name: "normal-protected-payer", protectedPayer: true},
		{name: "SLH-recovery-and-cancel-during-full-pause", mode: pause, slh: true, protectedPayer: true},
		{name: "SLH-recovery-and-cancel-during-new-key-pause", mode: pauseNew, slh: true, protectedPayer: true},
		{name: "paused-protected-payer", mode: pause, protectedPayer: true},
		{name: "paused-protected-payer-without-extension", mode: pause, protectedPayer: true, omitFactor: true},
		{name: "paused-unprotected-payer", mode: pause},
		{name: "paused-owner-self-pay", mode: pause, selfPay: true},
		{name: "paused-bad-payer-factor", mode: pause, protectedPayer: true, invalid: "payer"},
		{name: "paused-bad-recovery-factor", mode: pause, protectedPayer: true, invalid: "recovery"},
		{name: "paused-bad-new-key-proof", mode: pause, protectedPayer: true, invalid: "proof"},
		{name: "paused-bad-owner-signature", mode: pause, protectedPayer: true, invalid: "owner"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := minimumCapacityParams()
			alg := pqctypes.Algorithm_ALGORITHM_ML_DSA_65
			if tc.slh {
				params.SlhVerificationGasFloor = pqctypes.MinimumSLHVerificationGas
				alg = pqctypes.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S
			}
			c := newPQCChain(t, params)
			enroll := func() (pqcclient.PQCSigner, pqcclient.PQCSigner) {
				t.Helper()
				sign, recover := lifecycleFactor(t, c, alg), lifecycleFactor(t, c, alg)
				r := c.block(t, c.tx(t, c.key, nil, lifecycleRegister(t, c, sign, recover)))
				require.Zero(t, r.Code, r.Log)
				c.block(t, nil)
				return sign, recover
			}
			var payerFactor pqcclient.PQCSigner
			if tc.protectedPayer {
				original := c.key
				c.key = c.other
				payerFactor, _ = enroll()
				c.key = original
			}
			ownerFactor, recovery := enroll()
			replacement := lifecycleFactor(t, c, alg)
			if tc.mode != 0 {
				ctx := c.app.NewNextBlockContext(tmproto.Header{ChainID: "policy-test", Height: c.height + 1})
				p := c.app.PQCAuthKeeper.GetParams(ctx)
				p.EmergencyMode = tc.mode
				r, err := pqckeeper.NewMsgServer(c.app.PQCAuthKeeper).UpdateParams(ctx, &pqctypes.MsgUpdateParams{Authority: c.app.PQCAuthKeeper.Authority(), Params: p})
				require.NoError(t, err)
				c.app.SimWriteState()
				for uint64(c.height) <= r.ActivationHeight {
					c.block(t, nil)
				}
				require.Equal(t, tc.mode, c.app.PQCAuthKeeper.GetParams(c.app.NewContext(true)).Effective(c.height).EmergencyMode)
			}
			owner := sdk.AccAddress(c.key.PubKey().Address())
			payer := sdk.AccAddress(c.other.PubKey().Address())
			beforeOwner := c.app.AccountKeeper.GetAccount(c.app.NewContext(true), owner).GetSequence()
			beforePayer := c.app.AccountKeeper.GetAccount(c.app.NewContext(true), payer).GetSequence()
			beforeOwnerBalance := c.app.BankKeeper.GetBalance(c.app.NewContext(true), owner, sdk.DefaultBondDenom)
			beforePayerBalance := c.app.BankKeeper.GetBalance(c.app.NewContext(true), payer, sdk.DefaultBondDenom)
			policy, found := c.app.PQCAuthKeeper.GetEffectiveAccountPolicy(c.app.NewContext(true).WithBlockHeight(c.height+1), owner)
			require.True(t, found)
			pub, proof := reviewProof(t, c, replacement, 3, pqctypes.KeyRole_KEY_ROLE_SIGNING, pqctypes.PurposeRecoverSigning, policy.PolicyVersion, pqctypes.RecoveryKeyProofContext)
			msg := &pqctypes.MsgRecoverKey{Owner: owner.String(), RecoveryKeyId: 2, ExpectedNewSigningKeyId: 3, ExpectedRecoveryDelayBlocks: 2, NewSigningAlgorithm: alg, NewSigningPublicKey: pub, NewSigningKeyProof: proof}
			if tc.slh {
				// Both modes prohibit rotation. Submitting a normal protected
				// transfer is also prohibited during the full pause.
				rotatePub, rotateProof := reviewProof(t, c, replacement, 3, pqctypes.KeyRole_KEY_ROLE_SIGNING, pqctypes.PurposeRotateSigning, policy.PolicyVersion, pqctypes.RotateProofContext)
				rotate := &pqctypes.MsgRotateKey{Owner: owner.String(), ExpectedNewKeyId: 3, NewAlgorithm: alg, NewPublicKey: rotatePub, NewKeyProof: rotateProof}
				denied := recheckResult(t, c, c.tx(t, c.key, ownerFactor, rotate), abci.CheckTxType_New)
				require.Equal(t, pqctypes.ErrEmergencyPause.ABCICode(), denied.Code, denied.Log)
				if tc.mode == pause {
					denied = recheckResult(t, c, c.tx(t, c.key, ownerFactor, selectionSend(c.key, c.other)), abci.CheckTxType_New)
					require.Equal(t, pqctypes.ErrEmergencyPause.ABCICode(), denied.Code, denied.Log)
				}
			}
			if tc.omitFactor {
				payerFactor = nil
			}
			var raw []byte
			switch tc.invalid {
			case "payer":
				payerFactor = capacityFactor(t, c)
			case "recovery":
				recovery = capacityFactor(t, c)
			case "proof":
				msg.NewSigningKeyProof[0] ^= 1
			}
			if tc.selfPay {
				unsigned, err := c.app.TxConfig().TxDecoder()(c.tx(t, c.key, nil, msg))
				require.NoError(t, err)
				ctx := c.app.NewContext(true)
				acc := c.app.AccountKeeper.GetAccount(ctx, owner)
				doc, err := pqctypes.NewRecoverySignDocV1(unsigned.(interface{ GetProtoTx() *txtypes.Tx }).GetProtoTx(), c.app.PQCAuthKeeper.GetParams(ctx).NetworkId, "policy-test", acc.GetAccountNumber(), acc.GetSequence(), 0, owner.String(), owner.String(), 2, 3, msg.NewSigningAlgorithm, pub, policy.PolicyVersion)
				require.NoError(t, err)
				bz, err := pqctypes.MarshalRecoverySignDocV1(doc)
				require.NoError(t, err)
				msg.RecoverySignature, err = recovery.Sign(context.Background(), bz, []byte(pqctypes.RecoverySignatureContext))
				require.NoError(t, err)
				raw = c.tx(t, c.key, nil, msg)
			} else {
				raw = capacityPayerTx(t, c, msg, nil, payerFactor, recovery)
			}
			if tc.invalid == "owner" {
				decoded, err := c.app.TxConfig().TxDecoder()(raw)
				require.NoError(t, err)
				builder, err := c.app.TxConfig().WrapTxBuilder(decoded)
				require.NoError(t, err)
				sigs, err := decoded.(authsigning.SigVerifiableTx).GetSignaturesV2()
				require.NoError(t, err)
				sigs[0].Data.(*signing.SingleSignatureData).Signature[0] ^= 1
				require.NoError(t, builder.SetSignatures(sigs...))
				raw, err = c.app.TxConfig().TxEncoder()(builder.GetTx())
				require.NoError(t, err)
			}
			if !tc.omitFactor && tc.invalid == "" {
				gas, _, err := c.app.Simulate(raw)
				require.NoError(t, err)
				want := uint64(2)
				if tc.protectedPayer {
					want++
				}
				require.GreaterOrEqual(t, gas.GasUsed, want*max(pqctypes.DefaultVerificationGas, params.SlhVerificationGasFloor), "recovery escape retains per-proof and payer verification gas")
			}
			check, err := c.app.CheckTx(&abci.RequestCheckTx{Tx: raw})
			require.NoError(t, err)
			r := c.block(t, raw)
			if (tc.mode == pause && tc.protectedPayer && tc.omitFactor) || tc.invalid != "" {
				require.NotZero(t, check.Code)
				require.NotZero(t, r.Code)
				if tc.omitFactor {
					require.Contains(t, r.Log, "pause")
				}
				require.Equal(t, beforeOwner, c.app.AccountKeeper.GetAccount(c.app.NewContext(true), owner).GetSequence())
				require.Equal(t, beforePayer, c.app.AccountKeeper.GetAccount(c.app.NewContext(true), payer).GetSequence())
				require.Equal(t, beforeOwnerBalance, c.app.BankKeeper.GetBalance(c.app.NewContext(true), owner, sdk.DefaultBondDenom))
				require.Equal(t, beforePayerBalance, c.app.BankKeeper.GetBalance(c.app.NewContext(true), payer, sdk.DefaultBondDenom))
			} else {
				require.Zero(t, check.Code, check.Log)
				require.Zero(t, r.Code, r.Log)
				p, ok := c.app.PQCAuthKeeper.GetAccountPolicy(c.app.NewContext(true), owner)
				require.True(t, ok)
				require.Equal(t, uint64(3), p.PendingSigningKeyId)
				if tc.slh {
					cancel := &pqctypes.MsgCancelRecovery{Owner: owner.String(), ExpectedPendingSigningKeyId: 3, ExpectedPendingPolicyVersion: p.PendingPolicyVersion}
					bad := recheckResult(t, c, capacityPayerTx(t, c, cancel, replacement, payerFactor, nil), abci.CheckTxType_New)
					require.Equal(t, pqctypes.ErrUnauthorized.ABCICode(), bad.Code, bad.Log)
					require.Contains(t, bad.Log, "invalid PQC signature")
					raw := capacityPayerTx(t, c, cancel, ownerFactor, payerFactor, nil)
					requireCancelVerificationGas(t, c, raw)
					ctx := c.app.NewContext(true)
					ownerBeforeCancel := c.app.BankKeeper.GetBalance(ctx, owner, sdk.DefaultBondDenom)
					payerBeforeCancel := c.app.BankKeeper.GetBalance(ctx, payer, sdk.DefaultBondDenom)
					selectionCheck(t, c, [][]byte{raw})
					accepted := c.block(t, raw)
					require.Zero(t, accepted.Code, accepted.Log)
					ctx = c.app.NewContext(true)
					require.Equal(t, ownerBeforeCancel, c.app.BankKeeper.GetBalance(ctx, owner, sdk.DefaultBondDenom))
					fee := sdk.NewInt64Coin(sdk.DefaultBondDenom, 10)
					require.Equal(t, payerBeforeCancel.Sub(fee), c.app.BankKeeper.GetBalance(ctx, payer, sdk.DefaultBondDenom))
					key, ok := c.app.PQCAuthKeeper.GetKey(ctx, owner, 3)
					require.True(t, ok)
					require.Equal(t, pqctypes.KeyStatus_KEY_STATUS_REVOKED, key.Status)
					require.EqualValues(t, p.PendingEffectiveHeight, c.height+1)
					if tc.mode == pauseNew {
						send := c.tx(t, c.key, ownerFactor, selectionSend(c.key, c.other))
						selectionCheck(t, c, [][]byte{send})
						sent := c.block(t, send)
						require.Zero(t, sent.Code, sent.Log)
					} else {
						c.block(t, nil)
					}
					require.EqualValues(t, p.PendingEffectiveHeight, c.app.LastBlockHeight())
					ctx = c.app.NewContext(true).WithBlockHeight(c.app.LastBlockHeight())
					require.Equal(t, tc.mode, c.app.PQCAuthKeeper.GetParams(ctx).Effective(ctx.BlockHeight()).EmergencyMode)
					active, policy, ok := c.app.PQCAuthKeeper.GetActiveSigningKey(ctx, owner)
					require.True(t, ok)
					require.EqualValues(t, 1, active.KeyId)
					require.Zero(t, policy.PendingSigningKeyId)
				}
			}
			t.Logf("CheckTx=%d FinalizeBlock=%d log=%s", check.Code, r.Code, r.Log)
			c.block(t, nil)
			require.True(t, c.app.PQCAuthKeeper.AuditState(c.app.NewContext(true).WithBlockHeight(c.height), 100).Consistent)
		})
	}
}

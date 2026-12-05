package app_test

import (
	"fmt"
	"testing"

	pqckeeper "github.com/DoraFactory/doravota/x/pqcauth/keeper"
	pqctypes "github.com/DoraFactory/doravota/x/pqcauth/types"
	abci "github.com/cometbft/cometbft/abci/types"
	tmproto "github.com/cometbft/cometbft/proto/tendermint/types"
	sdktx "github.com/cosmos/cosmos-sdk/client/tx"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	txtypes "github.com/cosmos/cosmos-sdk/types/tx"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	banktypes "github.com/cosmos/cosmos-sdk/x/bank/types"
	"github.com/stretchr/testify/require"
)

func TestPQCAuthFreshClassicSDKDryRun(t *testing.T) {
	c := newPQCChain(t)
	owner := sdk.AccAddress(c.key.PubKey().Address())
	recipient := sdk.AccAddress(c.other.PubKey().Address())
	account := c.app.AccountKeeper.GetAccount(c.app.NewContext(true), owner)
	require.Nil(t, account.GetPubKey())
	before := c.app.BankKeeper.GetBalance(c.app.NewContext(true), owner, sdk.DefaultBondDenom)
	msg := banktypes.NewMsgSend(owner, recipient, sdk.NewCoins(sdk.NewInt64Coin(sdk.DefaultBondDenom, 1)))
	factory := (sdktx.Factory{}).WithTxConfig(c.app.TxConfig()).WithChainID("policy-test").WithGas(3_000_000)
	raw, err := factory.BuildSimTx(msg)
	require.NoError(t, err)
	gas, _, err := c.app.Simulate(raw)
	require.NoError(t, err, "SDK empty public-key placeholder must work for ordinary fresh accounts")
	require.Positive(t, gas.GasUsed)

	decoded, err := c.app.TxConfig().TxDecoder()(raw)
	require.NoError(t, err)
	builder, err := c.app.TxConfig().WrapTxBuilder(decoded)
	require.NoError(t, err)
	require.NoError(t, builder.SetSignatures(signing.SignatureV2{PubKey: c.key.PubKey(), Data: &signing.SingleSignatureData{SignMode: signing.SignMode_SIGN_MODE_UNSPECIFIED}}))
	realKeySimulation, err := c.app.TxConfig().TxEncoder()(builder.GetTx())
	require.NoError(t, err)
	_, _, err = c.app.Simulate(realKeySimulation)
	require.NoError(t, err)
	account = c.app.AccountKeeper.GetAccount(c.app.NewContext(true), owner)
	require.Nil(t, account.GetPubKey(), "simulation cannot persist a key")
	require.Zero(t, account.GetSequence())
	require.Equal(t, before, c.app.BankKeeper.GetBalance(c.app.NewContext(true), owner, sdk.DefaultBondDenom))

	check, err := c.app.CheckTx(&abci.RequestCheckTx{Tx: raw})
	require.NoError(t, err)
	require.NotZero(t, check.Code, "the simulation placeholder must not be accepted as a real signature")
	decision, err := c.app.ProcessProposal(&abci.RequestProcessProposal{Height: c.height + 1, Txs: [][]byte{raw}})
	require.NoError(t, err)
	// SDK NoOp ProcessProposal does not authenticate; FinalizeBlock below must reject.
	require.Equal(t, abci.ResponseProcessProposal_ACCEPT, decision.Status)
	result := c.block(t, raw)
	require.NotZero(t, result.Code)
	require.Nil(t, c.app.AccountKeeper.GetAccount(c.app.NewContext(true), owner).GetPubKey())
	result = c.block(t, c.tx(t, c.key, nil, msg))
	require.Zero(t, result.Code, result.Log)
	raw, err = factory.WithSequence(1).BuildSimTx(msg)
	require.NoError(t, err)
	_, _, err = c.app.Simulate(raw)
	require.NoError(t, err, "persisted-account simulation remains compatible")
}

func TestPQCAuthProtectedSimulationVersusDeliveryGas(t *testing.T) {
	c := newPQCChain(t)
	factor, _ := reviewEnroll(t, c)
	owner := sdk.AccAddress(c.key.PubKey().Address())
	recipient := sdk.AccAddress(c.other.PubKey().Address())
	msg := banktypes.NewMsgSend(owner, recipient, sdk.NewCoins(sdk.NewInt64Coin(sdk.DefaultBondDenom, 1)))
	raw := c.tx(t, c.key, factor, msg)
	gas, _, err := c.app.Simulate(raw)
	require.NoError(t, err)
	result := c.block(t, raw)
	require.Zero(t, result.Code, result.Log)
	require.GreaterOrEqual(t, gas.GasUsed, uint64(result.GasUsed))
}

// Compare actual signed protected sends, not just the estimation helper.
// 750 and 751 have equal protobuf varint length, so the one-gas difference
// isolates one authorization verification without changing parameter-read gas.
func TestPQCAuthVerificationPriceAppliedToSimulationAndDelivery(t *testing.T) {
	simulated := make(map[uint64]uint64)
	delivered := make(map[uint64]int64)
	for _, price := range []uint64{750, 751, 250_000} {
		t.Run(fmt.Sprint(price), func(t *testing.T) {
			p := pqctypes.DefaultParams()
			p.VerificationGas = price
			c := newPQCChain(t, p)
			factor, _ := reviewEnroll(t, c)
			msg := selectionSend(c.key, c.other)
			raw := c.tx(t, c.key, factor, msg)
			gas, _, err := c.app.Simulate(raw)
			require.NoError(t, err)
			check, err := c.app.CheckTx(&abci.RequestCheckTx{Tx: raw})
			require.NoError(t, err)
			require.Zero(t, check.Code, check.Log)
			result := c.block(t, raw)
			require.Zero(t, result.Code, result.Log)
			require.GreaterOrEqual(t, gas.GasUsed, uint64(result.GasUsed))
			simulated[price], delivered[price] = gas.GasUsed, result.GasUsed
			t.Logf("verification price=%d, tx bytes=%d, simulated=%d, delivered=%d", price, len(raw), gas.GasUsed, result.GasUsed)
			// A valid classical signature is still insufficient without the factor.
			rejected := c.block(t, c.tx(t, c.key, nil, msg))
			require.NotZero(t, rejected.Code)
			c.block(t, nil)
			require.True(t, c.app.PQCAuthKeeper.AuditState(c.app.NewContext(true).WithBlockHeight(c.height), 100).Consistent)
		})
	}
	require.Equal(t, uint64(1), simulated[751]-simulated[750])
	require.Equal(t, int64(1), delivered[751]-delivered[750])
	require.Greater(t, simulated[250_000], simulated[750])
	require.Greater(t, delivered[250_000], delivered[750])
}

func TestPQCAuthProofPriceAppliedToSimulationAndDelivery(t *testing.T) {
	simulated := make(map[uint64]uint64)
	delivered := make(map[uint64]int64)
	for _, price := range []uint64{750, 751, 250_000} {
		t.Run(fmt.Sprint(price), func(t *testing.T) {
			p := pqctypes.DefaultParams()
			p.VerificationGas = price
			c := newPQCChain(t, p)
			msg, _ := auditRegister(t, c)
			raw := c.tx(t, c.key, nil, msg)
			gas, _, err := c.app.Simulate(raw)
			require.NoError(t, err)
			check, err := c.app.CheckTx(&abci.RequestCheckTx{Tx: raw})
			require.NoError(t, err)
			require.Zero(t, check.Code, check.Log)
			result := c.block(t, raw)
			require.Zero(t, result.Code, result.Log)
			require.GreaterOrEqual(t, gas.GasUsed, uint64(result.GasUsed))
			simulated[price], delivered[price] = gas.GasUsed, result.GasUsed
			t.Logf("proof price=%d, tx bytes=%d, simulated=%d, delivered=%d", price, len(raw), gas.GasUsed, result.GasUsed)
			c.block(t, nil)
			require.True(t, c.app.PQCAuthKeeper.AuditState(c.app.NewContext(true).WithBlockHeight(c.height), 100).Consistent)
		})
	}
	// Signing and recovery key enrollment each verify one proof.
	require.Equal(t, uint64(2), simulated[751]-simulated[750])
	require.Equal(t, int64(2), delivered[751]-delivered[750])
	require.Greater(t, simulated[250_000], simulated[750])
	require.Greater(t, delivered[250_000], delivered[750])
}

// Compare identical SDK signer metadata. The first pass retains valid classical
// signature lengths to isolate PQC gas. The second uses unsigned SDK placeholders.
func compareSimulationExtensions(t *testing.T, c *pqcChain, signed []byte, wantSigners []uint32) {
	t.Helper()
	var raw txtypes.TxRaw
	require.NoError(t, raw.Unmarshal(signed))
	var body txtypes.TxBody
	require.NoError(t, body.Unmarshal(raw.BodyBytes))
	require.Len(t, body.ExtensionOptions, 1)
	var complete pqctypes.ExtensionPQCAuth
	require.NoError(t, complete.Unmarshal(body.ExtensionOptions[0].Value))
	require.Len(t, complete.Signatures, len(wantSigners))
	for i, entry := range complete.Signatures {
		require.Equal(t, wantSigners[i], entry.SignerIndex)
		clear(entry.Signature)
	}
	signedBody := raw.BodyBytes
	for _, sdkUnsigned := range []bool{false, true} {
		if sdkUnsigned {
			raw.Signatures = make([][]byte, len(raw.Signatures))
		}
		raw.BodyBytes = signedBody
		baseline, err := raw.Marshal()
		require.NoError(t, err)
		want, _, err := c.app.Simulate(baseline)
		require.NoError(t, err)
		for mask := 0; mask < 1<<len(wantSigners); mask++ {
			partial := &pqctypes.ExtensionPQCAuth{FormatVersion: complete.FormatVersion}
			for i, entry := range complete.Signatures {
				if mask&(1<<i) != 0 {
					partial.Signatures = append(partial.Signatures, entry)
				}
			}
			body.ExtensionOptions = nil
			if len(partial.Signatures) > 0 {
				option, err := codectypes.NewAnyWithValue(partial)
				require.NoError(t, err)
				body.ExtensionOptions = []*codectypes.Any{option}
			}
			raw.BodyBytes, err = body.Marshal()
			require.NoError(t, err)
			input, err := raw.Marshal()
			require.NoError(t, err)
			if len(partial.Signatures) == len(wantSigners) {
				require.Equal(t, len(baseline), len(input))
			} else {
				require.Less(t, len(input), len(baseline))
			}
			got, _, err := c.app.Simulate(input)
			require.NoError(t, err)
			require.Equal(t, want.GasUsed, got.GasUsed, "present entry mask=%b, unsigned SDK signatures=%t", mask, sdkUnsigned)
		}
	}
	real, _, err := c.app.Simulate(signed)
	require.NoError(t, err)
	check, err := c.app.CheckTx(&abci.RequestCheckTx{Tx: signed})
	require.NoError(t, err)
	require.Zero(t, check.Code, check.Log)
	result := c.block(t, signed)
	require.Zero(t, result.Code, result.Log)
	require.GreaterOrEqual(t, real.GasUsed, uint64(result.GasUsed))
}

func TestPQCAuthSimulationMissingMixedAuthorizations(t *testing.T) {
	params := minimumCapacityParams()
	params.SlhVerificationGasFloor = pqctypes.MinimumSLHVerificationGas
	c := newPQCChain(t, params)
	ctx := c.app.NewNextBlockContext(tmproto.Header{ChainID: "policy-test", Height: c.height + 1})
	auth := c.app.AccountKeeper.GetParams(ctx)
	auth.TxSizeCostPerByte = 37
	require.NoError(t, c.app.AccountKeeper.Params.Set(ctx, auth))
	c.app.SimWriteState()
	c.block(t, nil)
	require.Equal(t, uint64(37), c.app.AccountKeeper.GetParams(c.app.NewContext(true)).TxSizeCostPerByte)

	owner := c.key
	c.key = c.other
	payerFactor := lifecycleFactor(t, c, pqctypes.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S)
	reg := lifecycleRegister(t, c, payerFactor, capacityFactor(t, c))
	result := c.block(t, c.tx(t, c.key, nil, reg))
	require.Zero(t, result.Code, result.Log)
	c.block(t, nil)
	c.key = owner
	ownerFactor, recovery, replacement := reviewEnrollWithRecovery(t, c)
	t.Run("protected ML owner and SLH payer", func(t *testing.T) {
		raw := capacityPayerTx(t, c, selectionSend(c.key, c.other), ownerFactor, payerFactor, nil)
		compareSimulationExtensions(t, c, raw, []uint32{0, 1})
	})

	t.Run("paused recovery substitutes owner only", func(t *testing.T) {
		ctx := c.app.NewNextBlockContext(tmproto.Header{ChainID: "policy-test", Height: c.height + 1})
		params := c.app.PQCAuthKeeper.GetParams(ctx)
		params.EmergencyMode = pqctypes.EmergencyMode_EMERGENCY_MODE_PAUSE_PQC_TRANSACTIONS
		update, err := pqckeeper.NewMsgServer(c.app.PQCAuthKeeper).UpdateParams(ctx, &pqctypes.MsgUpdateParams{Authority: c.app.PQCAuthKeeper.Authority(), Params: params})
		require.NoError(t, err)
		c.app.SimWriteState()
		for uint64(c.height) <= update.ActivationHeight {
			c.block(t, nil)
		}
		require.Equal(t, params.EmergencyMode, c.app.PQCAuthKeeper.GetParams(c.app.NewContext(true)).Effective(c.height).EmergencyMode)
		pub, proof := reviewProof(t, c, replacement, 3, pqctypes.KeyRole_KEY_ROLE_SIGNING, pqctypes.PurposeRecoverSigning, 1, pqctypes.RecoveryKeyProofContext)
		msg := &pqctypes.MsgRecoverKey{Owner: sdk.AccAddress(owner.PubKey().Address()).String(), RecoveryKeyId: 2, ExpectedNewSigningKeyId: 3, ExpectedRecoveryDelayBlocks: 2, NewSigningAlgorithm: replacement.Algorithm(), NewSigningPublicKey: pub, NewSigningKeyProof: proof}
		raw := capacityPayerTx(t, c, msg, nil, payerFactor, recovery)
		compareSimulationExtensions(t, c, raw, []uint32{1})
	})
}

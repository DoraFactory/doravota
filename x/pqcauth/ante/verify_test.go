package ante

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	coreaddress "cosmossdk.io/core/address"
	"cosmossdk.io/log/v2"
	cmtmldsa65 "github.com/cometbft/cometbft/crypto/mldsa65"
	tmproto "github.com/cometbft/cometbft/proto/tendermint/types"
	dbm "github.com/cosmos/cosmos-db"
	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/codec"
	sdkaddress "github.com/cosmos/cosmos-sdk/codec/address"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	sdkmldsa65 "github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	"github.com/cosmos/cosmos-sdk/store/v2"
	"github.com/cosmos/cosmos-sdk/store/v2/rootmulti"
	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	txsigning "github.com/cosmos/cosmos-sdk/types/tx/signing"
	authante "github.com/cosmos/cosmos-sdk/x/auth/ante"
	authtx "github.com/cosmos/cosmos-sdk/x/auth/tx"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	"github.com/cosmos/cosmos-sdk/x/authz"
	banktypes "github.com/cosmos/cosmos-sdk/x/bank/types"
	"github.com/cosmos/cosmos-sdk/x/feegrant"
	sdksigning "github.com/cosmos/cosmos-sdk/x/tx/signing"
	"github.com/cosmos/gogoproto/proto"
	"github.com/stretchr/testify/require"

	group "github.com/DoraFactory/doravota/third_party/cosmos-sdk-x-group-v055-compat"
	pqccrypto "github.com/DoraFactory/doravota/x/pqcauth/crypto"
	"github.com/DoraFactory/doravota/x/pqcauth/internal/execution"
	pqckeeper "github.com/DoraFactory/doravota/x/pqcauth/keeper"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
)

type accountKeeperMock struct {
	account  authtypes.AccountI
	accounts map[string]sdk.AccountI
}

type gasCharge struct {
	amount     storetypes.Gas
	descriptor string
}

type recordingGasMeter struct {
	storetypes.GasMeter
	charges []gasCharge
}

func newRecordingGasMeter() *recordingGasMeter {
	return &recordingGasMeter{GasMeter: storetypes.NewInfiniteGasMeter()}
}

func (m *recordingGasMeter) ConsumeGas(amount storetypes.Gas, descriptor string) {
	m.charges = append(m.charges, gasCharge{
		amount:     amount,
		descriptor: descriptor,
	})
	m.GasMeter.ConsumeGas(amount, descriptor)
}

func (m *recordingGasMeter) chargesFor(descriptor string) []gasCharge {
	var matches []gasCharge
	for _, charge := range m.charges {
		if charge.descriptor == descriptor {
			matches = append(matches, charge)
		}
	}
	return matches
}

var _ authante.AccountKeeper = accountKeeperMock{}

func (m accountKeeperMock) GetParams(context.Context) authtypes.Params {
	return authtypes.DefaultParams()
}
func (m accountKeeperMock) GetAccount(_ context.Context, address sdk.AccAddress) sdk.AccountI {
	if m.account != nil && m.account.GetAddress().Equals(address) {
		return m.account
	}
	if account, found := m.accounts[address.String()]; found {
		return account
	}
	return nil
}
func (m accountKeeperMock) SetAccount(context.Context, sdk.AccountI) {}
func (m accountKeeperMock) GetModuleAddress(string) sdk.AccAddress   { return nil }
func (m accountKeeperMock) AddressCodec() coreaddress.Codec {
	return sdkaddress.NewBech32Codec(sdk.GetConfig().GetBech32AccountAddrPrefix())
}
func (m accountKeeperMock) UnorderedTransactionsEnabled() bool { return false }
func (m accountKeeperMock) RemoveExpiredUnorderedNonces(sdk.Context) error {
	return nil
}
func (m accountKeeperMock) TryAddUnorderedNonce(sdk.Context, []byte, time.Time) error {
	return nil
}

func setupAnteTest(
	t testing.TB,
) (sdk.Context, pqckeeper.Keeper, accountKeeperMock, client.TxConfig, []byte) {
	t.Helper()
	cdc := newAnteTestCodec(t)
	txConfig := authtx.NewTxConfig(cdc, authtx.DefaultSignModes)

	storeKey := storetypes.NewKVStoreKey(types.StoreKey)
	database := dbm.NewMemDB()
	multiStore := store.NewCommitMultiStore(database, log.NewNopLogger())
	multiStore.MountStoreWithDB(storeKey, storetypes.StoreTypeIAVL, nil)
	require.NoError(t, multiStore.LoadLatestVersion())
	ctx := sdk.NewContext(
		multiStore,
		tmproto.Header{Height: 10},
		false,
		log.NewNopLogger(),
	).WithChainID("pqcauth-ante-test-1")

	classicalPrivateKey := secp256k1.GenPrivKey()
	address := sdk.AccAddress(classicalPrivateKey.PubKey().Address())
	account := authtypes.NewBaseAccountWithAddress(address)
	require.NoError(t, account.SetPubKey(classicalPrivateKey.PubKey()))
	require.NoError(t, account.SetAccountNumber(9))
	require.NoError(t, account.SetSequence(7))

	accountKeeper := accountKeeperMock{
		account: account,
		accounts: map[string]sdk.AccountI{
			address.String(): account,
		},
	}
	moduleKeeper := pqckeeper.NewKeeper(cdc, storeKey, address.String(), accountKeeper)
	require.NoError(t, moduleKeeper.SetParams(ctx, types.DefaultParams()))
	publicKey, privateKey, err := pqccrypto.GenerateMLDSA65Key(nil)
	require.NoError(t, err)
	recoveryPublicKey, _, err := pqccrypto.GenerateMLDSA65Key(nil)
	require.NoError(t, err)
	require.NoError(t, moduleKeeper.SetKey(ctx, address, types.PQCKeyRecord{
		Owner:           address.String(),
		KeyId:           1,
		Algorithm:       types.Algorithm_ALGORITHM_ML_DSA_65,
		PublicKey:       publicKey,
		Role:            types.KeyRole_KEY_ROLE_SIGNING,
		Status:          types.KeyStatus_KEY_STATUS_LIVE,
		EffectiveHeight: 1,
	}))
	require.NoError(t, moduleKeeper.SetKey(ctx, address, types.PQCKeyRecord{
		Owner:           address.String(),
		KeyId:           2,
		Algorithm:       types.Algorithm_ALGORITHM_ML_DSA_65,
		PublicKey:       recoveryPublicKey,
		Role:            types.KeyRole_KEY_ROLE_RECOVERY,
		Status:          types.KeyStatus_KEY_STATUS_LIVE,
		EffectiveHeight: 1,
	}))
	require.NoError(t, moduleKeeper.SetAccountPolicy(ctx, address, types.AccountPolicy{
		Owner:               address.String(),
		CurrentSigningKeyId: 1,
		RecoveryKeyId:       2,
		SelfEnforced:        true,
		PolicyVersion:       1,
	}))
	require.NoError(t, moduleKeeper.SetKeySequence(ctx, address, types.AccountKeySequence{
		Owner:     address.String(),
		NextKeyId: 3,
	}))
	return ctx, moduleKeeper, accountKeeper, txConfig, privateKey
}

func newAnteTestCodec(t testing.TB) codec.Codec {
	t.Helper()
	registry, err := codectypes.NewInterfaceRegistryWithOptions(codectypes.InterfaceRegistryOptions{
		ProtoFiles: proto.HybridResolver,
		SigningOptions: sdksigning.Options{
			AddressCodec: sdkaddress.Bech32Codec{
				Bech32Prefix: sdk.GetConfig().GetBech32AccountAddrPrefix(),
			},
			ValidatorAddressCodec: sdkaddress.Bech32Codec{
				Bech32Prefix: sdk.GetConfig().GetBech32ValidatorAddrPrefix(),
			},
		},
	})
	require.NoError(t, err)
	types.RegisterInterfaces(registry)
	authz.RegisterInterfaces(registry)
	banktypes.RegisterInterfaces(registry)
	feegrant.RegisterInterfaces(registry)
	group.RegisterInterfaces(registry)
	cdc := codec.NewProtoCodec(registry)
	return cdc
}

func buildProtectedTx(
	t testing.TB,
	ctx sdk.Context,
	moduleKeeper pqckeeper.Keeper,
	accountKeeper accountKeeperMock,
	txConfig client.TxConfig,
	privateKey []byte,
) (client.TxBuilder, sdk.Tx) {
	t.Helper()
	account := accountKeeper.account
	builder := txConfig.NewTxBuilder()
	require.NoError(t, builder.SetMsgs(&types.MsgSetProtection{
		Owner:   account.GetAddress().String(),
		Enabled: false,
	}))
	builder.SetGasLimit(1_000_000)
	require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{
		PubKey: account.GetPubKey(),
		Data: &txsigning.SingleSignatureData{
			SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
			Signature: bytes.Repeat([]byte{0x01}, 64),
		},
		Sequence: account.GetSequence(),
	}))

	provider := builder.GetTx().(protoTxProvider)
	key, policy, active := moduleKeeper.GetActiveSigningKey(ctx, account.GetAddress())
	require.True(t, active)
	signDoc, err := types.NewPQCSignDocV1(
		provider.GetProtoTx(),
		moduleKeeper.GetParams(ctx).NetworkId,
		ctx.ChainID(),
		account.GetAccountNumber(),
		account.GetSequence(),
		0,
		account.GetAddress().String(),
		key.KeyId,
		key.Algorithm,
		policy.PolicyVersion,
	)
	require.NoError(t, err)
	signBytes, err := types.MarshalPQCSignDocV1(signDoc)
	require.NoError(t, err)
	signature, err := pqccrypto.SignMLDSA65(
		privateKey,
		signBytes,
		[]byte(types.TxSignatureContext),
		false,
	)
	require.NoError(t, err)
	extension := &types.ExtensionPQCAuth{
		FormatVersion: types.FormatVersionV1,
		Signatures: []types.SignerPQCSignature{{
			Signer:        account.GetAddress().String(),
			SignerIndex:   0,
			KeyId:         key.KeyId,
			Algorithm:     key.Algorithm,
			PolicyVersion: policy.PolicyVersion,
			Signature:     signature,
		}},
	}
	anyExtension, err := codectypes.NewAnyWithValue(extension)
	require.NoError(t, err)
	require.Equal(t, types.ExtensionPQCAuthTypeURL, anyExtension.TypeUrl)
	extensionBuilder := builder.(authtx.ExtensionOptionsTxBuilder)
	extensionBuilder.SetExtensionOptions(anyExtension)
	return builder, builder.GetTx()
}

func TestVerifyPQCDecoratorAcceptsValidHybridAuthorization(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, privateKey := setupAnteTest(t)
	_, tx := buildProtectedTx(t, ctx, moduleKeeper, accountKeeper, txConfig, privateKey)
	decorator := NewVerifyPQCDecorator(moduleKeeper, accountKeeper)
	called := false

	_, err := decorator.AnteHandle(ctx, tx, false, func(
		nextCtx sdk.Context,
		_ sdk.Tx,
		_ bool,
	) (sdk.Context, error) {
		called = true
		return nextCtx, nil
	})
	require.NoError(t, err)
	require.True(t, called)
}

func TestNativeMLDSAAccountSatisfiesRegisteredRequirementWithoutPQCAuth(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, _ := setupAnteTest(t)
	params := moduleKeeper.GetParams(ctx)
	params.EnforcementMode = types.EnforcementMode_ENFORCEMENT_MODE_REQUIRED_FOR_REGISTERED
	require.NoError(t, moduleKeeper.SetParams(ctx, params))

	privateKey, err := sdkmldsa65.GenPrivKey()
	require.NoError(t, err)
	address := sdk.AccAddress(privateKey.PubKey().Address())
	account := authtypes.NewBaseAccount(address, privateKey.PubKey(), 10, 3)
	accountKeeper.accounts[address.String()] = account

	builder := txConfig.NewTxBuilder()
	require.NoError(t, builder.SetMsgs(&banktypes.MsgSend{
		FromAddress: address.String(),
		ToAddress:   address.String(),
		Amount:      sdk.NewCoins(),
	}))
	builder.SetGasLimit(1_000_000)
	require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{
		PubKey: account.GetPubKey(),
		Data: &txsigning.SingleSignatureData{
			SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
			Signature: make([]byte, cmtmldsa65.SignatureSize),
		},
		Sequence: account.GetSequence(),
	}))

	called := false
	_, err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		ctx,
		builder.GetTx(),
		false,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			called = true
			return nextCtx, nil
		},
	)
	require.NoError(t, err)
	require.True(t, called)
}

func TestRegisteredRequirementKeepsDirectClassicRegistrationBootstrapOpen(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, _ := setupAnteTest(t)
	params := moduleKeeper.GetParams(ctx)
	params.EnforcementMode = types.EnforcementMode_ENFORCEMENT_MODE_REQUIRED_FOR_REGISTERED
	require.NoError(t, moduleKeeper.SetParams(ctx, params))

	classicPrivateKey := secp256k1.GenPrivKey()
	address := sdk.AccAddress(classicPrivateKey.PubKey().Address())
	account := authtypes.NewBaseAccount(address, classicPrivateKey.PubKey(), 11, 3)
	accountKeeper.accounts[address.String()] = account
	signingPublicKey, _, err := pqccrypto.GenerateMLDSA65Key(nil)
	require.NoError(t, err)
	recoveryPublicKey, _, err := pqccrypto.GenerateMLDSA65Key(nil)
	require.NoError(t, err)
	_, proofSize, err := pqccrypto.Sizes(pqccrypto.AlgorithmMLDSA65)
	require.NoError(t, err)
	message := &types.MsgRegisterKey{
		Owner:                address.String(),
		ExpectedSigningKeyId: 1,
		SigningAlgorithm:     types.Algorithm_ALGORITHM_ML_DSA_65,
		SigningPublicKey:     signingPublicKey,
		SigningKeyProof:      make([]byte, proofSize),
		RecoveryAlgorithm:    types.Algorithm_ALGORITHM_ML_DSA_65,
		RecoveryPublicKey:    recoveryPublicKey,
		RecoveryKeyProof:     make([]byte, proofSize),
		SelfEnforce:          true,
	}
	builder := txConfig.NewTxBuilder()
	require.NoError(t, builder.SetMsgs(message))
	builder.SetGasLimit(2_000_000)
	require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{
		PubKey: classicPrivateKey.PubKey(),
		Data: &txsigning.SingleSignatureData{
			SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
			Signature: make([]byte, 64),
		},
		Sequence: account.GetSequence(),
	}))

	called := false
	_, err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		ctx,
		builder.GetTx(),
		true,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			called = true
			require.NoError(t, execution.RequireLifecycleMessage(nextCtx, message))
			return nextCtx, nil
		},
	)
	require.NoError(t, err)
	require.True(t, called)

	params.EmergencyMode = types.EmergencyMode_EMERGENCY_MODE_PAUSE_NEW_KEYS
	params.EmergencyExpiresHeight = uint64(ctx.BlockHeight()) + 10
	require.NoError(t, moduleKeeper.SetParams(ctx, params))
	_, err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		ctx,
		builder.GetTx(),
		true,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			return nextCtx, nil
		},
	)
	require.ErrorIs(t, err, types.ErrEmergencyPause)
}

func TestNativeMLDSAAccountCannotUsePQCAuthExtension(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, _ := setupAnteTest(t)
	privateKey, err := sdkmldsa65.GenPrivKey()
	require.NoError(t, err)
	address := sdk.AccAddress(privateKey.PubKey().Address())
	account := authtypes.NewBaseAccount(address, privateKey.PubKey(), 10, 3)
	accountKeeper.accounts[address.String()] = account

	builder := txConfig.NewTxBuilder()
	require.NoError(t, builder.SetMsgs(&banktypes.MsgSend{
		FromAddress: address.String(),
		ToAddress:   address.String(),
		Amount:      sdk.NewCoins(),
	}))
	builder.SetGasLimit(1_000_000)
	require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{
		PubKey: account.GetPubKey(),
		Data: &txsigning.SingleSignatureData{
			SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
			Signature: make([]byte, cmtmldsa65.SignatureSize),
		},
		Sequence: account.GetSequence(),
	}))
	extension, err := codectypes.NewAnyWithValue(&types.ExtensionPQCAuth{
		FormatVersion: types.FormatVersionV1,
		Signatures: []types.SignerPQCSignature{{
			Signer:        address.String(),
			SignerIndex:   0,
			KeyId:         1,
			Algorithm:     types.Algorithm_ALGORITHM_ML_DSA_65,
			PolicyVersion: 1,
			Signature:     make([]byte, cmtmldsa65.SignatureSize),
		}},
	})
	require.NoError(t, err)
	builder.(authtx.ExtensionOptionsTxBuilder).SetExtensionOptions(extension)

	_, err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		ctx,
		builder.GetTx(),
		false,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			return nextCtx, nil
		},
	)
	require.ErrorIs(t, err, types.ErrIneligibleAccount)
}

func TestNativeMLDSAAccountCannotRegisterPQCAuth(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, _, _ := setupAnteTest(t)
	privateKey, err := sdkmldsa65.GenPrivKey()
	require.NoError(t, err)
	address := sdk.AccAddress(privateKey.PubKey().Address())
	accountKeeper.accounts[address.String()] = authtypes.NewBaseAccount(
		address,
		privateKey.PubKey(),
		10,
		3,
	)

	signingPublicKey, _, err := pqccrypto.GenerateMLDSA65Key(nil)
	require.NoError(t, err)
	recoveryPublicKey, _, err := pqccrypto.GenerateMLDSA65Key(nil)
	require.NoError(t, err)
	_, proofSize, err := pqccrypto.Sizes(pqccrypto.AlgorithmMLDSA65)
	require.NoError(t, err)
	message := &types.MsgRegisterKey{
		Owner:                address.String(),
		ExpectedSigningKeyId: 1,
		SigningAlgorithm:     types.Algorithm_ALGORITHM_ML_DSA_65,
		SigningPublicKey:     signingPublicKey,
		SigningKeyProof:      make([]byte, proofSize),
		RecoveryAlgorithm:    types.Algorithm_ALGORITHM_ML_DSA_65,
		RecoveryPublicKey:    recoveryPublicKey,
		RecoveryKeyProof:     make([]byte, proofSize),
		SelfEnforce:          true,
	}

	err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).validateLifecycleProofs(
		ctx,
		extensionOptionsTxStub{messages: []sdk.Msg{message}},
		moduleKeeper.GetParams(ctx),
		true,
	)
	require.ErrorIs(t, err, types.ErrIneligibleAccount)
}

func TestRegisteredRequirementAcceptsMixedNativeAndProtectedClassicSigners(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, pqcPrivateKey := setupAnteTest(t)
	params := moduleKeeper.GetParams(ctx)
	params.EnforcementMode = types.EnforcementMode_ENFORCEMENT_MODE_REQUIRED_FOR_REGISTERED
	require.NoError(t, moduleKeeper.SetParams(ctx, params))

	nativePrivateKey, err := sdkmldsa65.GenPrivKey()
	require.NoError(t, err)
	nativeAddress := sdk.AccAddress(nativePrivateKey.PubKey().Address())
	nativeAccount := authtypes.NewBaseAccount(
		nativeAddress,
		nativePrivateKey.PubKey(),
		10,
		3,
	)
	accountKeeper.accounts[nativeAddress.String()] = nativeAccount
	classicAccount := accountKeeper.account

	builder := txConfig.NewTxBuilder()
	require.NoError(t, builder.SetMsgs(
		&banktypes.MsgSend{
			FromAddress: classicAccount.GetAddress().String(),
			ToAddress:   classicAccount.GetAddress().String(),
			Amount:      sdk.NewCoins(),
		},
		&banktypes.MsgSend{
			FromAddress: nativeAddress.String(),
			ToAddress:   nativeAddress.String(),
			Amount:      sdk.NewCoins(),
		},
	))
	builder.SetGasLimit(2_000_000)
	require.NoError(t, builder.SetSignatures(
		txsigning.SignatureV2{
			PubKey: classicAccount.GetPubKey(),
			Data: &txsigning.SingleSignatureData{
				SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
				Signature: make([]byte, 64),
			},
			Sequence: classicAccount.GetSequence(),
		},
		txsigning.SignatureV2{
			PubKey: nativeAccount.GetPubKey(),
			Data: &txsigning.SingleSignatureData{
				SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
				Signature: make([]byte, cmtmldsa65.SignatureSize),
			},
			Sequence: nativeAccount.GetSequence(),
		},
	))

	provider := builder.GetTx().(protoTxProvider)
	key, policy, active := moduleKeeper.GetActiveSigningKey(ctx, classicAccount.GetAddress())
	require.True(t, active)
	signDoc, err := types.NewPQCSignDocV1(
		provider.GetProtoTx(),
		params.NetworkId,
		ctx.ChainID(),
		classicAccount.GetAccountNumber(),
		classicAccount.GetSequence(),
		0,
		classicAccount.GetAddress().String(),
		key.KeyId,
		key.Algorithm,
		policy.PolicyVersion,
	)
	require.NoError(t, err)
	signBytes, err := types.MarshalPQCSignDocV1(signDoc)
	require.NoError(t, err)
	pqcSignature, err := pqccrypto.SignMLDSA65(
		pqcPrivateKey,
		signBytes,
		[]byte(types.TxSignatureContext),
		false,
	)
	require.NoError(t, err)
	extension, err := codectypes.NewAnyWithValue(&types.ExtensionPQCAuth{
		FormatVersion: types.FormatVersionV1,
		Signatures: []types.SignerPQCSignature{{
			Signer:        classicAccount.GetAddress().String(),
			SignerIndex:   0,
			KeyId:         key.KeyId,
			Algorithm:     key.Algorithm,
			PolicyVersion: policy.PolicyVersion,
			Signature:     pqcSignature,
		}},
	})
	require.NoError(t, err)
	builder.(authtx.ExtensionOptionsTxBuilder).SetExtensionOptions(extension)

	called := false
	_, err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		ctx,
		builder.GetTx(),
		false,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			called = true
			return nextCtx, nil
		},
	)
	require.NoError(t, err)
	require.True(t, called)
}

func TestSimulationWithoutExtensionConsumesRequiredSignatureGas(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, _ := setupAnteTest(t)
	gasMeter := newRecordingGasMeter()
	ctx = ctx.WithGasMeter(gasMeter)
	builder := txConfig.NewTxBuilder()
	message := &types.MsgSetProtection{
		Owner:   accountKeeper.account.GetAddress().String(),
		Enabled: false,
	}
	require.NoError(t, builder.SetMsgs(message))
	builder.SetGasLimit(1_000_000)
	require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{
		PubKey: accountKeeper.account.GetPubKey(),
		Data: &txsigning.SingleSignatureData{
			SignMode: txsigning.SignMode_SIGN_MODE_DIRECT,
		},
		Sequence: accountKeeper.account.GetSequence(),
	}))

	called := false
	_, err := NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		ctx,
		builder.GetTx(),
		true,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			called = true
			return nextCtx, nil
		},
	)
	require.NoError(t, err)
	require.True(t, called)
	charges := gasMeter.chargesFor("simulated pqcauth signature verification")
	require.Equal(t, []gasCharge{{
		amount:     moduleKeeper.GetParams(ctx).EffectiveVerificationGas(),
		descriptor: "simulated pqcauth signature verification",
	}}, charges)

	_, err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		ctx.WithGasMeter(storetypes.NewInfiniteGasMeter()),
		builder.GetTx(),
		false,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			return nextCtx, nil
		},
	)
	require.ErrorIs(t, err, types.ErrPQCRequired)

	t.Run("missing SLH authorization is priced from state", func(t *testing.T) {
		owner := accountKeeper.account.GetAddress()
		key, _, found := moduleKeeper.GetActiveSigningKey(ctx, owner)
		require.True(t, found)
		key.PublicKey, _, err = pqccrypto.GenerateKey(pqccrypto.AlgorithmSLHDSASHA2128s, nil)
		require.NoError(t, err)
		key.Algorithm = types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S
		params := moduleKeeper.GetParams(ctx)
		params.SlhVerificationGasFloor = 25_000
		require.NoError(t, moduleKeeper.SetParams(ctx, params))
		require.NoError(t, moduleKeeper.SetKey(ctx, owner, key))
		meter := newRecordingGasMeter()
		_, err := NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(ctx.WithGasMeter(meter), builder.GetTx(), true, func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) { return nextCtx, nil })
		require.NoError(t, err)
		const descriptor = "simulated pqcauth signature verification"
		require.Equal(t, []gasCharge{{amount: params.SlhVerificationGasFloor, descriptor: descriptor}}, meter.chargesFor(descriptor))
	})
}

func TestUnregisteredClassicSignerRequiresPQCInSimulationAndDelivery(t *testing.T) {
	ctx, moduleKeeper, accounts, config, _ := setupAnteTest(t)
	params := moduleKeeper.GetParams(ctx)
	params.EnforcementMode = types.EnforcementMode_ENFORCEMENT_MODE_REQUIRED
	require.ErrorIs(t, moduleKeeper.SetParams(ctx, params), types.ErrInvalidParams)
	// Exercise the defensive read path for a reserved enum already in storage.
	// Phase-one genesis and governance cannot install it via SetParams.
	bz, err := params.Marshal()
	require.NoError(t, err)
	state := ctx.MultiStore().(*rootmulti.Store).GetStoreByName(types.StoreKey).(storetypes.KVStore)
	state.Set(types.ParamsKey, bz)
	require.Equal(t, params, moduleKeeper.GetParams(ctx))
	pk := secp256k1.GenPrivKey().PubKey()
	owner := sdk.AccAddress(pk.Address())
	accounts.accounts[owner.String()] = authtypes.NewBaseAccount(owner, pk, 3, 0)
	builder := config.NewTxBuilder()
	require.NoError(t, builder.SetMsgs(&banktypes.MsgSend{FromAddress: owner.String(), ToAddress: accounts.account.GetAddress().String(), Amount: sdk.NewCoins(sdk.NewInt64Coin("stake", 1))}))
	require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{PubKey: pk, Data: &txsigning.SingleSignatureData{SignMode: txsigning.SignMode_SIGN_MODE_DIRECT}}))
	for _, simulate := range []bool{true, false} {
		_, err := NewVerifyPQCDecorator(moduleKeeper, accounts).AnteHandle(ctx, builder.GetTx(), simulate, nil)
		require.ErrorIs(t, err, types.ErrPQCRequired)
	}
}

func TestSimulationSkipsPQCSignatureCryptoButDeliveryRejectsPlaceholder(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, privateKey := setupAnteTest(t)
	builder, tx := buildProtectedTx(
		t,
		ctx,
		moduleKeeper,
		accountKeeper,
		txConfig,
		privateKey,
	)
	provider := tx.(protoTxProvider)
	var extension types.ExtensionPQCAuth
	require.NoError(
		t,
		extension.Unmarshal(provider.GetProtoTx().Body.ExtensionOptions[0].Value),
	)
	require.Len(t, extension.Signatures, 1)
	clear(extension.Signatures[0].Signature)
	encoded, err := extension.Marshal()
	require.NoError(t, err)
	provider.GetProtoTx().Body.ExtensionOptions[0].Value = encoded
	tx = builder.GetTx()

	gasMeter := newRecordingGasMeter()
	simulationCtx := ctx.WithGasMeter(gasMeter)
	_, err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		simulationCtx,
		tx,
		true,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			return nextCtx, nil
		},
	)
	require.NoError(t, err)
	charges := gasMeter.chargesFor("simulated pqcauth signature verification")
	require.Equal(t, []gasCharge{{
		amount:     moduleKeeper.GetParams(ctx).EffectiveVerificationGas(),
		descriptor: "simulated pqcauth signature verification",
	}}, charges)

	_, err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		ctx.WithGasMeter(storetypes.NewInfiniteGasMeter()),
		tx,
		false,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			return nextCtx, nil
		},
	)
	require.ErrorIs(t, err, types.ErrUnauthorized)
}

func TestLifecycleSimulationChargesProofAndRequiredSignatureGas(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, _ := setupAnteTest(t)
	address := accountKeeper.account.GetAddress()
	require.NoError(t, moduleKeeper.SetKeySequence(ctx, address, types.AccountKeySequence{
		Owner:     address.String(),
		NextKeyId: 3,
	}))
	newPublicKey, _, err := pqccrypto.GenerateMLDSA65Key(nil)
	require.NoError(t, err)
	algorithm, err := types.CryptoAlgorithm(types.Algorithm_ALGORITHM_ML_DSA_65)
	require.NoError(t, err)
	_, signatureSize, err := pqccrypto.Sizes(algorithm)
	require.NoError(t, err)
	message := &types.MsgRotateKey{
		Owner:            address.String(),
		ExpectedNewKeyId: 3,
		NewAlgorithm:     types.Algorithm_ALGORITHM_ML_DSA_65,
		NewPublicKey:     newPublicKey,
		NewKeyProof:      make([]byte, signatureSize),
	}
	builder := txConfig.NewTxBuilder()
	require.NoError(t, builder.SetMsgs(message))
	builder.SetGasLimit(1_000_000)
	require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{
		PubKey: accountKeeper.account.GetPubKey(),
		Data: &txsigning.SingleSignatureData{
			SignMode: txsigning.SignMode_SIGN_MODE_DIRECT,
		},
		Sequence: accountKeeper.account.GetSequence(),
	}))

	gasMeter := newRecordingGasMeter()
	simulationCtx := ctx.WithGasMeter(gasMeter)
	_, err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		simulationCtx,
		builder.GetTx(),
		true,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			return nextCtx, nil
		},
	)
	require.NoError(t, err)
	params := moduleKeeper.GetParams(ctx)
	require.Equal(t, []gasCharge{{
		amount:     params.EffectiveVerificationGas(),
		descriptor: "simulated pqcauth key proof verification",
	}}, gasMeter.chargesFor("simulated pqcauth key proof verification"))
	require.Equal(t, []gasCharge{{
		amount:     params.EffectiveVerificationGas(),
		descriptor: "simulated pqcauth signature verification",
	}}, gasMeter.chargesFor("simulated pqcauth signature verification"))

	_, err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		ctx.WithGasMeter(storetypes.NewInfiniteGasMeter()),
		builder.GetTx(),
		false,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			return nextCtx, nil
		},
	)
	require.ErrorIs(t, err, types.ErrInvalidKeyProof)
}

func TestRecoverySimulationChargesProofsWithoutSubstitutedTransactionSignature(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, _ := setupAnteTest(t)
	address := accountKeeper.account.GetAddress()
	recoveryPublicKey, _, err := pqccrypto.GenerateMLDSA65Key(nil)
	require.NoError(t, err)
	require.NoError(t, moduleKeeper.SetKey(ctx, address, types.PQCKeyRecord{
		Owner:           address.String(),
		KeyId:           2,
		Algorithm:       types.Algorithm_ALGORITHM_ML_DSA_65,
		PublicKey:       recoveryPublicKey,
		Role:            types.KeyRole_KEY_ROLE_RECOVERY,
		Status:          types.KeyStatus_KEY_STATUS_LIVE,
		EffectiveHeight: 1,
	}))
	policy, found := moduleKeeper.GetEffectiveAccountPolicy(ctx, address)
	require.True(t, found)
	policy.RecoveryKeyId = 2
	require.NoError(t, moduleKeeper.SetAccountPolicy(ctx, address, policy))
	require.NoError(t, moduleKeeper.SetKeySequence(ctx, address, types.AccountKeySequence{
		Owner:     address.String(),
		NextKeyId: 3,
	}))
	newPublicKey, _, err := pqccrypto.GenerateMLDSA65Key(nil)
	require.NoError(t, err)
	algorithm, err := types.CryptoAlgorithm(types.Algorithm_ALGORITHM_ML_DSA_65)
	require.NoError(t, err)
	_, signatureSize, err := pqccrypto.Sizes(algorithm)
	require.NoError(t, err)
	message := &types.MsgRecoverKey{
		Owner:                       address.String(),
		RecoveryKeyId:               2,
		RecoverySignature:           make([]byte, signatureSize),
		ExpectedNewSigningKeyId:     3,
		ExpectedRecoveryDelayBlocks: types.DefaultRecoveryDelayBlocks,
		NewSigningAlgorithm:         types.Algorithm_ALGORITHM_ML_DSA_65,
		NewSigningPublicKey:         newPublicKey,
		NewSigningKeyProof:          make([]byte, signatureSize),
	}
	t.Run("registered recovery key determines exact signature length", func(t *testing.T) {
		short := *message
		short.RecoverySignature = make([]byte, signatureSize-1)
		require.ErrorIs(t, short.ValidateBasic(), types.ErrInvalidKeyProof)
		short.RecoverySignature = make([]byte, pqccrypto.MaxSignatureSize) // Valid SLH size, registered key is ML.
		require.NoError(t, short.ValidateBasic())
		tx := extensionOptionsTxStub{messages: []sdk.Msg{&short}}
		decorator := NewVerifyPQCDecorator(moduleKeeper, accountKeeper)
		for _, mode := range []struct{ simulate, recheck bool }{{}, {simulate: true}, {recheck: true}} {
			err := decorator.validateLifecycleProofs(ctx.WithIsReCheckTx(mode.recheck), tx, moduleKeeper.GetParams(ctx), mode.simulate)
			require.ErrorIs(t, err, types.ErrInvalidKeyProof)
			require.ErrorContains(t, err, "recovery signature length")
		}
		short.RecoverySignature = nil
		require.ErrorIs(t, short.ValidateBasic(), types.ErrInvalidKeyProof)
		short.RecoverySignature = make([]byte, pqccrypto.MaxSignatureSize+1)
		require.ErrorIs(t, short.ValidateBasic(), types.ErrInvalidKeyProof)
	})
	builder := txConfig.NewTxBuilder()
	require.NoError(t, builder.SetMsgs(message))
	builder.SetGasLimit(1_000_000)
	require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{
		PubKey: accountKeeper.account.GetPubKey(),
		Data: &txsigning.SingleSignatureData{
			SignMode: txsigning.SignMode_SIGN_MODE_DIRECT,
		},
		Sequence: accountKeeper.account.GetSequence(),
	}))

	gasMeter := newRecordingGasMeter()
	simulationCtx := ctx.WithGasMeter(gasMeter)
	_, err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		simulationCtx,
		builder.GetTx(),
		true,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			return nextCtx, nil
		},
	)
	require.NoError(t, err)
	params := moduleKeeper.GetParams(ctx)
	require.Equal(t, []gasCharge{{
		amount:     params.EffectiveVerificationGas(),
		descriptor: "simulated pqcauth key proof verification",
	}}, gasMeter.chargesFor("simulated pqcauth key proof verification"))
	require.Equal(t, []gasCharge{{
		amount:     params.EffectiveVerificationGas(),
		descriptor: "simulated pqcauth recovery signature verification",
	}}, gasMeter.chargesFor("simulated pqcauth recovery signature verification"))
	require.Empty(t, gasMeter.chargesFor("simulated pqcauth signature verification"))

	_, err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		ctx.WithGasMeter(storetypes.NewInfiniteGasMeter()),
		builder.GetTx(),
		false,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			return nextCtx, nil
		},
	)
	require.ErrorIs(t, err, types.ErrInvalidKeyProof)
}

func TestVerifyPQCDecoratorRejectsMissingOrFeeTamperedAuthorization(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, privateKey := setupAnteTest(t)
	decorator := NewVerifyPQCDecorator(moduleKeeper, accountKeeper)

	unprotectedBuilder := txConfig.NewTxBuilder()
	require.NoError(t, unprotectedBuilder.SetMsgs(&types.MsgSetProtection{
		Owner: accountKeeper.account.GetAddress().String(),
	}))
	unprotectedBuilder.SetGasLimit(1_000_000)
	require.NoError(t, unprotectedBuilder.SetSignatures(txsigning.SignatureV2{
		PubKey: accountKeeper.account.GetPubKey(),
		Data: &txsigning.SingleSignatureData{
			SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
			Signature: bytes.Repeat([]byte{0x01}, 64),
		},
		Sequence: accountKeeper.account.GetSequence(),
	}))
	_, err := decorator.AnteHandle(
		ctx,
		unprotectedBuilder.GetTx(),
		false,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) { return nextCtx, nil },
	)
	require.ErrorIs(t, err, types.ErrPQCRequired)

	protectedBuilder, protectedTx := buildProtectedTx(
		t,
		ctx,
		moduleKeeper,
		accountKeeper,
		txConfig,
		privateKey,
	)
	protectedBuilder.SetFeeAmount(sdk.NewCoins(sdk.NewInt64Coin("peaka", 1)))
	_, err = decorator.AnteHandle(
		ctx,
		protectedTx,
		false,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) { return nextCtx, nil },
	)
	require.ErrorIs(t, err, types.ErrUnauthorized)
}

func TestExtractExtensionRejectsUnknownFields(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, privateKey := setupAnteTest(t)
	_, protectedTx := buildProtectedTx(
		t,
		ctx,
		moduleKeeper,
		accountKeeper,
		txConfig,
		privateKey,
	)
	provider := protectedTx.(protoTxProvider)
	encoded := provider.GetProtoTx().Body.ExtensionOptions[0].Value
	provider.GetProtoTx().Body.ExtensionOptions[0].Value = append(
		append([]byte(nil), encoded...),
		0x98, 0x06, 0x01, // unknown field 99, varint 1
	)
	_, _, err := ExtractExtension(protectedTx, moduleKeeper.GetParams(ctx))
	require.ErrorIs(t, err, types.ErrInvalidExtension)
}

func TestValidatedExtensionCacheIsBoundToExtensionOptions(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, privateKey := setupAnteTest(t)
	structureDecorator := NewValidatePQCStructureDecorator(moduleKeeper)
	verifyDecorator := NewVerifyPQCDecorator(moduleKeeper, accountKeeper)

	_, unchangedTx := buildProtectedTx(
		t,
		ctx,
		moduleKeeper,
		accountKeeper,
		txConfig,
		privateKey,
	)
	called := false
	_, err := structureDecorator.AnteHandle(
		ctx,
		unchangedTx,
		false,
		func(structureCtx sdk.Context, tx sdk.Tx, simulate bool) (sdk.Context, error) {
			return verifyDecorator.AnteHandle(
				structureCtx,
				tx,
				simulate,
				func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
					called = true
					return nextCtx, nil
				},
			)
		},
	)
	require.NoError(t, err)
	require.True(t, called)

	_, mutatedTx := buildProtectedTx(
		t,
		ctx,
		moduleKeeper,
		accountKeeper,
		txConfig,
		privateKey,
	)
	_, err = structureDecorator.AnteHandle(
		ctx,
		mutatedTx,
		false,
		func(structureCtx sdk.Context, tx sdk.Tx, simulate bool) (sdk.Context, error) {
			provider := tx.(protoTxProvider)
			encoded := provider.GetProtoTx().Body.ExtensionOptions[0].Value
			provider.GetProtoTx().Body.ExtensionOptions[0].Value = append(
				append([]byte(nil), encoded...),
				0x98, 0x06, 0x01,
			)
			return verifyDecorator.AnteHandle(
				structureCtx,
				tx,
				simulate,
				func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
					return nextCtx, nil
				},
			)
		},
	)
	require.ErrorIs(t, err, types.ErrInvalidExtension)
}

func TestSelfEnforcementAndLifecycleCannotBeDisabledByGlobalOptionalMode(t *testing.T) {
	selfPolicy := types.AccountPolicy{SelfEnforced: true}
	require.True(t, pqcRequiredForClassicAccount(
		types.EnforcementMode_ENFORCEMENT_MODE_OPTIONAL,
		selfPolicy,
		true,
	))

	ctx, moduleKeeper, accountKeeper, txConfig, _ := setupAnteTest(t)
	address := accountKeeper.account.GetAddress()
	policy, found := moduleKeeper.GetEffectiveAccountPolicy(ctx, address)
	require.True(t, found)
	policy.SelfEnforced = false
	require.NoError(t, moduleKeeper.SetAccountPolicy(ctx, address, policy))

	builder := txConfig.NewTxBuilder()
	require.NoError(t, builder.SetMsgs(&types.MsgSetProtection{
		Owner:   address.String(),
		Enabled: true,
	}))
	builder.SetGasLimit(1_000_000)
	require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{
		PubKey: accountKeeper.account.GetPubKey(),
		Data: &txsigning.SingleSignatureData{
			SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
			Signature: bytes.Repeat([]byte{0x01}, 64),
		},
		Sequence: accountKeeper.account.GetSequence(),
	}))
	_, err := NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		ctx,
		builder.GetTx(),
		false,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) { return nextCtx, nil },
	)
	require.ErrorIs(t, err, types.ErrPQCRequired)
}

func TestRecoveryKeyRotationRequiresActivePQCWhenGlobalModeIsOptional(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, _ := setupAnteTest(t)
	address := accountKeeper.account.GetAddress()
	params := moduleKeeper.GetParams(ctx)
	params.EnforcementMode = types.EnforcementMode_ENFORCEMENT_MODE_OPTIONAL
	require.NoError(t, moduleKeeper.SetParams(ctx, params))

	recoveryPublicKey, _, err := pqccrypto.GenerateMLDSA65Key(nil)
	require.NoError(t, err)
	require.NoError(t, moduleKeeper.SetKey(ctx, address, types.PQCKeyRecord{
		Owner:           address.String(),
		KeyId:           2,
		Algorithm:       types.Algorithm_ALGORITHM_ML_DSA_65,
		PublicKey:       recoveryPublicKey,
		Role:            types.KeyRole_KEY_ROLE_RECOVERY,
		Status:          types.KeyStatus_KEY_STATUS_LIVE,
		EffectiveHeight: 1,
	}))
	policy, found := moduleKeeper.GetEffectiveAccountPolicy(ctx, address)
	require.True(t, found)
	policy.SelfEnforced = false
	policy.RecoveryKeyId = 2
	require.NoError(t, moduleKeeper.SetAccountPolicy(ctx, address, policy))
	require.NoError(t, moduleKeeper.SetKeySequence(ctx, address, types.AccountKeySequence{
		Owner:     address.String(),
		NextKeyId: 3,
	}))

	newPublicKey, newPrivateKey, err := pqccrypto.GenerateMLDSA65Key(nil)
	require.NoError(t, err)
	proofBytes, err := types.MarshalKeyProofDocV1(types.KeyProofDocV1{
		FormatVersion:        types.FormatVersionV1,
		NetworkId:            params.NetworkId,
		ChainId:              ctx.ChainID(),
		Owner:                address.String(),
		ProposedKeyId:        3,
		Algorithm:            types.Algorithm_ALGORITHM_ML_DSA_65,
		PublicKey:            newPublicKey,
		Role:                 types.KeyRole_KEY_ROLE_RECOVERY,
		Purpose:              types.PurposeRotateRecovery,
		CurrentPolicyVersion: policy.PolicyVersion,
	})
	require.NoError(t, err)
	proof, err := pqccrypto.SignMLDSA65(
		newPrivateKey,
		proofBytes,
		[]byte(types.RotateRecoveryContext),
		false,
	)
	require.NoError(t, err)

	builder := txConfig.NewTxBuilder()
	require.NoError(t, builder.SetMsgs(&types.MsgRotateRecoveryKey{
		Owner:            address.String(),
		ExpectedNewKeyId: 3,
		NewAlgorithm:     types.Algorithm_ALGORITHM_ML_DSA_65,
		NewPublicKey:     newPublicKey,
		NewKeyProof:      proof,
	}))
	builder.SetGasLimit(1_000_000)
	require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{
		PubKey: accountKeeper.account.GetPubKey(),
		Data: &txsigning.SingleSignatureData{
			SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
			Signature: bytes.Repeat([]byte{0x01}, 64),
		},
		Sequence: accountKeeper.account.GetSequence(),
	}))

	_, err = NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		ctx,
		builder.GetTx(),
		false,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			return nextCtx, nil
		},
	)
	require.ErrorIs(t, err, types.ErrPQCRequired)
}

func TestAuthzNestedLifecycleMessageCannotInheritAnteAuthorization(t *testing.T) {
	ctx, moduleKeeper, accountKeeper, txConfig, _ := setupAnteTest(t)
	address := accountKeeper.account.GetAddress()
	policy, found := moduleKeeper.GetEffectiveAccountPolicy(ctx, address)
	require.True(t, found)
	policy.SelfEnforced = false
	require.NoError(t, moduleKeeper.SetAccountPolicy(ctx, address, policy))

	innerMessage := &types.MsgSetProtection{
		Owner:   address.String(),
		Enabled: true,
	}
	execMessage := authz.NewMsgExec(address, []sdk.Msg{innerMessage})
	builder := txConfig.NewTxBuilder()
	require.NoError(t, builder.SetMsgs(&execMessage))
	builder.SetGasLimit(1_000_000)
	require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{
		PubKey: accountKeeper.account.GetPubKey(),
		Data: &txsigning.SingleSignatureData{
			SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
			Signature: bytes.Repeat([]byte{0x01}, 64),
		},
		Sequence: accountKeeper.account.GetSequence(),
	}))

	server := pqckeeper.NewMsgServer(moduleKeeper)
	_, err := NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
		ctx,
		builder.GetTx(),
		false,
		func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			_, routeErr := server.SetProtection(
				sdk.WrapSDKContext(nextCtx),
				innerMessage,
			)
			return nextCtx, routeErr
		},
	)
	require.ErrorIs(t, err, types.ErrNestedLifecycle)
}

func TestRegisteredPolicyWithUnavailableSigningKeyFailsClosed(t *testing.T) {
	for _, mode := range []types.EnforcementMode{
		types.EnforcementMode_ENFORCEMENT_MODE_OPTIONAL,
		types.EnforcementMode_ENFORCEMENT_MODE_REQUIRED_FOR_REGISTERED,
	} {
		t.Run(mode.String(), func(t *testing.T) {
			ctx, moduleKeeper, accountKeeper, txConfig, _ := setupAnteTest(t)
			address := accountKeeper.account.GetAddress()
			key, found := moduleKeeper.GetKey(ctx, address, 1)
			require.True(t, found)
			key.Status = types.KeyStatus_KEY_STATUS_REVOKED
			require.NoError(t, moduleKeeper.SetKey(ctx, address, key))
			params := moduleKeeper.GetParams(ctx)
			params.EnforcementMode = mode
			require.NoError(t, moduleKeeper.SetParams(ctx, params))

			builder := txConfig.NewTxBuilder()
			require.NoError(t, builder.SetMsgs(&types.MsgSetProtection{
				Owner:   address.String(),
				Enabled: false,
			}))
			builder.SetGasLimit(1_000_000)
			require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{
				PubKey: accountKeeper.account.GetPubKey(),
				Data: &txsigning.SingleSignatureData{
					SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
					Signature: bytes.Repeat([]byte{0x01}, 64),
				},
				Sequence: accountKeeper.account.GetSequence(),
			}))

			_, err := NewVerifyPQCDecorator(moduleKeeper, accountKeeper).AnteHandle(
				ctx,
				builder.GetTx(),
				false,
				func(nextCtx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
					return nextCtx, nil
				},
			)
			require.ErrorIs(t, err, types.ErrInconsistentState)
		})
	}
}

func TestRecoveryAuthorizationBindsCompleteTransactionIntent(t *testing.T) {
	const ml, slh = types.Algorithm_ALGORITHM_ML_DSA_65, types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S
	type mutation struct {
		name                       string
		recoverySLH, newSigningSLH bool
		wrongProofAlgorithm        bool
		invalidRecoverySignature   bool
		unavailableSigning         bool
		emergencyMode              types.EmergencyMode
		mutate                     func(client.TxBuilder, accountKeeperMock)
	}
	testCases := []mutation{
		{name: "valid"},
		{name: "ML recovery authorizes new SLH", newSigningSLH: true},
		{name: "SLH recovery authorizes new ML", recoverySLH: true},
		{name: "invalid full-length SLH recovery signature", recoverySLH: true, invalidRecoverySignature: true},
		{name: "SLH proof signed for ML algorithm", newSigningSLH: true, wrongProofAlgorithm: true},
		{name: "valid with unavailable signing key", unavailableSigning: true},
		{
			name:          "valid during new-key pause",
			emergencyMode: types.EmergencyMode_EMERGENCY_MODE_PAUSE_NEW_KEYS,
		},
		{
			name:               "valid during full PQC pause with unavailable signing key",
			unavailableSigning: true,
			emergencyMode:      types.EmergencyMode_EMERGENCY_MODE_PAUSE_PQC_TRANSACTIONS,
		},
		{
			name: "fee",
			mutate: func(builder client.TxBuilder, _ accountKeeperMock) {
				builder.SetFeeAmount(sdk.NewCoins(sdk.NewInt64Coin("peaka", 1)))
			},
		},
		{
			name: "gas",
			mutate: func(builder client.TxBuilder, _ accountKeeperMock) {
				builder.SetGasLimit(1_000_001)
			},
		},
		{
			name:        "memo",
			recoverySLH: true,
			mutate: func(builder client.TxBuilder, _ accountKeeperMock) {
				builder.SetMemo("tampered")
			},
		},
		{
			name: "timeout",
			mutate: func(builder client.TxBuilder, _ accountKeeperMock) {
				builder.SetTimeoutHeight(99)
			},
		},
		{
			name: "sequence",
			mutate: func(builder client.TxBuilder, accounts accountKeeperMock) {
				require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{
					PubKey: accounts.account.GetPubKey(),
					Data: &txsigning.SingleSignatureData{
						SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
						Signature: bytes.Repeat([]byte{0x01}, 64),
					},
					Sequence: accounts.account.GetSequence() + 1,
				}))
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			ctx, moduleKeeper, accountKeeper, txConfig, _ := setupAnteTest(t)
			address := accountKeeper.account.GetAddress()
			params := moduleKeeper.GetParams(ctx)
			recoveryAlg, newSigningAlg := ml, ml
			if testCase.recoverySLH {
				recoveryAlg = slh
			}
			if testCase.newSigningSLH {
				newSigningAlg = slh
			}
			params.SlhVerificationGasFloor = types.MinimumSLHVerificationGas
			require.NoError(t, moduleKeeper.SetParams(ctx, params))
			recoveryCrypto, err := types.CryptoAlgorithm(recoveryAlg)
			require.NoError(t, err)
			signingCrypto, err := types.CryptoAlgorithm(newSigningAlg)
			require.NoError(t, err)
			recoveryPublicKey, recoveryPrivateKey, err := pqccrypto.GenerateKey(recoveryCrypto, nil)
			require.NoError(t, err)
			require.NoError(t, moduleKeeper.SetKey(ctx, address, types.PQCKeyRecord{
				Owner:           address.String(),
				KeyId:           2,
				Algorithm:       recoveryAlg,
				PublicKey:       recoveryPublicKey,
				Role:            types.KeyRole_KEY_ROLE_RECOVERY,
				Status:          types.KeyStatus_KEY_STATUS_LIVE,
				EffectiveHeight: 1,
			}))
			policy, found := moduleKeeper.GetEffectiveAccountPolicy(ctx, address)
			require.True(t, found)
			policy.RecoveryKeyId = 2
			require.NoError(t, moduleKeeper.SetAccountPolicy(ctx, address, policy))
			require.NoError(t, moduleKeeper.SetKeySequence(ctx, address, types.AccountKeySequence{
				Owner:     address.String(),
				NextKeyId: 3,
			}))

			newPublicKey, newPrivateKey, err := pqccrypto.GenerateKey(signingCrypto, nil)
			require.NoError(t, err)
			proofAlg := newSigningAlg
			if testCase.wrongProofAlgorithm {
				proofAlg = ml
			}
			proofDoc, err := types.MarshalKeyProofDocV1(types.KeyProofDocV1{
				FormatVersion:        types.FormatVersionV1,
				NetworkId:            params.NetworkId,
				ChainId:              ctx.ChainID(),
				Owner:                address.String(),
				ProposedKeyId:        3,
				Algorithm:            proofAlg,
				PublicKey:            newPublicKey,
				Role:                 types.KeyRole_KEY_ROLE_SIGNING,
				Purpose:              types.PurposeRecoverSigning,
				CurrentPolicyVersion: policy.PolicyVersion,
			})
			require.NoError(t, err)
			newKeyProof, err := pqccrypto.Sign(
				signingCrypto, newPrivateKey,
				proofDoc,
				[]byte(types.RecoveryKeyProofContext),
			)
			require.NoError(t, err)
			_, signatureSize, err := pqccrypto.Sizes(recoveryCrypto)
			require.NoError(t, err)
			message := &types.MsgRecoverKey{
				Owner:                       address.String(),
				RecoveryKeyId:               2,
				RecoverySignature:           make([]byte, signatureSize),
				ExpectedNewSigningKeyId:     3,
				ExpectedRecoveryDelayBlocks: types.DefaultRecoveryDelayBlocks,
				NewSigningAlgorithm:         newSigningAlg,
				NewSigningPublicKey:         newPublicKey,
				NewSigningKeyProof:          newKeyProof,
			}
			builder := txConfig.NewTxBuilder()
			require.NoError(t, builder.SetMsgs(message))
			builder.SetGasLimit(1_000_000)
			require.NoError(t, builder.SetSignatures(txsigning.SignatureV2{
				PubKey: accountKeeper.account.GetPubKey(),
				Data: &txsigning.SingleSignatureData{
					SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
					Signature: bytes.Repeat([]byte{0x01}, 64),
				},
				Sequence: accountKeeper.account.GetSequence(),
			}))
			provider := builder.GetTx().(protoTxProvider)
			recoveryDoc, err := types.NewRecoverySignDocV1(
				provider.GetProtoTx(),
				params.NetworkId,
				ctx.ChainID(),
				accountKeeper.account.GetAccountNumber(),
				accountKeeper.account.GetSequence(),
				0,
				address.String(),
				address.String(),
				2,
				3,
				newSigningAlg,
				newPublicKey,
				policy.PolicyVersion,
			)
			require.NoError(t, err)
			recoverySignBytes, err := types.MarshalRecoverySignDocV1(recoveryDoc)
			require.NoError(t, err)
			message.RecoverySignature, err = pqccrypto.Sign(
				recoveryCrypto, recoveryPrivateKey,
				recoverySignBytes,
				[]byte(types.RecoverySignatureContext),
			)
			require.NoError(t, err)
			if testCase.invalidRecoverySignature {
				message.RecoverySignature[len(message.RecoverySignature)-1] ^= 1
				require.Len(t, message.RecoverySignature, signatureSize)
				require.NoError(t, message.ValidateBasic())
			}
			require.NoError(t, builder.SetMsgs(message))

			if testCase.mutate != nil {
				testCase.mutate(builder, accountKeeper)
			}
			if testCase.unavailableSigning {
				signingKey, exists := moduleKeeper.GetKey(ctx, address, policy.CurrentSigningKeyId)
				require.True(t, exists)
				signingKey.Status = types.KeyStatus_KEY_STATUS_REVOKED
				require.NoError(t, moduleKeeper.SetKey(ctx, address, signingKey))
			}
			if testCase.emergencyMode != types.EmergencyMode_EMERGENCY_MODE_UNSPECIFIED {
				params.EmergencyMode = testCase.emergencyMode
				params.EmergencyExpiresHeight = uint64(ctx.BlockHeight() + 10)
				require.NoError(t, moduleKeeper.SetParams(ctx, params))
			}
			decorator := NewVerifyPQCDecorator(moduleKeeper, accountKeeper)
			called := false
			next := func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
				called = true
				return ctx, nil
			}
			if testCase.invalidRecoverySignature {
				for _, mode := range []struct {
					name                 string
					ctx                  sdk.Context
					simulate, skipCrypto bool
				}{
					{"CheckTx", ctx.WithIsCheckTx(true), false, false},
					{"Deliver", ctx, false, false},
					{"ReCheckTx", ctx.WithIsReCheckTx(true), false, true},
					{"Simulate", ctx, true, true},
				} {
					t.Run(mode.name, func(t *testing.T) {
						called = false
						meter := newRecordingGasMeter()
						_, err := decorator.AnteHandle(mode.ctx.WithGasMeter(meter), builder.GetTx(), mode.simulate, next)
						if mode.skipCrypto {
							require.NoError(t, err)
						} else {
							require.ErrorIs(t, err, types.ErrUnauthorized)
							require.ErrorContains(t, err, "invalid recovery signature")
						}
						require.Equal(t, mode.skipCrypto, called)
						var verification []gasCharge
						for _, charge := range meter.charges {
							if strings.HasSuffix(charge.descriptor, " verification") {
								verification = append(verification, charge)
							}
						}
						prefix := ""
						if mode.simulate {
							prefix = "simulated "
						}
						require.Equal(t, []gasCharge{
							{amount: types.DefaultVerificationGas, descriptor: prefix + "pqcauth key proof verification"},
							{amount: 1800, descriptor: prefix + "pqcauth recovery signature verification"},
						}, verification)
					})
				}
				return
			}
			meter := newRecordingGasMeter()
			_, err = decorator.AnteHandle(ctx.WithGasMeter(meter), builder.GetTx(), false, next)
			if testCase.wrongProofAlgorithm {
				require.ErrorIs(t, err, types.ErrInvalidKeyProof)
				require.False(t, called)
				return
			}
			if testCase.mutate != nil {
				require.ErrorIs(t, err, types.ErrUnauthorized)
				require.False(t, called)
				return
			}
			require.NoError(t, err)
			require.True(t, called)
			prices := map[types.Algorithm]uint64{ml: types.DefaultVerificationGas, slh: types.MinimumSLHVerificationGas}
			checkGas := func(meter *recordingGasMeter, prefix string) {
				t.Helper()
				for _, cost := range []struct {
					descriptor string
					amount     uint64
				}{
					{prefix + "pqcauth key proof verification", prices[newSigningAlg]},
					{prefix + "pqcauth recovery signature verification", prices[recoveryAlg]},
				} {
					require.Equal(t, []gasCharge{{amount: cost.amount, descriptor: cost.descriptor}}, meter.chargesFor(cost.descriptor))
				}
			}
			checkGas(meter, "")
			recheck := newRecordingGasMeter()
			_, err = decorator.AnteHandle(ctx.WithIsReCheckTx(true).WithGasMeter(recheck), builder.GetTx(), false, next)
			require.NoError(t, err)
			checkGas(recheck, "")
			simulation := newRecordingGasMeter()
			_, err = decorator.AnteHandle(ctx.WithGasMeter(simulation), builder.GetTx(), true, next)
			require.NoError(t, err)
			checkGas(simulation, "simulated ")
		})
	}
}

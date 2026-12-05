package ante

import (
	"time"

	errorsmod "cosmossdk.io/errors"
	sdk "github.com/cosmos/cosmos-sdk/types"
	txtypes "github.com/cosmos/cosmos-sdk/types/tx"
	authante "github.com/cosmos/cosmos-sdk/x/auth/ante"
	authsigning "github.com/cosmos/cosmos-sdk/x/auth/signing"

	pqccrypto "github.com/DoraFactory/doravota/x/pqcauth/crypto"
	"github.com/DoraFactory/doravota/x/pqcauth/internal/execution"
	pqckeeper "github.com/DoraFactory/doravota/x/pqcauth/keeper"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
)

type protoTxProvider interface {
	GetProtoTx() *txtypes.Tx
}

type VerifyPQCDecorator struct {
	keeper        pqckeeper.Keeper
	accountKeeper authante.AccountKeeper
}

type preparedPQCVerification struct {
	entry           types.SignerPQCSignature
	key             types.PQCKeyRecord
	accountNumber   uint64
	verificationGas uint64
}

func NewVerifyPQCDecorator(
	moduleKeeper pqckeeper.Keeper,
	accountKeeper authante.AccountKeeper,
) VerifyPQCDecorator {
	return VerifyPQCDecorator{keeper: moduleKeeper, accountKeeper: accountKeeper}
}

func (d VerifyPQCDecorator) AnteHandle(
	ctx sdk.Context,
	tx sdk.Tx,
	simulate bool,
	next sdk.AnteHandler,
) (sdk.Context, error) {
	stateCtx := pqcStateContext(ctx, simulate)
	params := d.keeper.GetParams(stateCtx).Effective(stateCtx.BlockHeight())
	extension, found, cached := getValidatedExtension(ctx, tx)
	if !cached {
		var err error
		extension, found, err = ExtractExtension(tx, params)
		if err != nil {
			return ctx, err
		}
	}
	for _, msg := range tx.GetMsgs() {
		switch msg.(type) {
		case *types.MsgRegisterKey, *types.MsgRecoverKey:
			// Both operations require DIRECT even without a transaction-level PQC factor.
			if err := requireDirectSignMode(tx, simulate); err != nil {
				return ctx, err
			}
		}
	}
	if err := d.validateLifecycleProofs(stateCtx, tx, params, simulate); err != nil {
		return ctx, err
	}
	lifecycleMessage := topLevelLifecycleMessage(tx)

	signatureTx, ok := tx.(authsigning.SigVerifiableTx)
	if !ok {
		return ctx, errorsmod.Wrap(types.ErrInvalidExtension, "transaction does not expose signers")
	}
	rawSigners, err := signatureTx.GetSigners()
	if err != nil {
		return ctx, errorsmod.Wrap(types.ErrInvalidExtension, err.Error())
	}
	signers := make([]sdk.AccAddress, len(rawSigners))
	for index := range rawSigners {
		signers[index] = sdk.AccAddress(rawSigners[index])
	}
	signatures, err := signatureTx.GetSignaturesV2()
	if err != nil {
		return ctx, errorsmod.Wrap(types.ErrInvalidExtension, err.Error())
	}
	if len(signers) != len(signatures) {
		return ctx, errorsmod.Wrap(types.ErrInvalidExtension, "signer metadata length mismatch")
	}

	entries := make(map[uint32]types.SignerPQCSignature)
	if found {
		for _, entry := range extension.Signatures {
			if int(entry.SignerIndex) >= len(signers) {
				return ctx, errorsmod.Wrapf(
					types.ErrInvalidExtension,
					"signer index %d is out of range",
					entry.SignerIndex,
				)
			}
			entries[entry.SignerIndex] = entry
		}
	}

	requiredCount := 0
	for index, signer := range signers {
		account := d.accountKeeper.GetAccount(stateCtx, signer)
		if account == nil {
			return ctx, errorsmod.Wrapf(
				types.ErrUnauthorized,
				"account not found for signer index %d",
				index,
			)
		}
		authentication := types.ClassifyAccountAuthentication(account.GetPubKey())
		_, hasEntry := entries[uint32(index)]
		storedPolicy, hasStoredPolicy := d.keeper.GetEffectiveAccountPolicy(stateCtx, signer)

		if authentication == types.AccountAuthenticationNativePQC {
			if hasStoredPolicy {
				return ctx, errorsmod.Wrapf(
					types.ErrInconsistentState,
					"native ML-DSA signer index %d has pqcauth policy version %d",
					index,
					storedPolicy.PolicyVersion,
				)
			}
			if hasEntry {
				return ctx, errorsmod.Wrapf(
					types.ErrIneligibleAccount,
					"native ML-DSA signer index %d cannot use pqcauth extension",
					index,
				)
			}
			// The SDK signature decorator immediately before this decorator has
			// already verified the native ML-DSA signature. That satisfies the
			// global post-quantum requirement without a second-factor extension.
			continue
		}

		if authentication == types.AccountAuthenticationUnsupported {
			if hasStoredPolicy {
				return ctx, errorsmod.Wrapf(
					types.ErrInconsistentState,
					"unsupported signer index %d has pqcauth policy version %d",
					index,
					storedPolicy.PolicyVersion,
				)
			}
			if hasEntry || params.EnforcementMode == types.EnforcementMode_ENFORCEMENT_MODE_REQUIRED {
				return ctx, errorsmod.Wrapf(
					types.ErrIneligibleAccount,
					"signer index %d does not use an approved classic or native post-quantum public key",
					index,
				)
			}
			continue
		}

		activeKey, policy, hasActiveKey := d.keeper.GetActiveSigningKey(stateCtx, signer)
		policyExpectsActiveKey := policy.CurrentSigningKeyId != 0
		substituted := d.lifecycleProofSubstitutesPQC(stateCtx, tx, signer, hasActiveKey)
		if policyExpectsActiveKey && !hasActiveKey && !substituted {
			return ctx, errorsmod.Wrapf(
				types.ErrInconsistentState,
				"policy for signer index %d references unavailable signing key %d",
				index,
				policy.CurrentSigningKeyId,
			)
		}
		required := pqcRequiredForClassicAccount(
			params.EnforcementMode,
			policy,
			policyExpectsActiveKey,
		)
		if hasActiveKey && lifecycleRequiresActivePQC(tx, signer) {
			required = true
		}
		if required {
			requiredCount++
		}
		if required && !hasEntry && !substituted {
			if params.EmergencyMode == types.EmergencyMode_EMERGENCY_MODE_PAUSE_PQC_TRANSACTIONS &&
				!(simulate && isRecoveryEscape(tx)) {
				return ctx, types.ErrEmergencyPause
			}
			if !simulate || !hasActiveKey {
				return ctx, errorsmod.Wrapf(
					types.ErrPQCRequired,
					"missing signer index %d",
					index,
				)
			}
			if len(entries) >= int(types.MaxPQCSigners) {
				return ctx, types.ErrInvalidExtension.Wrap("too many PQC signer entries")
			}
			algorithm, err := types.CryptoAlgorithm(activeKey.Algorithm)
			if err != nil {
				return ctx, err
			}
			_, signatureSize, err := pqccrypto.Sizes(algorithm)
			if err != nil {
				return ctx, err
			}
			entries[uint32(index)] = types.SignerPQCSignature{
				SignerIndex: uint32(index), Signer: signer.String(),
				KeyId: activeKey.KeyId, Algorithm: activeKey.Algorithm,
				PolicyVersion: policy.PolicyVersion, Signature: make([]byte, signatureSize),
			}
		}
	}

	if (found || requiredCount > 0) && len(signers) > 0 {
		if err := requireDirectSignMode(tx, simulate); err != nil {
			return ctx, err
		}
	}

	authorizations := extension.GetSignatures()
	if len(entries) > len(authorizations) {
		// Only simulation inserts missing entries. Run the same subsequent
		// account/key lookups and verification gas charges as a complete tx.
		full := &types.ExtensionPQCAuth{FormatVersion: types.FormatVersionV1}
		for index := range signers {
			if entry, ok := entries[uint32(index)]; ok {
				full.Signatures = append(full.Signatures, entry)
			}
		}
		if err := d.chargeMissingExtensionBytes(ctx, tx, extension, full); err != nil {
			return ctx, err
		}
		authorizations = full.Signatures
	}
	preparedVerifications := make([]preparedPQCVerification, 0, len(authorizations))
	for _, entry := range authorizations {
		signer := signers[entry.SignerIndex]
		if entry.Signer != signer.String() {
			return ctx, errorsmod.Wrapf(
				types.ErrInvalidExtension,
				"signer address mismatch at index %d",
				entry.SignerIndex,
			)
		}
		key, policy, active := d.keeper.GetActiveSigningKey(stateCtx, signer)
		if !active {
			return ctx, errorsmod.Wrapf(types.ErrKeyNotFound, "signer index %d", entry.SignerIndex)
		}
		if entry.KeyId != key.KeyId ||
			entry.Algorithm != key.Algorithm ||
			entry.PolicyVersion != policy.PolicyVersion {
			return ctx, errorsmod.Wrapf(
				types.ErrInvalidExtension,
				"key or policy mismatch at signer index %d",
				entry.SignerIndex,
			)
		}
		price, err := params.VerificationGasFor(key.Algorithm)
		if err != nil {
			return ctx, err
		}
		account := d.accountKeeper.GetAccount(stateCtx, signer)
		if account == nil {
			return ctx, errorsmod.Wrapf(
				types.ErrUnauthorized,
				"account not found for signer index %d",
				entry.SignerIndex,
			)
		}
		preparedVerifications = append(preparedVerifications, preparedPQCVerification{
			entry:           entry,
			key:             key,
			accountNumber:   account.GetAccountNumber(),
			verificationGas: price,
		})
	}

	if simulate {
		for _, prepared := range preparedVerifications {
			ctx.GasMeter().ConsumeGas(
				prepared.verificationGas,
				"simulated pqcauth signature verification",
			)
		}
		return continueWithLifecycleAuthorization(ctx, tx, simulate, lifecycleMessage, next)
	}
	if !found {
		return continueWithLifecycleAuthorization(ctx, tx, simulate, lifecycleMessage, next)
	}

	provider, ok := tx.(protoTxProvider)
	if !ok || provider.GetProtoTx() == nil {
		return ctx, errorsmod.Wrap(types.ErrInvalidExtension, "protobuf transaction is required")
	}
	protoTx := provider.GetProtoTx()
	if len(protoTx.AuthInfo.GetSignerInfos()) != len(signers) {
		return ctx, errorsmod.Wrap(types.ErrInvalidExtension, "AuthInfo signer length mismatch")
	}
	canonicalTx, err := types.NewCanonicalPQCTransaction(protoTx)
	if err != nil {
		return ctx, err
	}

	for _, prepared := range preparedVerifications {
		entry := prepared.entry
		signDoc := types.NewPQCSignDocV1FromCanonical(
			canonicalTx,
			params.NetworkId,
			ctx.ChainID(),
			prepared.accountNumber,
			signatures[entry.SignerIndex].Sequence,
			entry.SignerIndex,
			entry.Signer,
			entry.KeyId,
			entry.Algorithm,
			entry.PolicyVersion,
		)
		signBytes, err := types.MarshalPQCSignDocV1(signDoc)
		if err != nil {
			return ctx, err
		}
		algorithm, err := types.CryptoAlgorithm(entry.Algorithm)
		if err != nil {
			return ctx, err
		}
		ctx.GasMeter().ConsumeGas(
			prepared.verificationGas,
			"pqcauth transaction signature verification",
		)
		// CometBFT rechecks the same bytes already admitted by CheckTx(New).
		// Keep the state bindings above and SDK sequence checks, but do not
		// repeat immutable cryptographic work. FinalizeBlock never takes this
		// path and always verifies, including for a malicious proposal.
		if ctx.IsReCheckTx() {
			continue
		}
		start := time.Now()
		verifyErr := pqccrypto.Verify(
			algorithm,
			prepared.key.PublicKey,
			signBytes,
			[]byte(types.TxSignatureContext),
			entry.Signature,
		)
		types.RecordVerification(start, types.VerificationKindTransaction, verifyErr)
		if verifyErr != nil {
			return ctx, errorsmod.Wrapf(
				types.ErrUnauthorized,
				"invalid PQC signature at signer index %d",
				entry.SignerIndex,
			)
		}
	}
	return continueWithLifecycleAuthorization(ctx, tx, simulate, lifecycleMessage, next)
}

func continueWithLifecycleAuthorization(
	ctx sdk.Context,
	tx sdk.Tx,
	simulate bool,
	lifecycleMessage sdk.Msg,
	next sdk.AnteHandler,
) (sdk.Context, error) {
	if lifecycleMessage != nil {
		var err error
		ctx, err = execution.AuthorizeLifecycleMessage(ctx, lifecycleMessage)
		if err != nil {
			return ctx, err
		}
	}
	return next(ctx, tx, simulate)
}

func pqcRequiredForClassicAccount(
	mode types.EnforcementMode,
	policy types.AccountPolicy,
	registered bool,
) bool {
	if registered && policy.SelfEnforced {
		return true
	}
	switch mode {
	case types.EnforcementMode_ENFORCEMENT_MODE_OPTIONAL:
		return false
	case types.EnforcementMode_ENFORCEMENT_MODE_REQUIRED_FOR_REGISTERED:
		return registered
	case types.EnforcementMode_ENFORCEMENT_MODE_REQUIRED:
		return true
	default:
		return true
	}
}

func lifecycleRequiresActivePQC(tx sdk.Tx, signer sdk.AccAddress) bool {
	if len(tx.GetMsgs()) != 1 {
		return false
	}
	switch message := tx.GetMsgs()[0].(type) {
	case *types.MsgRotateKey:
		return message.Owner == signer.String()
	case *types.MsgRotateRecoveryKey:
		return message.Owner == signer.String()
	case *types.MsgSetProtection:
		return message.Owner == signer.String()
	case *types.MsgRevokeKey:
		return message.Owner == signer.String()
	case *types.MsgCancelRecovery:
		return message.Owner == signer.String()
	default:
		return false
	}
}

func (d VerifyPQCDecorator) lifecycleProofSubstitutesPQC(
	ctx sdk.Context,
	tx sdk.Tx,
	signer sdk.AccAddress,
	hasActiveKey bool,
) bool {
	if len(tx.GetMsgs()) != 1 {
		return false
	}
	switch message := tx.GetMsgs()[0].(type) {
	case *types.MsgRegisterKey:
		return !hasActiveKey && message.Owner == signer.String()
	case *types.MsgRecoverKey:
		policy, found := d.keeper.GetEffectiveAccountPolicy(ctx, signer)
		return found && policy.RecoveryKeyId == message.RecoveryKeyId && message.Owner == signer.String()
	default:
		return false
	}
}

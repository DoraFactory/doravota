package cli

import (
	"encoding/base64"
	"fmt"
	"strconv"

	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/spf13/cobra"

	pqcclient "github.com/DoraFactory/doravota/x/pqcauth/client"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
)

const (
	flagPQCPrivateKey        = "pqc-private-key-file"
	flagPQCSignBundleOutput  = "pqc-sign-bundle-output"
	flagSelfEnforce          = "self-enforce"
	flagRecoveryPublicKey    = "recovery-public-key-base64"
	flagRecoveryProof        = "recovery-proof-base64"
	flagRecoveryPrivateKey   = "recovery-private-key-file"
	flagRecoveryBundleOutput = "recovery-sign-bundle-output"
)

func GetTxCmd() *cobra.Command {
	command := &cobra.Command{
		Use:                        types.ModuleName,
		Short:                      "Manage post-quantum account authorization",
		DisableFlagParsing:         true,
		SuggestionsMinimumDistance: 2,
		RunE:                       client.ValidateCmd,
	}
	command.AddCommand(
		factorKeyCommand(),
		createKeyProofCommand(),
		prepareBundleCommand(),
		signBundleCommand(),
		broadcastBundleCommand(),
		signRecoveryBundleCommand(),
		broadcastRecoveryBundleCommand(),
		registerKeyCommand(),
		rotateKeyCommand(),
		rotateRecoveryKeyCommand(),
		setProtectionCommand(),
		revokeKeyCommand(),
		recoverKeyCommand(),
		cancelRecoveryCommand(),
	)
	return command
}

func registerKeyCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "register-key [expected-key-id] [public-key-base64] [proof-base64]",
		Short: "Register distinct PQC signing and recovery keys at H+1",
		Long:  "Register distinct PQC signing and recovery keys at H+1. Requires DIRECT signing and a backend supporting protected PQC transactions; the current SDK Ledger backend is unsupported.\n\nPQCAuth protects your directly signed transactions and key management. Existing Authz and Feegrant authorizations remain valid; review and revoke unwanted delegations separately.",
		Args:  cobra.ExactArgs(3),
		RunE: func(command *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientTxContext(command)
			if err != nil {
				return err
			}
			if err := checkRegistrationBackend(command, clientCtx); err != nil {
				return err
			}
			keyID, publicKey, proof, err := parseKeyMaterial(args)
			if err != nil {
				return err
			}
			selfEnforce, _ := command.Flags().GetBool(flagSelfEnforce)
			recoveryPublicKeyEncoded, _ := command.Flags().GetString(flagRecoveryPublicKey)
			recoveryProofEncoded, _ := command.Flags().GetString(flagRecoveryProof)
			if recoveryPublicKeyEncoded == "" || recoveryProofEncoded == "" {
				return fmt.Errorf("recovery public key and proof are required")
			}
			recoveryPublicKey, err := decodeBase64("recovery public key", recoveryPublicKeyEncoded)
			if err != nil {
				return err
			}
			recoveryProof, err := decodeBase64("recovery proof", recoveryProofEncoded)
			if err != nil {
				return err
			}
			signAlg, err := algorithmFlag(command, "signing-algorithm")
			if err != nil {
				return err
			}
			recoveryAlg, err := algorithmFlag(command, "recovery-algorithm")
			if err != nil {
				return err
			}
			if err := checkRegistrationFingerprints(command, publicKey, recoveryPublicKey); err != nil {
				return err
			}
			if err := checkNewFactors(command, clientCtx,
				newFactorKey{"signing", signAlg, publicKey},
				newFactorKey{"recovery", recoveryAlg, recoveryPublicKey},
			); err != nil {
				return err
			}
			warnDelegationBoundary(command, clientCtx.GetFromAddress().String())
			message := &types.MsgRegisterKey{
				Owner:                clientCtx.GetFromAddress().String(),
				ExpectedSigningKeyId: keyID,
				SigningAlgorithm:     signAlg,
				SigningPublicKey:     publicKey,
				SigningKeyProof:      proof,
				SelfEnforce:          selfEnforce,
				RecoveryAlgorithm:    recoveryAlg,
				RecoveryPublicKey:    recoveryPublicKey,
				RecoveryKeyProof:     recoveryProof,
			}
			if err := message.ValidateBasic(); err != nil {
				return err
			}
			if !clientCtx.GenerateOnly && !clientCtx.Offline && (signAlg == types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S || recoveryAlg == types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S) {
				response, err := types.NewQueryClient(clientCtx).Params(command.Context(), &types.QueryParamsRequest{})
				if err != nil {
					return err
				}
				if !response.Params.IsAlgorithmAllowed(signAlg) || !response.Params.IsAlgorithmAllowed(recoveryAlg) {
					return fmt.Errorf("SLH-DSA-SHA2-128s is not enabled on this chain")
				}
			}
			return generateOrBroadcastRegistration(command, clientCtx, message)
		},
	}
	addAlgorithmFlag(command, "signing-algorithm")
	addAlgorithmFlag(command, "recovery-algorithm")
	command.Flags().String("expect-signing-key-sha256", "", "expected signing public key SHA-256 from a trusted device")
	command.Flags().String("expect-recovery-key-sha256", "", "expected recovery public key SHA-256 from a trusted device")
	command.Flags().Bool(flagSelfEnforce, true, "require PQC authorization after activation")
	command.Flags().String(flagRecoveryPublicKey, "", "required PQC recovery public key in base64")
	command.Flags().String(flagRecoveryProof, "", "required recovery key proof in base64; binds expected-key-id+1")
	flags.AddTxFlagsToCmd(command)
	addFactorIndependenceFlag(command)
	return command
}

func checkRegistrationFingerprints(cmd *cobra.Command, signingKey, recoveryKey []byte) error {
	for _, target := range []struct {
		role string
		key  []byte
	}{{"signing", signingKey}, {"recovery", recoveryKey}} {
		fingerprint := pqcclient.PublicKeySHA256(target.key)
		if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "%s public key SHA-256: %s\n", target.role, fingerprint); err != nil {
			return err
		}
		flag := "expect-" + target.role + "-key-sha256"
		if cmd.Flags().Changed(flag) {
			expected, err := cmd.Flags().GetString(flag)
			if err != nil {
				return err
			}
			algorithm, err := algorithmFlag(cmd, target.role+"-algorithm")
			if err != nil {
				return err
			}
			if err := pqcclient.ValidateExpectedPublicKey(algorithm, fingerprint, expected); err != nil {
				return fmt.Errorf("--%s: %w", flag, err)
			}
		}
	}
	return nil
}

func rotateKeyCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "rotate-key [expected-new-key-id] [new-public-key-base64] [new-proof-base64]",
		Short: "Rotate the active PQC signing key at H+1",
		Long:  "Authorize replacement with the current signing key and the owner account key. The new signing key becomes active in the block after inclusion. Use fresh key material: a new key ID does not make a previously used, revoked or compromised public key safe again. Historical public-key reuse is not prohibited by consensus.",
		Args:  cobra.ExactArgs(3),
		RunE: func(command *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientTxContext(command)
			if err != nil {
				return err
			}
			keyID, publicKey, proof, err := parseKeyMaterial(args)
			if err != nil {
				return err
			}
			newAlg, err := algorithmFlag(command, "new-algorithm")
			if err != nil {
				return err
			}
			if err := checkNewFactors(command, clientCtx, newFactorKey{"signing", newAlg, publicKey}); err != nil {
				return err
			}
			privateKeyPath, _ := command.Flags().GetString(flagPQCPrivateKey)
			return generateOrBroadcastProtectedTx(
				command,
				clientCtx,
				privateKeyPath,
				&types.MsgRotateKey{
					Owner:            clientCtx.GetFromAddress().String(),
					ExpectedNewKeyId: keyID,
					NewAlgorithm:     newAlg,
					NewPublicKey:     publicKey,
					NewKeyProof:      proof,
				},
			)
		},
	}
	addProtectedTxFlags(command)
	addAlgorithmFlag(command, "new-algorithm")
	addFactorIndependenceFlag(command)
	return command
}

func rotateRecoveryKeyCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "rotate-recovery-key [expected-new-key-id] [new-public-key-base64] [new-proof-base64]",
		Short: "Rotate the offline PQC recovery key at H+1",
		Long:  "Rotate the offline PQC recovery key at H+1. Use fresh key material: a new key ID does not make a previously used, revoked or compromised public key safe again. Historical public-key reuse is not prohibited by consensus.",
		Args:  cobra.ExactArgs(3),
		RunE: func(command *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientTxContext(command)
			if err != nil {
				return err
			}
			keyID, publicKey, proof, err := parseKeyMaterial(args)
			if err != nil {
				return err
			}
			newAlg, err := algorithmFlag(command, "new-algorithm")
			if err != nil {
				return err
			}
			if err := checkNewFactors(command, clientCtx, newFactorKey{"recovery", newAlg, publicKey}); err != nil {
				return err
			}
			privateKeyPath, _ := command.Flags().GetString(flagPQCPrivateKey)
			return generateOrBroadcastProtectedTx(
				command,
				clientCtx,
				privateKeyPath,
				&types.MsgRotateRecoveryKey{
					Owner:            clientCtx.GetFromAddress().String(),
					ExpectedNewKeyId: keyID,
					NewAlgorithm:     newAlg,
					NewPublicKey:     publicKey,
					NewKeyProof:      proof,
				},
			)
		},
	}
	addProtectedTxFlags(command)
	addAlgorithmFlag(command, "new-algorithm")
	addFactorIndependenceFlag(command)
	return command
}

func setProtectionCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "set-protection [true|false]",
		Short: "Schedule per-account PQC enforcement at H+1",
		Long:  "Schedule per-account PQC enforcement at H+1. Enabling protection does not revoke Authz or Feegrant delegations; grantees can still act within their grants without your PQC signature.",
		Args:  cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			enabled, err := strconv.ParseBool(args[0])
			if err != nil {
				return fmt.Errorf("enabled must be true or false")
			}
			clientCtx, err := client.GetClientTxContext(command)
			if err != nil {
				return err
			}
			privateKeyPath, _ := command.Flags().GetString(flagPQCPrivateKey)
			if enabled {
				warnDelegationBoundary(command, clientCtx.GetFromAddress().String())
			}
			return generateOrBroadcastProtectedTx(
				command,
				clientCtx,
				privateKeyPath,
				&types.MsgSetProtection{
					Owner:   clientCtx.GetFromAddress().String(),
					Enabled: enabled,
				},
			)
		},
	}
	addProtectedTxFlags(command)
	return command
}

func revokeKeyCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "revoke-key [key-id]",
		Short: "Revoke a historical, non-active PQC key",
		Args:  cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			keyID, err := strconv.ParseUint(args[0], 10, 64)
			if err != nil || keyID == 0 {
				return fmt.Errorf("key id must be a positive integer")
			}
			clientCtx, err := client.GetClientTxContext(command)
			if err != nil {
				return err
			}
			privateKeyPath, _ := command.Flags().GetString(flagPQCPrivateKey)
			return generateOrBroadcastProtectedTx(
				command,
				clientCtx,
				privateKeyPath,
				&types.MsgRevokeKey{Owner: clientCtx.GetFromAddress().String(), KeyId: keyID},
			)
		},
	}
	addProtectedTxFlags(command)
	return command
}

func recoverKeyCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "recover-key [recovery-key-id] [expected-new-key-id] [new-public-key-base64] [new-proof-base64]",
		Short: "Schedule a replacement signing key using the recovery key",
		Long:  "Generate a new PQC signing key and create its recover-signing proof first. Use the registered recovery key and the owner account key to authorize the replacement. The new key becomes active after the on-chain recovery delay. Recovery does not revoke Authz or Feegrant delegations; review and revoke unwanted grants separately.",
		Args:  cobra.ExactArgs(4),
		RunE: func(command *cobra.Command, args []string) error {
			recoveryKeyID, err := strconv.ParseUint(args[0], 10, 64)
			if err != nil || recoveryKeyID == 0 {
				return fmt.Errorf("recovery key id must be a positive integer")
			}
			newKeyID, publicKey, proof, err := parseKeyMaterial(args[1:])
			if err != nil {
				return err
			}
			clientCtx, err := client.GetClientTxContext(command)
			if err != nil {
				return err
			}
			newAlg, err := algorithmFlag(command, "new-algorithm")
			if err != nil {
				return err
			}
			if err := checkNewFactors(command, clientCtx, newFactorKey{"signing", newAlg, publicKey}); err != nil {
				return err
			}
			warnDelegationBoundary(command, clientCtx.GetFromAddress().String())
			privateKeyPath, _ := command.Flags().GetString(flagRecoveryPrivateKey)
			return generateOrBroadcastRecoveryTx(
				command,
				clientCtx,
				privateKeyPath,
				&types.MsgRecoverKey{
					Owner:                   clientCtx.GetFromAddress().String(),
					RecoveryKeyId:           recoveryKeyID,
					ExpectedNewSigningKeyId: newKeyID,
					NewSigningAlgorithm:     newAlg,
					NewSigningPublicKey:     publicKey,
					NewSigningKeyProof:      proof,
				},
			)
		},
	}
	addEncryptedKeyFlag(command)
	command.Flags().String(flagRecoveryKey, "", "Recovery keyring name or, with --encrypted-key-file, the encrypted factor file")
	command.Flags().String(
		flagRecoveryPrivateKey,
		"",
		"legacy raw recovery key file (mode 0600); prefer --recovery-key",
	)
	command.Flags().String(
		flagRecoveryBundleOutput,
		"",
		"write a transaction-bound recovery sign bundle for offline signing",
	)
	flags.AddTxFlagsToCmd(command)
	addAlgorithmFlag(command, "new-algorithm")
	addFactorIndependenceFlag(command)
	return command
}

func cancelRecoveryCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "cancel-recovery [pending-signing-key-id] [pending-policy-version]",
		Short: "Cancel a delayed recovery with the current PQC signing key",
		Args:  cobra.ExactArgs(2),
		RunE: func(command *cobra.Command, args []string) error {
			pendingKeyID, err := strconv.ParseUint(args[0], 10, 64)
			if err != nil || pendingKeyID == 0 {
				return fmt.Errorf("pending signing key id must be a positive integer")
			}
			pendingPolicyVersion, err := strconv.ParseUint(args[1], 10, 64)
			if err != nil || pendingPolicyVersion == 0 {
				return fmt.Errorf("pending policy version must be a positive integer")
			}
			clientCtx, err := client.GetClientTxContext(command)
			if err != nil {
				return err
			}
			privateKeyPath, _ := command.Flags().GetString(flagPQCPrivateKey)
			return generateOrBroadcastProtectedTx(
				command,
				clientCtx,
				privateKeyPath,
				&types.MsgCancelRecovery{
					Owner:                        clientCtx.GetFromAddress().String(),
					ExpectedPendingSigningKeyId:  pendingKeyID,
					ExpectedPendingPolicyVersion: pendingPolicyVersion,
				},
			)
		},
	}
	addProtectedTxFlags(command)
	return command
}

func addProtectedTxFlags(command *cobra.Command) {
	addEncryptedKeyFlag(command)
	command.Flags().String(flagPQCKey, "", "Signing keyring name or, with --encrypted-key-file, the encrypted factor file")
	command.Flags().String(flagPQCPrivateKey, "", "Legacy recovery only: raw ML-DSA private-key file; prefer --pqc-key")
	command.Flags().String(
		flagPQCSignBundleOutput,
		"",
		"write an unsigned PQC sign bundle for offline signing instead of signing and broadcasting",
	)
	flags.AddTxFlagsToCmd(command)
}

func parseKeyMaterial(args []string) (uint64, []byte, []byte, error) {
	keyID, err := strconv.ParseUint(args[0], 10, 64)
	if err != nil || keyID == 0 {
		return 0, nil, nil, fmt.Errorf("key id must be a positive integer")
	}
	publicKey, err := decodeBase64("public key", args[1])
	if err != nil {
		return 0, nil, nil, err
	}
	proof, err := decodeBase64("proof", args[2])
	if err != nil {
		return 0, nil, nil, err
	}
	return keyID, publicKey, proof, nil
}

func decodeBase64(label, value string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("decode %s as base64: %w", label, err)
	}
	return decoded, nil
}

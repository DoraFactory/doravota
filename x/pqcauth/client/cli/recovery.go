package cli

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/cosmos/cosmos-sdk/client/input"
	sdktx "github.com/cosmos/cosmos-sdk/client/tx"
	"github.com/spf13/cobra"

	pqcauthclient "github.com/DoraFactory/doravota/x/pqcauth/client"
	pqccrypto "github.com/DoraFactory/doravota/x/pqcauth/crypto"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
)

const flagExpectNewSigningKey = "expect-new-signing-key"
const flagExpectNewSigningKeySHA256 = "expect-new-signing-key-sha256"

type recoveryBundleCommandResult struct {
	Status                  string `json:"status"`
	File                    string `json:"file"`
	ChainID                 string `json:"chain_id"`
	NetworkID               string `json:"network_id_base64"`
	Owner                   string `json:"owner"`
	AccountNumber           uint64 `json:"account_number"`
	Sequence                uint64 `json:"sequence"`
	RecoveryKeyID           uint64 `json:"recovery_key_id"`
	ProposedSigningKeyID    uint64 `json:"proposed_signing_key_id"`
	RecoveryAlgorithm       string `json:"recovery_algorithm"`
	ProposedAlgorithm       string `json:"proposed_algorithm"`
	ProposedPublicKeySHA256 string `json:"proposed_public_key_sha256"`
	PolicyVersion           uint64 `json:"policy_version"`
	RecoveryDelayBlocks     uint64 `json:"recovery_delay_blocks"`
	TxSHA256                string `json:"tx_sha256"`
	SignDocSHA256           string `json:"sign_doc_sha256"`
	Signed                  bool   `json:"signed"`
}

func generateOrBroadcastRecoveryTx(
	command *cobra.Command,
	clientCtx client.Context,
	privateKeyPath string,
	message *types.MsgRecoverKey,
) error {
	ctx, flagSet := command.Context(), command.Flags()
	keyName, _ := flagSet.GetString(flagRecoveryKey)
	if err := validateEncryptedSource(command, keyName, privateKeyPath); err != nil {
		return err
	}
	if keyName != "" && privateKeyPath != "" {
		return errors.New("keyring and legacy file options are mutually exclusive")
	}
	signingSource := privateKeyPath
	if keyName != "" {
		signingSource = keyName
	}
	bundleOutput, _ := flagSet.GetString(flagRecoveryBundleOutput)
	if clientCtx.GenerateOnly {
		return errors.New(
			"use --recovery-sign-bundle-output to prepare a transaction-bound recovery authorization",
		)
	}
	if err := validateRecoverySigningOptions(
		clientCtx.Simulate,
		signingSource,
		bundleOutput,
	); err != nil {
		return err
	}
	if clientCtx.Offline {
		return errors.New("transaction preparation requires online chain state; use sign-recovery-bundle on the offline signing device")
	}
	txf, queryCtx, err := prepareOnlineFactory(command, clientCtx)
	if err != nil {
		return err
	}
	if message.ExpectedRecoveryDelayBlocks == 0 {
		response, err := types.NewQueryClient(clientCtx).Params(
			queryCtx,
			&types.QueryParamsRequest{},
		)
		if err != nil {
			return fmt.Errorf("query PQC recovery delay: %w", err)
		}
		message.ExpectedRecoveryDelayBlocks = response.Params.EffectiveRecoveryDelayBlocks()
	}
	key, err := types.NewQueryClient(clientCtx).Key(queryCtx, &types.QueryKeyRequest{Owner: message.Owner, KeyId: message.RecoveryKeyId})
	if err != nil {
		return fmt.Errorf("query registered recovery key: %w", err)
	}
	algorithm, err := types.CryptoAlgorithm(key.Key.Algorithm)
	if err != nil {
		return err
	}
	_, signatureSize, err := pqccrypto.Sizes(algorithm)
	if err != nil {
		return err
	}
	message.RecoverySignature = make([]byte, signatureSize)
	if err := message.ValidateBasic(); err != nil {
		return err
	}

	if txf.SimulateAndExecute() || clientCtx.Simulate {
		_, adjusted, err := sdktx.CalculateGas(snapshotQueries{clientCtx, queryCtx}, txf, message)
		if err != nil {
			return err
		}
		txf = txf.WithGas(adjusted)
		_, _ = fmt.Fprintf(command.ErrOrStderr(), "gas estimate: %d\n", adjusted)
	}
	if clientCtx.Simulate {
		return nil
	}

	builder, err := txf.BuildUnsignedTx(message)
	if err != nil {
		return err
	}
	bundle, summary, err := pqcauthclient.PrepareRecoverySignBundle(
		queryCtx,
		clientCtx,
		txf,
		builder,
	)
	if err != nil {
		return err
	}
	if bundleOutput != "" {
		encoded, err := pqcauthclient.MarshalRecoverySignBundle(
			clientCtx.TxConfig,
			bundle,
			false,
		)
		if err != nil {
			return err
		}
		if err := writeNewFileAtomic(bundleOutput, encoded, 0o600); err != nil {
			return err
		}
		output := clientCtx.Output
		if output == nil {
			output = command.OutOrStdout()
		}
		return printRecoveryBundleResult(output, "prepared", bundleOutput, summary)
	}

	signer, cleanup, err := commandSigner(command, clientCtx, keyName, privateKeyPath)
	if err != nil {
		return err
	}
	defer cleanup()
	signedBundle, _, err := pqcauthclient.SignRecoverySignBundle(
		ctx,
		clientCtx.TxConfig,
		bundle,
		signer,
	)
	if err != nil {
		return err
	}
	builder, _, err = pqcauthclient.AttachRecoverySignBundle(
		queryCtx,
		clientCtx,
		txf,
		signedBundle,
	)
	if err != nil {
		return err
	}
	if !clientCtx.SkipConfirm {
		txBytes, err := clientCtx.TxConfig.TxJSONEncoder()(builder.GetTx())
		if err != nil {
			return err
		}
		if err := clientCtx.PrintRaw(json.RawMessage(txBytes)); err != nil {
			_, _ = fmt.Fprintln(command.ErrOrStderr(), string(txBytes))
		}
		ok, err := input.GetConfirmation(
			"confirm transaction-bound recovery before classical signing and broadcast",
			commandReader(command),
			command.ErrOrStderr(),
		)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("recovery transaction broadcast cancelled")
		}
	}
	if err := sdktx.Sign(ctx, txf, clientCtx.GetFromName(), builder, true); err != nil {
		return err
	}
	txBytes, err := clientCtx.TxConfig.TxEncoder()(builder.GetTx())
	if err != nil {
		return err
	}
	response, err := clientCtx.BroadcastTx(txBytes)
	if err != nil {
		return err
	}
	return printBroadcastResponse(clientCtx, response)
}

func signRecoveryBundleCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "sign-recovery-bundle [prepared-bundle] [recovery-key-name] [signed-bundle-output]",
		Short: "Validate and sign a transaction-bound recovery bundle offline",
		Args:  cobra.ExactArgs(3),
		RunE: func(command *cobra.Command, args []string) error {
			clientCtx := client.GetClientContextFromCmd(command)
			encoded, err := readRegularFile(
				args[0],
				pqcauthclient.MaxRecoverySignBundleBytes,
				"recovery sign bundle",
			)
			if err != nil {
				return err
			}
			bundle, summary, err := pqcauthclient.UnmarshalRecoverySignBundle(
				clientCtx.TxConfig,
				encoded,
				false,
			)
			if err != nil {
				return err
			}
			expected, err := expectedRecoverySigningTarget(command)
			if err != nil {
				return err
			}
			if err := pqcauthclient.ValidateRecoverySigningTarget(summary, expected); err != nil {
				return err
			}
			skipConfirm, _ := command.Flags().GetBool(flags.FlagSkipConfirmation)
			if !skipConfirm {
				decodedTx, err := clientCtx.TxConfig.TxDecoder()(bundle.UnsignedTx)
				if err != nil {
					return fmt.Errorf("decode recovery transaction for review: %w", err)
				}
				transactionJSON, err := clientCtx.TxConfig.TxJSONEncoder()(decodedTx)
				if err != nil {
					return fmt.Errorf("encode recovery transaction for review: %w", err)
				}
				printRecoveryBundleReview(command.ErrOrStderr(), summary, transactionJSON)
				ok, err := input.GetConfirmation(
					"confirm recovery target key fingerprint and transaction before offline PQC signing",
					commandReader(command),
					command.ErrOrStderr(),
				)
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("offline recovery signing cancelled")
				}
			}
			signer, cleanup, err := offlineSigner(command, args[1])
			if err != nil {
				return err
			}
			defer cleanup()
			signed, signedSummary, err := pqcauthclient.SignRecoverySignBundleForTarget(
				command.Context(),
				clientCtx.TxConfig,
				bundle,
				signer,
				expected,
			)
			if err != nil {
				return err
			}
			signedBytes, err := pqcauthclient.MarshalRecoverySignBundle(
				clientCtx.TxConfig,
				signed,
				true,
			)
			if err != nil {
				return err
			}
			if err := writeNewFileAtomic(args[2], signedBytes, 0o600); err != nil {
				return err
			}
			return printRecoveryBundleResult(
				command.OutOrStdout(),
				"signed",
				args[2],
				signedSummary,
			)
		},
	}
	command.Flags().BoolP(
		flags.FlagSkipConfirmation,
		"y",
		false,
		"skip interactive confirmation (trusted target key check is still required)",
	)
	command.Flags().String(flagExpectNewSigningKey, "", "Trusted local ML-DSA keyring record for the NEW signing key (public key only; choose this or --"+flagExpectNewSigningKeySHA256+")")
	command.Flags().String(flagExpectNewSigningKeySHA256, "", "Full SHA-256 hex fingerprint of the NEW signing public key from a trusted device, not from the incoming bundle")
	addOfflineKeyFlags(command)
	return command
}

func expectedRecoverySigningTarget(command *cobra.Command) (string, error) {
	return expectedPublicKeyTarget(command, flagExpectNewSigningKey, flagExpectNewSigningKeySHA256)
}

func expectedPublicKeyTarget(command *cobra.Command, keyFlag, fingerprintFlag string) (string, error) {
	name, _ := command.Flags().GetString(keyFlag)
	fingerprint, _ := command.Flags().GetString(fingerprintFlag)
	if (name == "") == (fingerprint == "") {
		return "", fmt.Errorf("provide exactly one of --%s or --%s from a trusted source", keyFlag, fingerprintFlag)
	}
	if name == "" {
		return fingerprint, nil
	}
	ctx, err := client.GetClientQueryContext(command)
	if err != nil {
		return "", err
	}
	// NewKeyringSigner checks the algorithm and reads only the public record.
	// Do not call Sign or export the target key's private material.
	target, err := pqcauthclient.NewKeyringSigner(ctx.Keyring, name)
	if err != nil {
		return "", fmt.Errorf("load expected new public key: %w", err)
	}
	publicKey, err := target.PublicKey(command.Context())
	if err != nil {
		return "", err
	}
	return pqcauthclient.PublicKeySHA256(publicKey), nil
}

func broadcastRecoveryBundleCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "broadcast-recovery-bundle [signed-bundle]",
		Short: "Revalidate, attach, classically sign, and broadcast a recovery bundle",
		Args:  cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientTxContext(command)
			if err != nil {
				return err
			}
			if clientCtx.Offline || clientCtx.GenerateOnly || clientCtx.Simulate {
				return errors.New(
					"broadcast-recovery-bundle requires an online, non-simulation client",
				)
			}
			if err := rejectBundledTxMutationFlags(command.Flags()); err != nil {
				return err
			}
			encoded, err := readRegularFile(
				args[0],
				pqcauthclient.MaxRecoverySignBundleBytes,
				"recovery sign bundle",
			)
			if err != nil {
				return err
			}
			bundle, _, err := pqcauthclient.UnmarshalRecoverySignBundle(
				clientCtx.TxConfig,
				encoded,
				true,
			)
			if err != nil {
				return err
			}
			txf, queryCtx, err := prepareOnlineFactory(command, clientCtx)
			if err != nil {
				return err
			}
			builder, _, err := pqcauthclient.AttachRecoverySignBundle(
				queryCtx,
				clientCtx,
				txf,
				bundle,
			)
			if err != nil {
				return err
			}
			if !clientCtx.SkipConfirm {
				txBytes, err := clientCtx.TxConfig.TxJSONEncoder()(builder.GetTx())
				if err != nil {
					return err
				}
				if err := clientCtx.PrintRaw(json.RawMessage(txBytes)); err != nil {
					_, _ = fmt.Fprintln(command.ErrOrStderr(), string(txBytes))
				}
				ok, err := input.GetConfirmation(
					"confirm revalidated recovery transaction before classical signing and broadcast",
					commandReader(command),
					command.ErrOrStderr(),
				)
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("recovery transaction broadcast cancelled")
				}
			}
			if err := sdktx.Sign(command.Context(), txf, clientCtx.GetFromName(), builder, true); err != nil {
				return err
			}
			txBytes, err := clientCtx.TxConfig.TxEncoder()(builder.GetTx())
			if err != nil {
				return err
			}
			response, err := clientCtx.BroadcastTx(txBytes)
			if err != nil {
				return err
			}
			return printBroadcastResponse(clientCtx, response)
		},
	}
	flags.AddTxFlagsToCmd(command)
	return command
}

func validateRecoverySigningOptions(
	simulate bool,
	privateKeyPath string,
	bundleOutput string,
) error {
	if privateKeyPath == "" && bundleOutput == "" && !simulate {
		return fmt.Errorf(
			"either --%s, a legacy --%s, or --%s is required",
			flagRecoveryKey,
			flagRecoveryPrivateKey,
			flagRecoveryBundleOutput,
		)
	}
	if privateKeyPath != "" && bundleOutput != "" {
		return fmt.Errorf(
			"a signing key (--%s or --%s) and --%s are mutually exclusive",
			flagRecoveryKey,
			flagRecoveryPrivateKey,
			flagRecoveryBundleOutput,
		)
	}
	return nil
}

func printRecoveryBundleReview(
	writer interface{ Write([]byte) (int, error) },
	summary pqcauthclient.RecoverySignBundleSummary,
	transactionJSON []byte,
) {
	_, _ = fmt.Fprintf(
		writer,
		"chain_id: %s\nnetwork_id_base64: %s\nowner: %s\naccount_number: %d\nsequence: %d\nrecovery_key_id: %d\nrecovery_algorithm: %s\nproposed_signing_key_id: %d\nproposed_algorithm: %s\nproposed_public_key_sha256: %s\npolicy_version: %d\nrecovery_delay_blocks: %d\ntx_sha256: %s\nsign_doc_sha256: %s\ntransaction_json:\n%s\n",
		summary.ChainID,
		base64.StdEncoding.EncodeToString(summary.NetworkID),
		summary.Owner,
		summary.AccountNumber,
		summary.Sequence,
		summary.RecoveryKeyID,
		algorithmName(summary.RecoveryAlgorithm),
		summary.ProposedSigningKeyID,
		summary.ProposedAlgorithm.String(),
		summary.ProposedPublicKeySHA256,
		summary.PolicyVersion,
		summary.RecoveryDelayBlocks,
		hex.EncodeToString(summary.TxSHA256),
		hex.EncodeToString(summary.SignDocSHA256),
		transactionJSON,
	)
}

func printRecoveryBundleResult(
	writer interface{ Write([]byte) (int, error) },
	status string,
	path string,
	summary pqcauthclient.RecoverySignBundleSummary,
) error {
	return json.NewEncoder(writer).Encode(recoveryBundleCommandResult{
		Status:                  status,
		File:                    path,
		ChainID:                 summary.ChainID,
		NetworkID:               base64.StdEncoding.EncodeToString(summary.NetworkID),
		Owner:                   summary.Owner,
		AccountNumber:           summary.AccountNumber,
		Sequence:                summary.Sequence,
		RecoveryKeyID:           summary.RecoveryKeyID,
		ProposedSigningKeyID:    summary.ProposedSigningKeyID,
		RecoveryAlgorithm:       summary.RecoveryAlgorithm.String(),
		ProposedAlgorithm:       summary.ProposedAlgorithm.String(),
		ProposedPublicKeySHA256: summary.ProposedPublicKeySHA256,
		PolicyVersion:           summary.PolicyVersion,
		RecoveryDelayBlocks:     summary.RecoveryDelayBlocks,
		TxSHA256:                hex.EncodeToString(summary.TxSHA256),
		SignDocSHA256:           hex.EncodeToString(summary.SignDocSHA256),
		Signed:                  summary.Signed,
	})
}

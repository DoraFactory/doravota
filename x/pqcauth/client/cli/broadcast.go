package cli

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/input"
	sdktx "github.com/cosmos/cosmos-sdk/client/tx"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/spf13/cobra"

	pqcauthclient "github.com/DoraFactory/doravota/x/pqcauth/client"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
)

func generateOrBroadcastProtectedTx(
	command *cobra.Command,
	clientCtx client.Context,
	privateKeyPath string,
	messages ...sdk.Msg,
) error {
	flagSet := command.Flags()
	keyName, _ := flagSet.GetString(flagPQCKey)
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
	bundleOutput, _ := flagSet.GetString(flagPQCSignBundleOutput)
	if err := validateProtectedSigningOptions(
		clientCtx.Simulate,
		signingSource,
		bundleOutput,
	); err != nil {
		return err
	}
	if clientCtx.GenerateOnly {
		return errors.New("use --pqc-sign-bundle-output to prepare a protected transaction for offline signing")
	}
	if clientCtx.Offline {
		return errors.New("transaction preparation requires online chain state; use sign-bundle on the offline signing device")
	}
	for _, message := range messages {
		if validator, ok := message.(sdk.HasValidateBasic); ok {
			if err := validator.ValidateBasic(); err != nil {
				return err
			}
		}
	}
	txf, queryCtx, err := prepareOnlineFactory(command, clientCtx)
	if err != nil {
		return err
	}
	if txf.SimulateAndExecute() || clientCtx.Simulate {
		simulationExtension, err := pqcauthclient.BuildPQCAuthSimulationExtension(
			queryCtx,
			clientCtx,
			messages...,
		)
		if err != nil {
			return err
		}
		simulationFactory := txf.WithExtensionOptions(simulationExtension)
		_, adjusted, err := sdktx.CalculateGas(
			snapshotQueries{clientCtx, queryCtx},
			simulationFactory,
			messages...,
		)
		if err != nil {
			return err
		}
		txf = txf.WithGas(adjusted)
		_, _ = fmt.Fprintf(command.ErrOrStderr(), "gas estimate: %d\n", adjusted)
	}
	if clientCtx.Simulate {
		return nil
	}

	builder, err := txf.BuildUnsignedTx(messages...)
	if err != nil {
		return err
	}
	if bundleOutput != "" {
		bundle, summary, err := pqcauthclient.PreparePQCSignBundle(
			queryCtx,
			clientCtx,
			txf,
			builder,
		)
		if err != nil {
			return err
		}
		encoded, err := pqcauthclient.MarshalPQCSignBundle(clientCtx.TxConfig, bundle, false)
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
		return printBundleResult(output, "prepared", bundleOutput, summary)
	}
	signer, cleanup, err := commandSigner(command, clientCtx, keyName, privateKeyPath)
	if err != nil {
		return err
	}
	defer cleanup()
	if err := pqcauthclient.AttachPQCAuthWithSigner(
		queryCtx,
		clientCtx,
		txf,
		builder,
		signer,
	); err != nil {
		return err
	}

	return confirmSignAndBroadcast(command, clientCtx, txf, builder, "protected transaction")
}

func generateOrBroadcastRegistration(command *cobra.Command, clientCtx client.Context, msg *types.MsgRegisterKey) error {
	txf, err := sdktx.NewFactoryCLI(clientCtx, command.Flags())
	if err != nil {
		return err
	}
	if clientCtx.GenerateOnly || clientCtx.IsAux || clientCtx.Simulate {
		return sdktx.GenerateOrBroadcastTxWithFactory(clientCtx, txf, msg)
	}
	if err := msg.ValidateBasic(); err != nil {
		return err
	}
	txf, err = txf.Prepare(clientCtx)
	if err != nil {
		return err
	}
	if txf.SimulateAndExecute() {
		if clientCtx.Offline {
			return errors.New("cannot estimate gas in offline mode")
		}
		_, gas, err := sdktx.CalculateGas(clientCtx, txf, msg)
		if err != nil {
			return err
		}
		txf = txf.WithGas(gas)
		fmt.Fprintln(command.ErrOrStderr(), sdktx.GasEstimateResponse{GasEstimate: gas})
	}
	builder, err := txf.BuildUnsignedTx(msg)
	if err != nil {
		return err
	}
	return confirmSignAndBroadcast(command, clientCtx, txf, builder, "registration")
}

func confirmSignAndBroadcast(command *cobra.Command, clientCtx client.Context, txf sdktx.Factory, builder client.TxBuilder, operation string) error {
	if !clientCtx.SkipConfirm {
		txBytes, err := clientCtx.TxConfig.TxJSONEncoder()(builder.GetTx())
		if err != nil {
			return err
		}
		if err := clientCtx.PrintRaw(json.RawMessage(txBytes)); err != nil {
			_, _ = fmt.Fprintln(command.ErrOrStderr(), string(txBytes))
		}
		ok, err := input.GetConfirmation(
			"confirm "+operation+" before classical signing and broadcast",
			commandReader(command),
			command.ErrOrStderr(),
		)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%s broadcast cancelled", operation)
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
}

func validateProtectedSigningOptions(
	simulate bool,
	privateKeyPath string,
	bundleOutput string,
) error {
	if privateKeyPath == "" && bundleOutput == "" && !simulate {
		return fmt.Errorf(
			"either --%s, a legacy --%s, or --%s is required",
			flagPQCKey,
			flagPQCPrivateKey,
			flagPQCSignBundleOutput,
		)
	}
	if privateKeyPath != "" && bundleOutput != "" {
		return fmt.Errorf(
			"a signing key (--%s or --%s) and --%s are mutually exclusive",
			flagPQCKey,
			flagPQCPrivateKey,
			flagPQCSignBundleOutput,
		)
	}
	return nil
}

// Preserve the SDK response on stdout even when CheckTx rejects the transaction.
func printBroadcastResponse(clientCtx client.Context, response *sdk.TxResponse) error {
	if response == nil {
		return errors.New("node returned an empty broadcast response")
	}
	if err := clientCtx.PrintProto(response); err != nil {
		return err
	}
	if response.Code != 0 {
		return fmt.Errorf("transaction %s rejected (codespace %s, code %d)", response.TxHash, response.Codespace, response.Code)
	}
	return nil
}

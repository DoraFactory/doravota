package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/input"
	sdktx "github.com/cosmos/cosmos-sdk/client/tx"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/spf13/cobra"

	pqcauthclient "github.com/DoraFactory/doravota/x/pqcauth/client"
)

func generateOrBroadcastProtectedTx(
	command *cobra.Command,
	clientCtx client.Context,
	privateKeyPath string,
	messages ...sdk.Msg,
) error {
	ctx, flagSet := command.Context(), command.Flags()
	keyName, _ := flagSet.GetString(flagPQCKey)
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
	signer, cleanup, err := selectedSigner(clientCtx, keyName, privateKeyPath)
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

	if !clientCtx.SkipConfirm {
		txBytes, err := clientCtx.TxConfig.TxJSONEncoder()(builder.GetTx())
		if err != nil {
			return err
		}
		if err := clientCtx.PrintRaw(json.RawMessage(txBytes)); err != nil {
			_, _ = fmt.Fprintln(command.ErrOrStderr(), string(txBytes))
		}
		ok, err := input.GetConfirmation(
			"confirm protected transaction before classical signing and broadcast",
			bufio.NewReader(command.InOrStdin()),
			command.ErrOrStderr(),
		)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("protected transaction broadcast cancelled")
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

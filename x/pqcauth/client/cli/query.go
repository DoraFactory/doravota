package cli

import (
	"encoding/json"
	"strconv"

	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/spf13/cobra"

	"github.com/DoraFactory/doravota/x/pqcauth/types"
)

func GetQueryCmd() *cobra.Command {
	command := &cobra.Command{
		Use:                        types.ModuleName,
		Short:                      "Query post-quantum account authorization",
		DisableFlagParsing:         true,
		SuggestionsMinimumDistance: 2,
		RunE:                       client.ValidateCmd,
	}
	command.AddCommand(
		queryParamsCommand(),
		protectionReadinessCommand(),
		queryAccountCommand(),
		queryKeyCommand(),
		queryKeysCommand(),
		estimateVerificationGasCommand(),
	)
	return command
}

func estimateVerificationGasCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "estimate-verification-gas",
		Short: "Estimate the deterministic pqcauth cryptographic gas component",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			signatures, err := command.Flags().GetUint64("signatures")
			if err != nil {
				return err
			}
			proofs, err := command.Flags().GetUint64("proofs")
			if err != nil {
				return err
			}
			clientCtx, err := client.GetClientQueryContext(command)
			if err != nil {
				return err
			}
			response, err := types.NewQueryClient(clientCtx).Params(
				command.Context(),
				&types.QueryParamsRequest{},
			)
			if err != nil {
				return err
			}
			estimate, err := types.EstimateVerificationGas(
				response.Params,
				signatures,
				proofs,
			)
			if err != nil {
				return err
			}
			encoded, err := json.MarshalIndent(estimate, "", "  ")
			if err != nil {
				return err
			}
			return clientCtx.PrintBytes(encoded)
		},
	}
	command.Flags().Uint64("signatures", 0, "number of pqcauth transaction signature verifications")
	command.Flags().Uint64("proofs", 0, "number of pqcauth lifecycle proof verifications")
	flags.AddQueryFlagsToCmd(command)
	return command
}

func queryParamsCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "params",
		Short: "Query active and pending pqcauth parameters",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			clientCtx, err := client.GetClientQueryContext(command)
			if err != nil {
				return err
			}
			response, err := types.NewQueryClient(clientCtx).Params(
				command.Context(),
				&types.QueryParamsRequest{},
			)
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(response)
		},
	}
	flags.AddQueryFlagsToCmd(command)
	return command
}

func queryAccountCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "account [owner]",
		Short: "Query effective PQC policy, active signing key, and next key ID",
		Args:  cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(command)
			if err != nil {
				return err
			}
			response, err := types.NewQueryClient(clientCtx).Account(
				command.Context(),
				&types.QueryAccountRequest{Owner: args[0]},
			)
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(response)
		},
	}
	flags.AddQueryFlagsToCmd(command)
	return command
}

func queryKeyCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "key [owner] [key-id]",
		Short: "Query one historical PQC key record",
		Args:  cobra.ExactArgs(2),
		RunE: func(command *cobra.Command, args []string) error {
			keyID, err := strconv.ParseUint(args[1], 10, 64)
			if err != nil || keyID == 0 {
				return types.ErrInvalidKey.Wrap("key id must be a positive integer")
			}
			clientCtx, err := client.GetClientQueryContext(command)
			if err != nil {
				return err
			}
			response, err := types.NewQueryClient(clientCtx).Key(
				command.Context(),
				&types.QueryKeyRequest{Owner: args[0], KeyId: keyID},
			)
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(response)
		},
	}
	flags.AddQueryFlagsToCmd(command)
	return command
}

func queryKeysCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "keys [owner]",
		Short: "List PQC key records for an account",
		Args:  cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(command)
			if err != nil {
				return err
			}
			pageRequest, err := client.ReadPageRequest(command.Flags())
			if err != nil {
				return err
			}
			response, err := types.NewQueryClient(clientCtx).Keys(
				command.Context(),
				&types.QueryKeysRequest{Owner: args[0], Pagination: pageRequest},
			)
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(response)
		},
	}
	flags.AddQueryFlagsToCmd(command)
	flags.AddPaginationFlagsToCmd(command, "PQC account keys")
	return command
}

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/flags"
	sdk "github.com/cosmos/cosmos-sdk/types"
	grpctypes "github.com/cosmos/cosmos-sdk/types/grpc"
	"github.com/cosmos/cosmos-sdk/types/query"
	"github.com/cosmos/cosmos-sdk/x/authz"
	"github.com/cosmos/cosmos-sdk/x/feegrant"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type outgoingGrant struct {
	Grantee string `json:"grantee"`
	TypeURL string `json:"type_url"`
}

type delegationReport struct {
	Address      string          `json:"address"`
	Height       int64           `json:"height"`
	Clear        bool            `json:"outgoing_grants_clear"`
	Authz        []outgoingGrant `json:"authz_grants"`
	Feegrant     []outgoingGrant `json:"feegrant_allowances"`
	MoreAuthz    bool            `json:"more_authz_grants"`
	MoreFeegrant bool            `json:"more_feegrant_allowances"`
}

func protectionReadinessCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "protection-readiness [address]",
		Short: "Check outgoing authz and feegrant grants at one block height",
		Long:  "Inspect delegations issued by the address before enabling PQCAuth. The JSON report covers outgoing grants only. An outstanding grant or a partial result returns a nonzero exit status.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			addr, err := sdk.AccAddressFromBech32(args[0])
			if err != nil {
				return err
			}
			limit, err := cmd.Flags().GetUint64("limit")
			if err != nil {
				return err
			}
			if limit == 0 || limit > 100 {
				return fmt.Errorf("--limit must be between 1 and 100")
			}
			c, err := client.GetClientQueryContext(cmd)
			if err != nil {
				return err
			}
			report, err := queryDelegations(cmd.Context(), addr.String(), c.Height, limit, authz.NewQueryClient(c), feegrant.NewQueryClient(c))
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			if err := enc.Encode(report); err != nil {
				return err
			}
			if !report.Clear {
				return fmt.Errorf("review outgoing grants at height %d before enabling protection", report.Height)
			}
			return nil
		},
	}
	flags.AddQueryFlagsToCmd(cmd)
	cmd.Flags().Uint64("limit", 20, "maximum entries to display per grant category (1–100)")
	return cmd
}

func atHeight(ctx context.Context, height int64) context.Context {
	md, _ := metadata.FromOutgoingContext(ctx)
	md = md.Copy()
	md.Set(grpctypes.GRPCBlockHeightHeader, strconv.FormatInt(height, 10))
	return metadata.NewOutgoingContext(ctx, md)
}

func responseHeight(md metadata.MD, requested int64) (int64, error) {
	values := md.Get(grpctypes.GRPCBlockHeightHeader)
	if len(values) != 1 {
		return 0, fmt.Errorf("missing or ambiguous query response height")
	}
	h, err := strconv.ParseInt(values[0], 10, 64)
	if err != nil || h <= 0 || (requested != 0 && requested != h) {
		return 0, fmt.Errorf("unexpected query response height %q for requested height %d", values[0], requested)
	}
	return h, nil
}

func queryDelegations(ctx context.Context, owner string, height int64, limit uint64, auth authz.QueryClient, fees feegrant.QueryClient) (delegationReport, error) {
	var report delegationReport
	var header metadata.MD
	page := &query.PageRequest{Limit: limit}
	grants, err := auth.GranterGrants(atHeight(ctx, height), &authz.QueryGranterGrantsRequest{Granter: owner, Pagination: page}, grpc.Header(&header))
	if err != nil {
		return report, fmt.Errorf("query outgoing authz grants: %w", err)
	}
	h, err := responseHeight(header, height)
	if err != nil {
		return report, err
	}
	header = nil
	allowances, err := fees.AllowancesByGranter(atHeight(ctx, h), &feegrant.QueryAllowancesByGranterRequest{Granter: owner, Pagination: page}, grpc.Header(&header))
	if err != nil {
		return report, fmt.Errorf("query outgoing feegrant allowances: %w", err)
	}
	if _, err := responseHeight(header, h); err != nil {
		return report, err
	}
	if grants == nil || allowances == nil {
		return report, fmt.Errorf("empty delegation query response")
	}
	if uint64(len(grants.Grants)) > limit || uint64(len(allowances.Allowances)) > limit {
		return report, fmt.Errorf("delegation response exceeded requested limit")
	}
	report = delegationReport{
		Address:      owner,
		Height:       h,
		Authz:        make([]outgoingGrant, 0, len(grants.Grants)),
		Feegrant:     make([]outgoingGrant, 0, len(allowances.Allowances)),
		MoreAuthz:    len(grants.Pagination.GetNextKey()) > 0,
		MoreFeegrant: len(allowances.Pagination.GetNextKey()) > 0,
	}
	for _, g := range grants.Grants {
		if g == nil || g.Granter != owner || g.Authorization == nil {
			return delegationReport{}, fmt.Errorf("invalid authz grant for requested address")
		}
		report.Authz = append(report.Authz, outgoingGrant{Grantee: g.Grantee, TypeURL: g.Authorization.TypeUrl})
	}
	for _, g := range allowances.Allowances {
		if g == nil || g.Granter != owner || g.Allowance == nil {
			return delegationReport{}, fmt.Errorf("invalid feegrant allowance for requested address")
		}
		report.Feegrant = append(report.Feegrant, outgoingGrant{Grantee: g.Grantee, TypeURL: g.Allowance.TypeUrl})
	}
	report.Clear = len(report.Authz) == 0 && len(report.Feegrant) == 0 && !report.MoreAuthz && !report.MoreFeegrant
	return report, nil
}

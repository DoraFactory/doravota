package cli

import (
	"context"
	"errors"
	"testing"

	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	grpctypes "github.com/cosmos/cosmos-sdk/types/grpc"
	"github.com/cosmos/cosmos-sdk/types/query"
	"github.com/cosmos/cosmos-sdk/x/authz"
	"github.com/cosmos/cosmos-sdk/x/feegrant"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type authzReadinessStub struct {
	authz.QueryClient
	grants *authz.QueryGranterGrantsResponse
}

func (s authzReadinessStub) GranterGrants(ctx context.Context, req *authz.QueryGranterGrantsRequest, opts ...grpc.CallOption) (*authz.QueryGranterGrantsResponse, error) {
	*opts[0].(grpc.HeaderCallOption).HeaderAddr = metadata.Pairs(grpctypes.GRPCBlockHeightHeader, "82")
	return s.grants, nil
}

type feeReadinessStub struct {
	feegrant.QueryClient
	allowances *feegrant.QueryAllowancesByGranterResponse
	height     string
	err        error
}

func (s feeReadinessStub) AllowancesByGranter(ctx context.Context, req *feegrant.QueryAllowancesByGranterRequest, opts ...grpc.CallOption) (*feegrant.QueryAllowancesByGranterResponse, error) {
	md, _ := metadata.FromOutgoingContext(ctx)
	if h := md.Get(grpctypes.GRPCBlockHeightHeader); len(h) != 1 || h[0] != "82" {
		return nil, errors.New("missing pinned height")
	}
	*opts[0].(grpc.HeaderCallOption).HeaderAddr = metadata.Pairs(grpctypes.GRPCBlockHeightHeader, s.height)
	return s.allowances, s.err
}

func TestReadinessChecksBothGrantTypesAtOneHeight(t *testing.T) {
	ctx := context.Background()
	a := authzReadinessStub{grants: &authz.QueryGranterGrantsResponse{}}
	f := feeReadinessStub{allowances: &feegrant.QueryAllowancesByGranterResponse{}, height: "82"}
	run := func() (delegationReport, error) { return queryDelegations(ctx, "owner", 0, 1, a, f) }
	r, err := run()
	require.NoError(t, err)
	require.True(t, r.Clear)
	require.EqualValues(t, 82, r.Height)
	a.grants.Grants = []*authz.GrantAuthorization{{Granter: "owner", Grantee: "grantee", Authorization: &codectypes.Any{TypeUrl: "/cosmos.authz.v1beta1.GenericAuthorization"}}}
	r, err = run()
	require.NoError(t, err)
	require.False(t, r.Clear)
	require.Equal(t, "grantee", r.Authz[0].Grantee)
	a.grants.Grants = nil
	f.allowances.Allowances = []*feegrant.Grant{{Granter: "owner", Grantee: "sponsor-recipient", Allowance: &codectypes.Any{TypeUrl: "/cosmos.feegrant.v1beta1.BasicAllowance"}}}
	r, err = run()
	require.NoError(t, err)
	require.False(t, r.Clear)
	require.Equal(t, "sponsor-recipient", r.Feegrant[0].Grantee)
	f.allowances.Allowances = nil
	f.allowances.Pagination = &query.PageResponse{NextKey: []byte("more")}
	r, err = run()
	require.NoError(t, err)
	require.False(t, r.Clear)
	require.True(t, r.MoreFeegrant)
	f.err = errors.New("unavailable")
	_, err = run()
	require.ErrorIs(t, err, f.err)
	f.err = nil
	f.height = "83"
	_, err = run()
	require.ErrorContains(t, err, "unexpected query response height")
}

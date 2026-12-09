package cli

import (
	"context"
	"fmt"

	"github.com/cosmos/cosmos-sdk/client"
	sdktx "github.com/cosmos/cosmos-sdk/client/tx"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
)

// Each online invocation takes a fresh account snapshot. Its response height
// anchors the PQC queries, including when revalidating a previously signed bundle.
func prepareOnlineFactory(cmd *cobra.Command, c client.Context) (sdktx.Factory, context.Context, error) {
	f, err := sdktx.NewFactoryCLI(c, cmd.Flags())
	if err != nil {
		return f, nil, err
	}
	if c.AccountRetriever == nil {
		return f, nil, fmt.Errorf("missing account retriever")
	}
	account, height, err := c.AccountRetriever.GetAccountWithHeight(c.WithHeight(0), c.FromAddress)
	if err != nil {
		return f, nil, fmt.Errorf("query signer account: %w", err)
	}
	if account == nil || !account.GetAddress().Equals(c.FromAddress) || height <= 0 {
		return f, nil, fmt.Errorf("invalid signer account snapshot at height %d", height)
	}
	f = f.WithAccountNumber(account.GetAccountNumber())
	if !f.Unordered() {
		f = f.WithSequence(account.GetSequence())
	}
	return f, atHeight(cmd.Context(), height), nil
}

// The SDK's gas simulation starts with a background context. Supply the same
// height metadata and cancellation as the other queries in this invocation.
type snapshotQueries struct {
	client.Context
	queryCtx context.Context
}

func (s snapshotQueries) Invoke(_ context.Context, method string, req, reply any, opts ...grpc.CallOption) error {
	return s.Context.Invoke(s.queryCtx, method, req, reply, opts...)
}

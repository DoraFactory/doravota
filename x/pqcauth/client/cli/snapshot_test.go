package cli

import (
	"context"
	"testing"

	"github.com/cosmos/cosmos-sdk/client"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/stretchr/testify/require"
)

type snapshotTestRetriever struct {
	client.MockAccountRetriever
	height   int64
	sequence uint64
}

func (r snapshotTestRetriever) GetAccountWithHeight(_ client.Context, addr sdk.AccAddress) (client.Account, int64, error) {
	return client.TestAccount{Address: addr, Num: 23, Seq: r.sequence}, r.height, nil
}

func TestTransactionSnapshotUsesCommittedAccountHeight(t *testing.T) {
	cmd := setProtectionCommand()
	cmd.SetContext(context.Background())
	addr := sdk.AccAddress([]byte("snapshot-account-001"))
	c := client.Context{}.WithFromAddress(addr)
	for _, r := range []snapshotTestRetriever{{height: 42, sequence: 0}, {height: 43, sequence: 1}} {
		f, ctx, err := prepareOnlineFactory(cmd, c.WithAccountRetriever(r))
		require.NoError(t, err)
		require.Equal(t, r.sequence, f.Sequence())
		require.EqualValues(t, 23, f.AccountNumber())
		got, err := client.GetHeightFromMetadataStrict(ctx)
		require.NoError(t, err)
		require.Equal(t, r.height, got)
	}
	_, _, err := prepareOnlineFactory(cmd, c.WithAccountRetriever(snapshotTestRetriever{}))
	require.ErrorContains(t, err, "height 0")
}

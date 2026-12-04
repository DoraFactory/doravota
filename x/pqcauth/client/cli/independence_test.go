package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	"github.com/DoraFactory/doravota/x/pqcauth/types"
	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/cosmos/cosmos-sdk/crypto/hd"
	"github.com/cosmos/cosmos-sdk/crypto/keyring"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestRegistrationRejectsIncompatibleBackend(t *testing.T) {
	var output bytes.Buffer
	ctx := cliTestClientContext(t, &output)
	keys := keyring.NewInMemory(ctx.Codec)
	owner, _, err := keys.NewMnemonic("owner", keyring.English, sdk.FullFundraiserPath, "", hd.Secp256k1)
	require.NoError(t, err)
	pub, err := owner.GetPubKey()
	require.NoError(t, err)
	ledger, err := keyring.NewLedgerRecord("owner", pub, hd.NewFundraiserParams(0, sdk.CoinType, 0))
	require.NoError(t, err)
	cmd := registerKeyCommand()
	local := ctx.WithKeyring(keys).WithFromName("owner")
	require.NoError(t, checkRegistrationBackend(cmd, local))
	require.NoError(t, cmd.Flags().Set(flags.FlagSignMode, "amino-json"))
	require.ErrorContains(t, checkRegistrationBackend(cmd, local), "direct")
	require.NoError(t, cmd.Flags().Set(flags.FlagSignMode, "direct"))
	require.NoError(t, checkRegistrationBackend(cmd, local))
	require.ErrorContains(t, checkRegistrationBackend(cmd, ctx.WithKeyring(externalOwnerKeyring{keys, ledger}).WithFromName("owner")), "Ledger")
}

type externalOwnerKeyring struct {
	keyring.Keyring
	owner *keyring.Record
}

func (k externalOwnerKeyring) Key(name string) (*keyring.Record, error) {
	if name == "owner" {
		return k.owner, nil
	}
	return k.Keyring.Key(name)
}

// Hardware transport is deliberately not involved: the failure boundary is a
// keyring record with no exportable private key, exactly as with a Ledger.
func TestNewFactorAcknowledgementForExternalOwners(t *testing.T) {
	var output bytes.Buffer
	ctx := cliTestClientContext(t, &output)
	keys := keyring.NewInMemory(ctx.Codec)
	owner, mnemonic, err := keys.NewMnemonic("owner", keyring.English, sdk.FullFundraiserPath, "", hd.Secp256k1)
	require.NoError(t, err)
	pub, err := owner.GetPubKey()
	require.NoError(t, err)
	coupled, err := keys.NewAccount("coupled", mnemonic, "", sdk.FullFundraiserPath, hd.MlDsa65)
	require.NoError(t, err)
	bad, err := coupled.GetPubKey()
	require.NoError(t, err)
	factor, _, err := keys.NewMnemonic("factor", keyring.English, sdk.FullFundraiserPath, "", hd.MlDsa65)
	require.NoError(t, err)
	good, err := factor.GetPubKey()
	require.NoError(t, err)
	goodKey := newFactorKey{"signing", types.Algorithm_ALGORITHM_ML_DSA_65, good.Bytes()}
	badKey := newFactorKey{"recovery", types.Algorithm_ALGORITHM_ML_DSA_65, bad.Bytes()}
	watch, err := keys.SaveOfflineKey("watch", pub)
	require.NoError(t, err)
	ledger, err := keyring.NewLedgerRecord("owner", pub, hd.NewFundraiserParams(0, sdk.CoinType, 0))
	require.NoError(t, err)
	for _, makeCmd := range []func() *cobra.Command{registerKeyCommand, rotateKeyCommand, rotateRecoveryKeyCommand, recoverKeyCommand} {
		cmd := makeCmd()
		t.Run(cmd.Name(), func(t *testing.T) {
			for label, record := range map[string]*keyring.Record{"watch": watch, "ledger": ledger} {
				t.Run(label, func(t *testing.T) {
					cmd := makeCmd()
					cmd.SetErr(&output)
					external := ctx.WithKeyring(externalOwnerKeyring{keys, record}).WithFromName("owner")
					require.ErrorContains(t, checkNewFactors(cmd, external, goodKey), "--acknowledge-independent-factors")
					require.NoError(t, cmd.Flags().Set(flagAcknowledgeIndependentFactors, "true"))
					require.NoError(t, checkNewFactors(cmd, external, goodKey))
					require.Contains(t, output.String(), "NOT verified")
				})
			}
			local := ctx.WithKeyring(keys).WithFromName("owner")
			require.NoError(t, checkNewFactors(cmd, local, goodKey))
			require.NoError(t, cmd.Flags().Set(flagAcknowledgeIndependentFactors, "true"))
			// The flag never overrides a detected unsafe factor, including recovery.
			require.ErrorContains(t, checkNewFactors(cmd, local, badKey), "unsafe PQC factor")
			require.ErrorContains(t, checkNewFactors(cmd, local, goodKey, badKey), "unsafe PQC factor")
			require.Error(t, checkNewFactors(cmd, ctx.WithKeyring(keys).WithFromName("missing"), goodKey))
		})
	}
	t.Run("mixed registration", func(t *testing.T) {
		local := ctx.WithKeyring(keys).WithFromName("owner")
		slh := newFactorKey{"recovery", types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S, make([]byte, 32)}
		cmd := registerKeyCommand()
		cmd.SetErr(&output)
		err := checkNewFactors(cmd, local, goodKey, slh)
		require.ErrorContains(t, err, "recovery SLH-DSA-SHA2-128s")
		require.ErrorContains(t, err, "--acknowledge-independent-factors")
		require.NotContains(t, err.Error(), "ML-DSA-65")
		slh.role = "signing"
		require.ErrorContains(t, checkNewFactors(cmd, local, slh, badKey), "unsafe PQC factor")
		require.NoError(t, cmd.Flags().Set(flagAcknowledgeIndependentFactors, "true"))
		require.ErrorContains(t, checkNewFactors(cmd, local, slh, badKey), "unsafe PQC factor")
		output.Reset()
		recovery := newFactorKey{"recovery", goodKey.algorithm, goodKey.publicKey}
		require.NoError(t, checkNewFactors(cmd, local, slh, recovery))
		require.Contains(t, output.String(), "signing SLH-DSA-SHA2-128s")
		require.NotContains(t, output.String(), "ML-DSA-65")
	})
	// Context without owner/keyring is also explicitly uncheckable, not safe.
	require.ErrorContains(t, checkNewFactors(registerKeyCommand(), client.Context{}, goodKey), "--acknowledge-independent-factors")
}

func TestNewSLHFactorAcknowledgementAtCommandEntry(t *testing.T) {
	var output bytes.Buffer
	ctx := cliTestClientContext(t, &output).WithGenerateOnly(true)
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	recoveryKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	proof := base64.StdEncoding.EncodeToString(make([]byte, 7856))
	for _, tc := range []struct {
		cmd   *cobra.Command
		args  []string
		roles []string
	}{
		{registerKeyCommand(), []string{
			"1", key, proof, "--signing-algorithm", slhName, "--recovery-algorithm", slhName,
			"--recovery-public-key-base64", recoveryKey, "--recovery-proof-base64", proof,
		}, []string{"signing", "recovery"}},
		{rotateKeyCommand(), []string{"3", key, proof, "--new-algorithm", slhName}, []string{"signing"}},
		{rotateRecoveryKeyCommand(), []string{"3", key, proof, "--new-algorithm", slhName}, []string{"recovery"}},
		{recoverKeyCommand(), []string{"2", "3", key, proof, "--new-algorithm", slhName}, []string{"signing"}},
	} {
		t.Run(tc.cmd.Name(), func(t *testing.T) {
			tc.cmd.SetContext(attachClientContext(context.Background(), &ctx))
			tc.cmd.SetArgs(tc.args)
			err := tc.cmd.Execute()
			require.ErrorContains(t, err, "--"+flagAcknowledgeIndependentFactors)
			for _, role := range tc.roles {
				require.ErrorContains(t, err, role+" "+slhName)
			}
		})
	}
}

package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pqcclient "github.com/DoraFactory/doravota/x/pqcauth/client"
	pqccrypto "github.com/DoraFactory/doravota/x/pqcauth/crypto"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/stretchr/testify/require"
)

func TestFactorKeyCommands(t *testing.T) {
	owner := sdk.AccAddress(bytes.Repeat([]byte{1}, 20)).String()
	network := types.NetworkIDForChain("offline")
	binding := []string{"--chain-id", "offline", "--network-id-base64", base64.StdEncoding.EncodeToString(network)}
	run := func(stdin string, args ...string) ([]byte, error) {
		t.Helper()
		cmd := factorKeyCommand()
		cmd.SilenceUsage = true
		cmd.SetIn(strings.NewReader(stdin))
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.Bytes(), err
	}
	const password = "first test password\n"
	const newPassword = "replacement test password\n"
	for _, name := range []string{mlName, slhName} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			file, backup, restored := filepath.Join(dir, "key"), filepath.Join(dir, "backup"), filepath.Join(dir, "restored")
			output, err := run(password+password, append([]string{"generate", file, owner, "signing", "--algorithm", name}, binding...)...)
			require.NoError(t, err)
			var public encodedKeyOutput
			require.NoError(t, json.Unmarshal(output, &public))
			require.Equal(t, name, public.Algorithm)
			decoded, err := base64.StdEncoding.DecodeString(public.PublicKey)
			require.NoError(t, err)
			require.Equal(t, pqcclient.PublicKeySHA256(decoded), public.PublicKeySHA256)
			stat, err := os.Stat(file)
			require.NoError(t, err)
			require.EqualValues(t, 0600, stat.Mode().Perm())
			_, err = run(password, "backup", file, backup)
			require.NoError(t, err)
			restoreArgs := append([]string{"restore", backup, restored, owner, "signing", "--expect-key-sha256", public.PublicKeySHA256}, binding...)
			wrong := append([]string(nil), restoreArgs...)
			wrong[4] = "recovery"
			_, err = run(password, wrong...)
			require.Error(t, err)
			_, err = os.Stat(restored)
			require.True(t, os.IsNotExist(err))
			_, err = run(password+newPassword+newPassword, restoreArgs...)
			require.NoError(t, err)
			_, err = run(password, "show", restored)
			require.Error(t, err)
			after, err := run(newPassword, "show", restored)
			require.NoError(t, err)
			require.JSONEq(t, string(output), string(after))
			proof := createKeyProofCommand()
			proof.SetIn(strings.NewReader(newPassword))
			var out bytes.Buffer
			proof.SetOut(&out)
			proof.SetArgs(append([]string{restored, owner, "1", "signing", types.PurposeRegisterSigning, "--encrypted-key-file"}, binding...))
			require.NoError(t, proof.Execute())
			var result encodedKeyOutput
			require.NoError(t, json.Unmarshal(out.Bytes(), &result))
			require.Equal(t, public.PublicKey, result.PublicKey)
			sig, err := base64.StdEncoding.DecodeString(result.Proof)
			require.NoError(t, err)
			algo, err := parseAlgorithm(name)
			require.NoError(t, err)
			doc := types.KeyProofDocV1{FormatVersion: 1, ChainId: "offline", NetworkId: network, Owner: owner, ProposedKeyId: 1, Algorithm: algo, PublicKey: decoded, Role: types.KeyRole_KEY_ROLE_SIGNING, Purpose: types.PurposeRegisterSigning}
			encoded, err := types.MarshalKeyProofDocV1(doc)
			require.NoError(t, err)
			ca, err := types.CryptoAlgorithm(algo)
			require.NoError(t, err)
			require.NoError(t, pqccrypto.Verify(ca, decoded, encoded, []byte(types.RegisterProofContext), sig))

			raw, err := os.ReadFile(restored)
			require.NoError(t, err)
			key, err := openFactor(raw, strings.TrimSpace(newPassword))
			require.NoError(t, err)
			defer key.close()
			doc.ChainId = "different"
			encoded, err = types.MarshalKeyProofDocV1(doc)
			require.NoError(t, err)
			_, err = key.Sign(context.Background(), encoded, []byte(types.RegisterProofContext))
			require.Error(t, err)
			var record factorFile
			require.NoError(t, json.Unmarshal(raw, &record))
			record.Identity.Role = "recovery"
			raw, err = json.Marshal(record)
			require.NoError(t, err)
			_, err = openFactor(raw, strings.TrimSpace(newPassword))
			require.Error(t, err)
		})
	}
}

func TestFactorRecoveryAuthorization(t *testing.T) {
	owner := sdk.AccAddress(bytes.Repeat([]byte{2}, 20)).String()
	network := types.NetworkIDForChain("offline")
	algorithms := []types.Algorithm{
		types.Algorithm_ALGORITHM_ML_DSA_65,
		types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S,
	}
	for i, recovery := range algorithms {
		t.Run(algorithmName(recovery), func(t *testing.T) {
			proposed := algorithms[1-i]
			ca, err := types.CryptoAlgorithm(recovery)
			require.NoError(t, err)
			pub, priv, err := pqccrypto.GenerateKey(ca, nil)
			require.NoError(t, err)
			key := fileFactor{
				identity:  factorIdentity{Owner: owner, ChainID: "offline", NetworkID: network, Role: "recovery", Public: pub},
				algorithm: recovery, private: priv,
			}
			defer key.close()
			newCA, err := types.CryptoAlgorithm(proposed)
			require.NoError(t, err)
			newPub, newPriv, err := pqccrypto.GenerateKey(newCA, nil)
			clear(newPriv)
			require.NoError(t, err)
			doc := types.RecoverySignDocV1{
				FormatVersion: types.FormatVersionV1, Owner: owner, Signer: owner, ChainId: "offline", NetworkId: network,
				RecoveryKeyId: 2, ProposedSigningKeyId: 3, ProposedAlgorithm: proposed, ProposedPublicKey: newPub,
				BodyBytesWithoutPqcAuthAndRecoverySignature: []byte{1}, AuthInfoBytes: []byte{2},
			}
			message, err := types.MarshalRecoverySignDocV1(doc)
			require.NoError(t, err)
			domain := []byte(types.RecoverySignatureContext)
			signature, err := key.Sign(context.Background(), message, domain)
			require.NoError(t, err)
			require.NoError(t, pqccrypto.Verify(ca, pub, message, domain, signature))
			require.Error(t, pqccrypto.Verify(newCA, newPub, message, domain, signature))
			key.identity.Role = "signing"
			_, err = key.Sign(context.Background(), message, domain)
			require.Error(t, err)
		})
	}
}

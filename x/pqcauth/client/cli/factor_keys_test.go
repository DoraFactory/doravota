package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"golang.org/x/crypto/chacha20poly1305"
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
		cmd := GetTxCmd()
		cmd.SilenceUsage = true
		cmd.SetIn(strings.NewReader(stdin))
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append([]string{"pqc-key"}, args...))
		err := cmd.Execute()
		return out.Bytes(), err
	}
	const password = "first test password A1!\n"
	const newPassword = "replacement test password A1!\n"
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
			var record map[string]any
			require.NoError(t, json.Unmarshal(raw, &record))
			require.Equal(t, float64(7), record["v"])
			require.Contains(t, record, "peer_sha256")
			require.Nil(t, record["peer_sha256"])
			record["role"] = "recovery"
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

// This fixed Web Crypto fixture encrypts the 00..2f key material in the
// independent noble SLH SignDoc vector. Its chain ID exercises JSON.stringify
// escaping and its recovery record carries an authenticated signing peer.
func TestWebCryptoSLHFactor(t *testing.T) {
	const password = "Portable-test-key-7!"
	raw, err := os.ReadFile("testdata/slh-signer-v7.json")
	require.NoError(t, err)
	key, err := openFactor(raw, password)
	require.NoError(t, err)
	defer key.close()
	require.Equal(t, types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S, key.Algorithm())
	require.Equal(t, "recovery", key.identity.Role)
	require.NotNil(t, key.peerFingerprint)
	cmd := pqcKeyCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetIn(strings.NewReader(password + "\n"))
	cmd.SetArgs([]string{"show", "testdata/slh-signer-v7.json"})
	require.NoError(t, cmd.Execute())
	var displayed struct {
		Peer string `json:"peer_sha256"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &displayed))
	require.Equal(t, *key.peerFingerprint, displayed.Peer)
	expected := make([]byte, 48)
	for i := range expected {
		expected[i] = byte(i)
	}
	require.Equal(t, expected, key.material)
	require.Equal(t, "202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c", hex.EncodeToString(key.identity.Public))

	rekeyed, err := sealSignerFactor(key.identity, key.material, password, key.peerFingerprint)
	require.NoError(t, err)
	reopened, err := openFactor(rekeyed, password)
	require.NoError(t, err)
	defer reopened.close()
	require.Equal(t, key.peerFingerprint, reopened.peerFingerprint)
	require.Equal(t, key.identity, reopened.identity)
	require.NotEqual(t, raw, rekeyed)

	for label, change := range map[string]func(map[string]any){
		"missing peer":            func(m map[string]any) { delete(m, "peer_sha256") },
		"changed peer":            func(m map[string]any) { m["peer_sha256"] = nil },
		"changed role":            func(m map[string]any) { m["role"] = "signing" },
		"changed chain":           func(m map[string]any) { m["chain_id"] = "other" },
		"changed algorithm":       func(m map[string]any) { m["algorithm"] = 1 },
		"wrong kdf":               func(m map[string]any) { m["kdf"] = "PBKDF2-SHA256-1" },
		"wrong ciphertext length": func(m map[string]any) { m["ct"] = "AAAA" },
		"non-string IV":           func(m map[string]any) { m["iv"] = make([]int, 12) },
		"ambiguous name":          func(m map[string]any) { m["PEER_SHA256"] = nil },
		"changed fingerprint":     func(m map[string]any) { m["public_key_sha256"] = strings.Repeat("a", 64) },
	} {
		t.Run(label, func(t *testing.T) {
			var m map[string]any
			require.NoError(t, json.Unmarshal(raw, &m))
			change(m)
			encoded, err := json.Marshal(m)
			require.NoError(t, err)
			_, err = openFactor(encoded, password)
			require.Error(t, err)
		})
	}
	// Even a valid tag must not certify a fingerprint unrelated to the seed.
	wrongIdentity := key.identity
	wrongIdentity.Public = bytes.Repeat([]byte{9}, len(key.identity.Public))
	mismatch, err := sealSignerFactor(wrongIdentity, key.material, password, key.peerFingerprint)
	require.NoError(t, err)
	_, err = openFactor(mismatch, password)
	require.ErrorContains(t, err, "does not match stored public key")
}

func sealLegacyFactor(id factorIdentity, material []byte, password string) ([]byte, error) {
	file := factorFile{Identity: id, Salt: make([]byte, 16), Nonce: make([]byte, chacha20poly1305.NonceSizeX)}
	if _, err := rand.Read(file.Salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(file.Nonce); err != nil {
		return nil, err
	}
	aead, err := factorCipher(password, file.Salt)
	if err != nil {
		return nil, err
	}
	aad, err := json.Marshal(id)
	if err != nil {
		return nil, err
	}
	file.Ciphertext = aead.Seal(nil, file.Nonce, material, aad)
	return json.MarshalIndent(file, "", "  ")
}

func TestLegacyFactorMigration(t *testing.T) {
	for _, name := range []string{mlName, slhName} {
		t.Run(name, func(t *testing.T) {
			legacyPassword := "old factor password"
			if name == mlName {
				// Existing files must unlock with their exact password, independent of creation policy.
				legacyPassword = " old! "
			}
			const newPassword = "Replacement-test-7!"
			id := factorIdentity{Format: factorFormat, AlgorithmName: name, Owner: sdk.AccAddress(bytes.Repeat([]byte{5}, 20)).String(), ChainID: "offline", NetworkID: types.NetworkIDForChain("offline"), Role: "recovery"}
			algo, err := parseAlgorithm(name)
			require.NoError(t, err)
			size, err := keyMaterialSize(algo)
			require.NoError(t, err)
			ca, err := types.CryptoAlgorithm(algo)
			require.NoError(t, err)
			material := bytes.Repeat([]byte{11}, size)
			pub, priv, err := pqccrypto.GenerateKey(ca, bytes.NewReader(material))
			clear(priv)
			require.NoError(t, err)
			id.Public = pub
			legacy, err := sealLegacyFactor(id, material, legacyPassword)
			require.NoError(t, err)
			dir := t.TempDir()
			path, restored := filepath.Join(dir, "old"), filepath.Join(dir, "restored")
			require.NoError(t, os.WriteFile(path, legacy, 0600))
			cmd := pqcKeyCommand()
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetIn(strings.NewReader(strings.Join([]string{legacyPassword, newPassword, newPassword, ""}, "\n")))
			cmd.SetArgs([]string{"restore", path, restored, id.Owner, id.Role, "--expect-key-sha256", pqcclient.PublicKeySHA256(pub), "--chain-id", id.ChainID, "--network-id-base64", base64.StdEncoding.EncodeToString(id.NetworkID)})
			require.NoError(t, cmd.Execute())
			raw, err := os.ReadFile(restored)
			require.NoError(t, err)
			var file map[string]any
			require.NoError(t, json.Unmarshal(raw, &file))
			require.Equal(t, float64(7), file["v"])
			require.Contains(t, file, "peer_sha256")
			require.Nil(t, file["peer_sha256"])
			factor, err := openFactor(raw, newPassword)
			require.NoError(t, err)
			defer factor.close()
			require.Equal(t, id, factor.identity)
			require.Equal(t, material, factor.material)
			previous, err := os.ReadFile(path)
			require.NoError(t, err)
			require.True(t, bytes.Equal(previous, legacy))
		})
	}
}

func TestSignerFactorNewPassword(t *testing.T) {
	require.True(t, signerBackupPasswordOK("Portable-测试密钥-7!ab"))
	require.True(t, signerBackupPasswordOK("Password-lake-45!"))
	for _, p := range []string{"Password123456!", "!123456PASSWORD", "Qwertyuiop12345!", "DoraFactory2026!"} {
		require.False(t, signerBackupPasswordOK(p))
	}
	for _, p := range []string{"shortA1!", "no symbols in this pass7", "No-digits-in-this-pass!", "123456789012345!", " padded-example-7!", "Portable-example-7!\n", strings.Repeat("x", 130) + "7!"} {
		require.False(t, signerBackupPasswordOK(p))
	}
}

func TestPQCKeyPasswordAndPlaintextMigration(t *testing.T) {
	owner := sdk.AccAddress(bytes.Repeat([]byte{7}, 20)).String()
	binding := []string{"--chain-id", "offline", "--network-id-base64", base64.StdEncoding.EncodeToString(types.NetworkIDForChain("offline"))}
	run := func(stdin string, args ...string) ([]byte, error) {
		cmd := pqcKeyCommand()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetIn(strings.NewReader(stdin))
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.Bytes(), err
	}
	for _, name := range []string{mlName, slhName} {
		for _, role := range []string{"signing", "recovery"} {
			t.Run(name+"/"+role, func(t *testing.T) {
				dir := t.TempDir()
				path, backup, restored := filepath.Join(dir, "key"), filepath.Join(dir, "copy"), filepath.Join(dir, "restored")
				args := append([]string{"generate", path, owner, role, "--algorithm", name}, binding...)
				const password = "Portable-test-key-7!\n"
				const common = "Password123456!\n"
				for _, input := range []string{"", "12345678\n12345678\n", common + common, password + "not matching\n"} {
					_, err := run(input, args...)
					require.Error(t, err)
					require.NoFileExists(t, path)
				}
				_, err := run(password+password, append(args, "--encrypt=false")...)
				require.Error(t, err)
				require.NoFileExists(t, path)
				out, err := run(password+password, args...)
				require.NoError(t, err)
				_, err = run(password+password, args...)
				require.Error(t, err)
				rawKey, err := os.ReadFile(path)
				require.NoError(t, err)
				var file map[string]any
				require.NoError(t, json.Unmarshal(rawKey, &file))
				require.Equal(t, float64(7), file["v"])
				require.NotEmpty(t, file["ct"])
				require.NotContains(t, file, "seed")
				var public encodedKeyOutput
				require.NoError(t, json.Unmarshal(out, &public))
				export := append([]string{"restore", path, backup, owner, role, "--expect-key-sha256", public.PublicKeySHA256, "--encrypt=false"}, binding...)
				_, err = run("wrong password\n", export...)
				require.Error(t, err)
				require.NoFileExists(t, backup)
				_, err = run(password, export...)
				require.NoError(t, err)
				raw, err := os.ReadFile(backup)
				require.NoError(t, err)
				var record plainSignerBackup
				require.NoError(t, json.Unmarshal(raw, &record))
				require.NotEmpty(t, record.Seed)
				require.NotContains(t, string(out), base64.StdEncoding.EncodeToString(record.Seed))
				if name == mlName {
					require.Equal(t, 5, record.Version)
					require.Len(t, record.Seed, 32)
				} else {
					require.Equal(t, 6, record.Version)
					require.Len(t, record.Seed, 48)
				}
				stat, err := os.Stat(backup)
				require.NoError(t, err)
				require.EqualValues(t, 0600, stat.Mode().Perm())
				after, err := run("", "show", backup)
				require.NoError(t, err)
				require.JSONEq(t, string(out), string(after))
				_, err = run("", "backup", backup, restored)
				require.Error(t, err)
				require.NoFileExists(t, restored)
				restore := append([]string{"restore", backup, restored, owner, role, "--expect-key-sha256", record.Fingerprint}, binding...)
				wrong := append([]string(nil), restore...)
				wrong[6] = strings.Repeat("0", 64)
				_, err = run("", wrong...)
				require.Error(t, err)
				_, err = run(common+common, restore...)
				require.Error(t, err)
				require.NoFileExists(t, restored)
				_, err = run(password+password, restore...)
				require.NoError(t, err)
				copyData, err := os.ReadFile(restored)
				require.NoError(t, err)
				var encrypted signerFactorBackup
				require.NoError(t, json.Unmarshal(copyData, &encrypted))
				require.Equal(t, 7, encrypted.Version)
				require.NotEmpty(t, encrypted.Ciphertext)
				for _, flag := range []string{flagEncryptedKeyFile, flagPQCKeyFile} {
					cmd := createKeyProofCommand()
					require.NoError(t, cmd.Flags().Set(flag, "true"))
					cmd.SetIn(strings.NewReader(password))
					_, _, err := offlineSigner(cmd, backup)
					require.ErrorContains(t, err, "encrypted PQC key file is required")
					for _, input := range []string{"", "wrong password\n"} {
						cmd.SetIn(strings.NewReader(input))
						_, _, err = offlineSigner(cmd, restored)
						require.Error(t, err)
					}
					cmd.SetIn(strings.NewReader(password))
					signer, close, err := offlineSigner(cmd, restored)
					require.NoError(t, err)
					pub, err := signer.PublicKey(context.Background())
					require.NoError(t, err)
					require.Equal(t, record.Fingerprint, pqcclient.PublicKeySHA256(pub))
					close()
				}
				record.Seed[0] ^= 1
				damaged, err := json.Marshal(record)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(backup, damaged, 0600))
				_, err = run("", "show", backup)
				require.ErrorContains(t, err, "fingerprint")
			})
		}
	}
}

func TestPQCNewPasswordLineEndings(t *testing.T) {
	const good = "Example phrase-测试4!"
	for _, ending := range []string{"\n", "\r\n", ""} {
		cmd := pqcKeyCommand()
		cmd.SetIn(bufio.NewReader(strings.NewReader(good + ending)))
		pass, err := readFactorPassword(cmd, "")
		require.NoError(t, err)
		require.Equal(t, good, pass)
	}
	for _, pass := range []string{" " + good, good + " ", good + "\t", "\u00a0" + good, good + "\uFEFF"} {
		cmd := pqcKeyCommand()
		cmd.SetIn(strings.NewReader(pass + "\n" + pass + "\n"))
		_, err := newFactorPassword(cmd)
		require.ErrorContains(t, err, "surrounding whitespace")
	}
}

func TestInjectedFactorInput(t *testing.T) {
	cmd := pqcKeyCommand()
	var prompts bytes.Buffer
	cmd.SetErr(&prompts)
	const example = "Example phrase-测试4!"
	cmd.SetIn(strings.NewReader(example + "\n" + example + "\nnext\n"))
	got, err := newFactorPassword(cmd)
	require.NoError(t, err)
	require.Equal(t, example, got)
	next, err := readFactorPassword(cmd, "third: ")
	require.NoError(t, err)
	require.Equal(t, "next", next)
	require.Empty(t, prompts.String())
}

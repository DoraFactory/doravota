package cli

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	pqcclient "github.com/DoraFactory/doravota/x/pqcauth/client"
	pqccrypto "github.com/DoraFactory/doravota/x/pqcauth/crypto"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const mlName = "ML-DSA-65"
const slhName = "SLH-DSA-SHA2-128s"

func algorithmName(algo types.Algorithm) string {
	switch algo {
	case types.Algorithm_ALGORITHM_ML_DSA_65:
		return mlName
	case types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S:
		return slhName
	default:
		return algo.String()
	}
}

func parseAlgorithm(name string) (types.Algorithm, error) {
	switch {
	case strings.EqualFold(name, mlName):
		return types.Algorithm_ALGORITHM_ML_DSA_65, nil
	case strings.EqualFold(name, slhName):
		return types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S, nil
	default:
		return types.Algorithm_ALGORITHM_UNSPECIFIED, fmt.Errorf("unsupported factor algorithm, choose %s or %s", mlName, slhName)
	}
}

func addAlgorithmFlag(cmd *cobra.Command, name string) {
	cmd.Flags().String(name, mlName, "PQC algorithm ("+mlName+" or "+slhName+")")
}

func algorithmFlag(cmd *cobra.Command, name string) (types.Algorithm, error) {
	val, err := cmd.Flags().GetString(name)
	if err != nil {
		return types.Algorithm_ALGORITHM_UNSPECIFIED, err
	}
	return parseAlgorithm(val)
}

func factorBinding(cmd *cobra.Command, owner, role string) (factorIdentity, error) {
	chain, err := cmd.Flags().GetString(flags.FlagChainID)
	if err != nil {
		return factorIdentity{}, err
	}
	encoded, err := cmd.Flags().GetString(flagNetworkID)
	if err != nil {
		return factorIdentity{}, err
	}
	network, err := decodeBase64("network ID", encoded)
	if err != nil {
		return factorIdentity{}, err
	}
	id := factorIdentity{Format: factorFormat, ChainID: chain, NetworkID: network, Owner: owner, Role: role}
	return id, id.validateBinding()
}

func addBindingFlags(cmd *cobra.Command) {
	cmd.Flags().String(flags.FlagChainID, "", "Chain ID for this factor")
	cmd.Flags().String(flagNetworkID, "", "Base64 network_id from query pqcauth params")
	_ = cmd.MarkFlagRequired(flagNetworkID)
}

func commandReader(cmd *cobra.Command) *bufio.Reader {
	if buf, ok := cmd.InOrStdin().(*bufio.Reader); ok {
		return buf
	}
	in := cmd.InOrStdin()
	buf := bufio.NewReader(in)
	// Keep the terminal identifiable for later hidden prompts. Preserve
	// buffered input across reads on pipes and Cobra-provided streams.
	if in != os.Stdin || !term.IsTerminal(int(os.Stdin.Fd())) {
		cmd.SetIn(buf)
	}
	return buf
}

// Preserve the password bytes used by portable backups on both terminals and pipes.
func readFactorPassword(cmd *cobra.Command, prompt string) (string, error) {
	if in, ok := cmd.InOrStdin().(*os.File); ok && in == os.Stdin && term.IsTerminal(int(in.Fd())) {
		fmt.Fprint(cmd.ErrOrStderr(), prompt)
		password, err := term.ReadPassword(int(in.Fd()))
		fmt.Fprintln(cmd.ErrOrStderr())
		defer clear(password)
		return string(password), err
	}
	line, err := commandReader(cmd).ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", errors.New("PQC key password line is too long")
	}
	if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
		return "", err
	}
	if bytes.HasSuffix(line, []byte("\n")) {
		line = bytes.TrimSuffix(line[:len(line)-1], []byte("\r"))
	}
	return string(line), nil
}

func newFactorPassword(cmd *cobra.Command) (string, error) {
	pass, err := readFactorPassword(cmd, "New PQC key password: ")
	if err != nil {
		return "", err
	}
	again, err := readFactorPassword(cmd, "Confirm PQC key password: ")
	if err != nil {
		return "", err
	}
	if pass != again {
		return "", errors.New("password confirmation does not match")
	}
	if !signerBackupPasswordOK(pass) {
		return "", errors.New("choose an uncommon 15–128 character PQC key password with an English letter, digit and symbol, without control characters or surrounding whitespace")
	}
	return pass, nil
}

func readFactor(cmd *cobra.Command, path string, allowPlaintext bool) (*fileFactor, []byte, error) {
	data, err := readRegularFile(path, maxFactorFileBytes, "PQC key")
	if err != nil {
		return nil, nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		clear(data)
		return nil, nil, errors.New("invalid PQC key JSON")
	}
	defer clear(fields["seed"])
	if version := string(fields["v"]); version == "5" || version == "6" {
		if !allowPlaintext {
			clear(data)
			return nil, nil, errors.New("an encrypted PQC key file is required; run pqc-key restore to save a password-protected copy")
		}
		key, err := openPlainFactor(data, fields)
		if err != nil {
			clear(data)
			return nil, nil, err
		}
		return key, data, nil
	}
	pass, err := readFactorPassword(cmd, "PQC key password: ")
	if err != nil {
		clear(data)
		return nil, nil, err
	}
	if pass == "" {
		clear(data)
		return nil, nil, errors.New("a PQC key password is required")
	}
	factor, err := openFactor(data, pass)
	if err != nil {
		clear(data)
		return nil, nil, err
	}
	return factor, data, nil
}

func openFactorSigner(cmd *cobra.Command, path string) (pqcclient.PQCSigner, func(), error) {
	key, data, err := readFactor(cmd, path, false)
	clear(data)
	if err != nil {
		return nil, nil, err
	}
	return key, key.close, nil
}

func printFactor(cmd *cobra.Command, id factorIdentity, peer *string) error {
	return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
		factorIdentity
		Fingerprint     string  `json:"public_key_sha256"`
		PeerFingerprint *string `json:"peer_sha256,omitempty"`
	}{id, pqcclient.PublicKeySHA256(id.Public), peer})
}

func encodeFactorOutput(cmd *cobra.Command, id factorIdentity, material []byte, peer *string, encrypt bool) ([]byte, error) {
	if !encrypt {
		cmd.PrintErrln("Saving an unencrypted private key. Keep the file private.")
		return marshalPlainFactor(id, material, peer)
	}
	pass, err := newFactorPassword(cmd)
	if err != nil {
		return nil, err
	}
	return sealSignerFactor(id, material, pass, peer)
}

func pqcKeyCommand() *cobra.Command {
	root := &cobra.Command{Use: "pqc-key", Short: "Manage PQCAuth signing and recovery keys"}
	generate := &cobra.Command{
		Use: "generate [output-file] [owner] [signing|recovery]", Short: "Generate a password-encrypted PQCAuth signing or recovery key for an existing owner address", Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			encrypt, _ := cmd.Flags().GetBool("encrypt")
			if !encrypt {
				return errors.New("pqc-key generate requires password encryption")
			}
			id, err := factorBinding(cmd, args[1], args[2])
			if err != nil {
				return err
			}
			algo, err := algorithmFlag(cmd, "algorithm")
			if err != nil {
				return err
			}
			ca, err := types.CryptoAlgorithm(algo)
			if err != nil {
				return err
			}
			size, err := keyMaterialSize(algo)
			if err != nil {
				return err
			}
			material := make([]byte, size)
			defer clear(material)
			if _, err := rand.Read(material); err != nil {
				return err
			}
			pub, priv, err := pqccrypto.GenerateKey(ca, bytes.NewReader(material))
			clear(priv)
			if err != nil {
				return err
			}
			id.AlgorithmName, id.Public = algorithmName(algo), pub
			data, err := encodeFactorOutput(cmd, id, material, nil, true)
			defer clear(data)
			if err != nil {
				return err
			}
			if err := writeNewFileAtomic(args[0], data, 0600); err != nil {
				return err
			}
			return printFactor(cmd, id, nil)
		},
	}
	generate.Flags().Bool("encrypt", true, "Password encryption is required for new PQC keys")
	_ = generate.Flags().MarkHidden("encrypt")
	addBindingFlags(generate)
	addAlgorithmFlag(generate, "algorithm")
	show := &cobra.Command{Use: "show [file]", Short: "Show verified factor identity, public key and fingerprint", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key, raw, err := readFactor(cmd, args[0], true)
			defer clear(raw)
			if err != nil {
				return err
			}
			defer key.close()
			return printFactor(cmd, key.identity, key.peerFingerprint)
		}}
	backup := &cobra.Command{Use: "backup [file] [backup-file]", Short: "Verify the key and copy its backup file", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			key, data, err := readFactor(cmd, args[0], false)
			defer clear(data)
			if err != nil {
				return err
			}
			defer key.close()
			return writeNewFileAtomic(args[1], data, 0600)
		}}
	restore := &cobra.Command{Use: "restore [backup-file] [output-file] [owner] [signing|recovery]", Short: "Verify a backup against a trusted fingerprint and save a new copy", Args: cobra.ExactArgs(4),
		RunE: func(cmd *cobra.Command, args []string) error {
			expected, err := factorBinding(cmd, args[2], args[3])
			if err != nil {
				return err
			}
			key, raw, err := readFactor(cmd, args[0], true)
			defer clear(raw)
			if err != nil {
				return err
			}
			defer key.close()
			id := key.identity
			if expected.Owner != id.Owner || expected.Role != id.Role || expected.ChainID != id.ChainID || !bytes.Equal(expected.NetworkID, id.NetworkID) {
				return errors.New("backup does not match requested factor binding")
			}
			digest, err := cmd.Flags().GetString("expect-key-sha256")
			if err != nil {
				return err
			}
			if err := pqcclient.ValidateExpectedPublicKey(key.algorithm, pqcclient.PublicKeySHA256(id.Public), digest); err != nil {
				return err
			}
			encrypt, _ := cmd.Flags().GetBool("encrypt")
			if !encrypt && key.plaintext {
				return errors.New("plaintext export requires an encrypted source key")
			}
			data, err := encodeFactorOutput(cmd, id, key.material, key.peerFingerprint, encrypt)
			defer clear(data)
			if err != nil {
				return err
			}
			if err := writeNewFileAtomic(args[1], data, 0600); err != nil {
				return err
			}
			return printFactor(cmd, id, key.peerFingerprint)
		}}
	restore.Flags().Bool("encrypt", true, "Encrypt the restored key. Use --encrypt=false to export plaintext after unlocking an encrypted key")
	addBindingFlags(restore)
	restore.Flags().String("expect-key-sha256", "", "Expected public key SHA-256 from a trusted source")
	_ = restore.MarkFlagRequired("expect-key-sha256")
	root.AddCommand(generate, show, backup, restore)
	return root
}

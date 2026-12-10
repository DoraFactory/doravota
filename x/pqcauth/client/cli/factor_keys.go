package cli

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	pqcclient "github.com/DoraFactory/doravota/x/pqcauth/client"
	pqccrypto "github.com/DoraFactory/doravota/x/pqcauth/crypto"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/cosmos/cosmos-sdk/client/input"
	"github.com/spf13/cobra"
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
	buf := bufio.NewReader(cmd.InOrStdin())
	cmd.SetIn(buf)
	return buf
}

func newFactorPassword(cmd *cobra.Command) (string, error) {
	r := commandReader(cmd)
	pass, err := input.GetPassword("New factor password: ", r)
	if err != nil {
		return "", err
	}
	again, err := input.GetPassword("Confirm factor password: ", r)
	if err != nil {
		return "", err
	}
	if pass != again {
		return "", errors.New("password confirmation does not match")
	}
	return pass, nil
}

func readFactor(cmd *cobra.Command, path string) (*fileFactor, []byte, error) {
	data, err := readRegularFile(path, maxFactorFileBytes, "encrypted factor")
	if err != nil {
		return nil, nil, err
	}
	pass, err := input.GetPassword("Factor password: ", commandReader(cmd))
	if err != nil {
		return nil, nil, err
	}
	factor, err := openFactor(data, pass)
	return factor, data, err
}

func openFactorSigner(cmd *cobra.Command, path string) (pqcclient.PQCSigner, func(), error) {
	key, _, err := readFactor(cmd, path)
	if err != nil {
		return nil, nil, err
	}
	return key, key.close, nil
}

func printFactor(cmd *cobra.Command, id factorIdentity) error {
	return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
		factorIdentity
		Fingerprint string `json:"public_key_sha256"`
	}{id, pqcclient.PublicKeySHA256(id.Public)})
}

func pqcKeyCommand() *cobra.Command {
	root := &cobra.Command{Use: "pqc-key", Short: "Manage encrypted PQCAuth signing and recovery keys"}
	generate := &cobra.Command{
		Use: "generate [output-file] [owner] [signing|recovery]", Short: "Generate an independent PQCAuth signing or recovery key for an existing owner address", Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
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
			pass, err := newFactorPassword(cmd)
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
			data, err := sealFactor(id, material, pass, nil)
			if err != nil {
				return err
			}
			if err := writeNewFileAtomic(args[0], data, 0600); err != nil {
				return err
			}
			return printFactor(cmd, id)
		},
	}
	addBindingFlags(generate)
	addAlgorithmFlag(generate, "algorithm")
	show := &cobra.Command{Use: "show [file]", Short: "Show verified factor identity, public key and fingerprint", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key, _, err := readFactor(cmd, args[0])
			if err != nil {
				return err
			}
			defer key.close()
			return printFactor(cmd, key.identity)
		}}
	backup := &cobra.Command{Use: "backup [file] [backup-file]", Short: "Verify the factor and save its encrypted backup", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			key, data, err := readFactor(cmd, args[0])
			if err != nil {
				return err
			}
			defer key.close()
			return writeNewFileAtomic(args[1], data, 0600)
		}}
	restore := &cobra.Command{Use: "restore [backup-file] [output-file] [owner] [signing|recovery]", Short: "Verify a backup against a trusted fingerprint and save it under a new password", Args: cobra.ExactArgs(4),
		RunE: func(cmd *cobra.Command, args []string) error {
			expected, err := factorBinding(cmd, args[2], args[3])
			if err != nil {
				return err
			}
			key, _, err := readFactor(cmd, args[0])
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
			pass, err := newFactorPassword(cmd)
			if err != nil {
				return err
			}
			data, err := sealFactor(id, key.material, pass, key.peerFingerprint)
			if err != nil {
				return err
			}
			if err := writeNewFileAtomic(args[1], data, 0600); err != nil {
				return err
			}
			return printFactor(cmd, id)
		}}
	addBindingFlags(restore)
	restore.Flags().String("expect-key-sha256", "", "Expected public key SHA-256 from a trusted source")
	_ = restore.MarkFlagRequired("expect-key-sha256")
	root.AddCommand(generate, show, backup, restore)
	return root
}

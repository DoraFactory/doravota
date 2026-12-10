package cli

import (
	"fmt"
	"strings"

	pqcauthclient "github.com/DoraFactory/doravota/x/pqcauth/client"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/spf13/cobra"
)

const flagPQCKey = "pqc-key"
const flagRecoveryKey = "recovery-key"
const flagLegacyKeyFile = "legacy-key-file"
const flagAcknowledgeIndependentFactors = "acknowledge-independent-factors"

func checkRegistrationBackend(cmd *cobra.Command, ctx client.Context) error {
	mode, err := cmd.Flags().GetString(flags.FlagSignMode)
	if err != nil {
		return err
	}
	if mode != "" && mode != "direct" {
		return fmt.Errorf("PQC registration and protected transactions require --sign-mode direct")
	}
	if ctx.Keyring != nil && ctx.GetFromName() != "" {
		record, err := ctx.Keyring.Key(ctx.GetFromName())
		if err != nil {
			return err
		}
		if record == nil {
			return fmt.Errorf("owner keyring record is missing")
		}
		if record.GetLedger() != nil {
			return fmt.Errorf("PQC registration is unsupported with this SDK's Amino-only Ledger backend; a DIRECT-capable signer with PQC extension support is required")
		}
	}
	return nil
}

func addFactorIndependenceFlag(cmd *cobra.Command) {
	cmd.Flags().Bool(flagAcknowledgeIndependentFactors, false, "Confirm independent generation of each new factor whose origin cannot be checked locally")
}

func selectedSigner(ctx client.Context, keyName, legacyPath string) (pqcauthclient.PQCSigner, func(), error) {
	if keyName != "" && legacyPath != "" {
		return nil, func() {}, fmt.Errorf("choose a keyring key or a legacy key file, not both")
	}
	if keyName != "" {
		s, err := pqcauthclient.NewKeyringSigner(ctx.Keyring, keyName)
		return s, func() {}, err
	}
	if legacyPath != "" {
		return pqcauthclient.NewLegacyFileSigner(legacyPath)
	}
	return nil, func() {}, fmt.Errorf("an ML-DSA keyring key is required")
}
func offlineSigner(cmd *cobra.Command, name string) (pqcauthclient.PQCSigner, func(), error) {
	if usesPQCKeyFile(cmd) {
		if legacy, _ := cmd.Flags().GetBool(flagLegacyKeyFile); legacy {
			return nil, nil, fmt.Errorf("conflicting key file formats")
		}
		return openFactorSigner(cmd, name)
	}
	ctx, err := client.GetClientQueryContext(cmd)
	if err != nil {
		return nil, func() {}, err
	}
	legacy, _ := cmd.Flags().GetBool(flagLegacyKeyFile)
	if legacy {
		return selectedSigner(ctx, "", name)
	}
	return selectedSigner(ctx, name, "")
}
func addOfflineKeyFlags(cmd *cobra.Command) {
	addEncryptedKeyFlag(cmd)
	cmd.Flags().Bool(flagLegacyKeyFile, false, "Interpret the key argument as an old raw private-key file (recovery compatibility only)")
	cmd.Flags().String(flags.FlagKeyringBackend, "os", "Keyring backend")
	cmd.Flags().String(flags.FlagKeyringDir, "", "Keyring directory")
}

type newFactorKey struct {
	role      string
	algorithm types.Algorithm
	publicKey []byte
}

// Check every proposed key before considering acknowledgement, including the
// ML key in a mixed registration. Existing authorizing keys stay usable.
func checkNewFactors(cmd *cobra.Command, ctx client.Context, factors ...newFactorKey) error {
	var unchecked []string
	for _, factor := range factors {
		checked, err := pqcauthclient.CheckFactorIndependenceForAlgorithm(ctx.Keyring, ctx.GetFromName(), factor.algorithm, factor.publicKey)
		if err != nil {
			return err
		}
		if !checked {
			reason := "owner key unavailable for the local derivation check"
			if factor.algorithm == types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S {
				reason = "generation source cannot be determined from the public key"
			}
			unchecked = append(unchecked, fmt.Sprintf("%s %s (%s)", factor.role, algorithmName(factor.algorithm), reason))
		}
	}
	if len(unchecked) != 0 {
		details := strings.Join(unchecked, ", ")
		acknowledged, err := cmd.Flags().GetBool(flagAcknowledgeIndependentFactors)
		if err != nil {
			return err
		}
		if !acknowledged {
			return fmt.Errorf("independent generation unverified for %s; confirm that each factor was generated independently of the owner and other factors with --%s", details, flagAcknowledgeIndependentFactors)
		}
		cmd.PrintErrf("Independent generation was NOT verified for %s. You acknowledged independent generation.\n", details)
	}
	cmd.PrintErrln("Generate separate keys for signing and recovery. Keep the owner's mnemonic out of PQC key generation.")
	return nil
}

const flagEncryptedKeyFile = "encrypted-key-file"
const flagPQCKeyFile = "pqc-key-file"

func usesPQCKeyFile(cmd *cobra.Command) bool {
	encrypted, _ := cmd.Flags().GetBool(flagEncryptedKeyFile)
	portable, _ := cmd.Flags().GetBool(flagPQCKeyFile)
	return encrypted || portable
}

func addEncryptedKeyFlag(cmd *cobra.Command) {
	cmd.Flags().Bool(flagPQCKeyFile, false, "Unlock the supplied encrypted PQCAuth key file with its password")
	cmd.Flags().Bool(flagEncryptedKeyFile, false, "Use a password-encrypted PQCAuth factor file as the signing key")
}

func validateEncryptedSource(cmd *cobra.Command, keyName, legacyPath string) error {
	if usesPQCKeyFile(cmd) && (keyName == "" || legacyPath != "") {
		return fmt.Errorf("file signing requires a key path via --pqc-key or --recovery-key and cannot use a legacy key file")
	}
	return nil
}

func commandSigner(cmd *cobra.Command, ctx client.Context, keyName, legacyPath string) (pqcauthclient.PQCSigner, func(), error) {
	if usesPQCKeyFile(cmd) {
		return openFactorSigner(cmd, keyName)
	}
	return selectedSigner(ctx, keyName, legacyPath)
}

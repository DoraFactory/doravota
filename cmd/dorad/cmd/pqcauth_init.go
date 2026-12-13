package cmd

import (
	"encoding/json"
	"fmt"
	"maps"

	"github.com/DoraFactory/doravota/app"
	"github.com/DoraFactory/doravota/x/pqcauth"
	pqctypes "github.com/DoraFactory/doravota/x/pqcauth/types"
	"github.com/cosmos/cosmos-sdk/codec"
	genutilcli "github.com/cosmos/cosmos-sdk/x/genutil/client/cli"
	"github.com/spf13/cobra"
)

// Override only this command's genesis generator. Never mutate the shared
// module manager, rewrite imported state, or change the chain's default params.
type initPQCModule struct {
	pqcauth.AppModuleBasic
	enable *bool
}

func (m initPQCModule) DefaultGenesis(cdc codec.JSONCodec) json.RawMessage {
	if !*m.enable {
		return m.AppModuleBasic.DefaultGenesis(cdc)
	}
	g := pqctypes.DefaultGenesisState()
	g.Params.SlhVerificationGasFloor = pqctypes.MinimumSLHVerificationGas
	return cdc.MustMarshalJSON(g)
}

// Fresh imports may come from an older binary with no SLH parameter.
// Keep the original file intact and flag the decision before InitChain.
func warnMLOnlyGenesis(cmd *cobra.Command, state app.GenesisState) {
	var section struct {
		Params struct {
			Floor json.RawMessage `json:"slh_verification_gas_floor"`
		} `json:"params"`
	}
	if raw := state[pqctypes.ModuleName]; len(raw) != 0 {
		if err := json.Unmarshal(raw, &section); err != nil {
			return // Genesis validation reports malformed input.
		}
	}
	switch string(section.Params.Floor) {
	case "", "0", `"0"`, "null":
		cmd.PrintErrf("Warning: ML-only genesis. To launch with SLH-DSA, agree on slh_verification_gas_floor=%d and validate again before first startup. Later activation requires a separate coordinated software upgrade.\n", pqctypes.MinimumSLHVerificationGas)
	}
}

func pqcInitCmd() *cobra.Command {
	modules := maps.Clone(app.ModuleBasics)
	cmd := genutilcli.InitCmd(modules, app.DefaultNodeHome)
	enable := cmd.Flags().Bool("enable-slh-dsa", false, fmt.Sprintf("Enable SLH-DSA for a NEW genesis (verification gas floor %d)", pqctypes.MinimumSLHVerificationGas))
	modules[pqctypes.ModuleName] = initPQCModule{enable: enable}
	cmd.Long += "\n\nDefault genesis is ML-only. Use --enable-slh-dsa before starting a new chain. The combined IBC migration cannot activate SLH on an already initialized chain with the new IBC layout."
	return cmd
}

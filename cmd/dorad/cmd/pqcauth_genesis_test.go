package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/DoraFactory/doravota/app"
	pqctypes "github.com/DoraFactory/doravota/x/pqcauth/types"
	tmtypes "github.com/cometbft/cometbft/types"
	"github.com/cosmos/cosmos-sdk/client"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	genutiltypes "github.com/cosmos/cosmos-sdk/x/genutil/types"
	"github.com/stretchr/testify/require"
)

func TestGenesisValidateSLHCapacityAtCustomHeight(t *testing.T) {
	enc := app.MakeEncodingConfig()
	state := app.NewDefaultGenesisState(enc.Marshaler)
	pqc := pqctypes.DefaultGenesisState()
	pqc.Params.SlhVerificationGasFloor = pqctypes.MinimumSLHVerificationGas
	state[pqctypes.ModuleName] = enc.Marshaler.MustMarshalJSON(pqc)
	auth := authtypes.DefaultGenesisState()
	auth.Params.TxSizeCostPerByte = 100
	state[authtypes.ModuleName] = enc.Marshaler.MustMarshalJSON(auth)
	raw, err := json.Marshal(state)
	require.NoError(t, err)
	for _, tc := range []struct {
		name     string
		height   int64
		newChain bool
		fail     bool
	}{
		{"fresh", 1, false, true},
		{"export", 20, false, false},
		{"custom-fresh", 20, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gen := genutiltypes.NewAppGenesisWithVersion("capacity-test", raw)
			gen.InitialHeight = tc.height
			gen.Consensus.Params = tmtypes.DefaultConsensusParams()
			gen.Consensus.Params.Block.MaxGas = 3_000_000
			path := filepath.Join(t.TempDir(), "genesis.json")
			require.NoError(t, gen.SaveAs(path))

			cmd, _, err := genesisCommand(enc).Find([]string{"validate"})
			require.NoError(t, err)
			cmd.SetContext(context.Background())
			require.NoError(t, client.SetCmdClientContext(cmd, client.Context{}.WithCodec(enc.Marshaler).WithTxConfig(enc.TxConfig)))
			if tc.newChain {
				require.NoError(t, cmd.Flags().Set("new-chain", "true"))
			}
			err = cmd.RunE(cmd, []string{path})
			if tc.fail {
				require.ErrorContains(t, err, "SLH genesis capacity")
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestInitSLHGenesisOptIn(t *testing.T) {
	enc := app.MakeEncodingConfig()
	for _, enable := range []bool{false, true, false} {
		home := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(home, "config"), 0700))
		cmd := pqcInitCmd()
		cmd.SetContext(context.Background())
		require.NoError(t, client.SetCmdClientContext(cmd, client.Context{}.WithHomeDir(home).WithCodec(enc.Marshaler).WithTxConfig(enc.TxConfig)))
		if enable {
			require.NoError(t, cmd.Flags().Set("enable-slh-dsa", "true"))
		}
		require.NoError(t, cmd.RunE(cmd, []string{"test"}))
		gen, err := genutiltypes.AppGenesisFromFile(filepath.Join(home, "config", "genesis.json"))
		require.NoError(t, err)
		var state app.GenesisState
		require.NoError(t, json.Unmarshal(gen.AppState, &state))
		var warnings bytes.Buffer
		cmd.SetErr(&warnings)
		warnMLOnlyGenesis(cmd, state)
		require.Equal(t, !enable, warnings.Len() > 0)
		var pqc pqctypes.GenesisState
		require.NoError(t, enc.Marshaler.UnmarshalJSON(state[pqctypes.ModuleName], &pqc))
		if enable {
			require.EqualValues(t, pqctypes.MinimumSLHVerificationGas, pqc.Params.SlhVerificationGasFloor)
		} else {
			require.Zero(t, pqc.Params.SlhVerificationGasFloor)
		}
		require.Zero(t, pqctypes.DefaultParams().SlhVerificationGasFloor)
	}
}

func TestMLOnlyImportNotice(t *testing.T) {
	state := app.GenesisState{pqctypes.ModuleName: json.RawMessage(`{"params":{}}`)}
	var warnings bytes.Buffer
	cmd := pqcInitCmd()
	cmd.SetErr(&warnings)
	warnMLOnlyGenesis(cmd, state)
	require.Contains(t, warnings.String(), "separate coordinated software upgrade")
	require.JSONEq(t, `{"params":{}}`, string(state[pqctypes.ModuleName]))
}

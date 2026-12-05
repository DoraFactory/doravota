package cmd

import (
	"context"
	"encoding/json"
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

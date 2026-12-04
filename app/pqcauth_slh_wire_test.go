package app_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cosmossdk.io/log/v2"
	"github.com/DoraFactory/doravota/app"
	pqcante "github.com/DoraFactory/doravota/x/pqcauth/ante"
	pqctypes "github.com/DoraFactory/doravota/x/pqcauth/types"
	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	tmtypes "github.com/cometbft/cometbft/types"
	dbm "github.com/cosmos/cosmos-db"
	"github.com/cosmos/cosmos-sdk/baseapp"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	simtestutil "github.com/cosmos/cosmos-sdk/testutil/sims"
	sdk "github.com/cosmos/cosmos-sdk/types"
	txtypes "github.com/cosmos/cosmos-sdk/types/tx"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	banktypes "github.com/cosmos/cosmos-sdk/x/bank/types"
	"github.com/stretchr/testify/require"
)

func TestSLHFullTxRawLimits(t *testing.T) {
	const chainID = "pqc-isolated-wire"
	for _, tc := range []struct {
		name, algo   string
		count, limit int
		accept       bool
	}{
		{"seven-mixed-independent-payer", "mixed", 7, 7, true},
		{"eight-slh-sdk-default", "SLH-DSA-SHA2-128s", 8, 7, false},
		{"eight-slh-test-chain", "SLH-DSA-SHA2-128s", 8, 8, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			opts := simtestutil.AppOptionsMap{}
			a := app.New(log.NewNopLogger(), dbm.NewMemDB(), nil, true, map[int64]bool{}, simulationHome(t, opts), 0, app.MakeEncodingConfig(), opts, baseapp.SetChainID(chainID))
			t.Cleanup(func() { require.NoError(t, a.Close()) })
			p := pqctypes.DefaultParams()
			p.NetworkId = pqctypes.NetworkIDForChain(chainID)
			cfg := map[string]any{"chain_id": chainID, "params": json.RawMessage(a.AppCodec().MustMarshalJSON(&p)), "algorithm": tc.algo, "kind": "hybrid", "count": 1, "phase": "prepare", "signers": tc.count, "independent_payer": true}
			generate := func() {
				raw, err := json.Marshal(cfg)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(filepath.Join(dir, "load-config.json"), raw, 0600))
				generatePQCNetworkLoad(t, dir)
			}
			generate()
			var prepared struct {
				Addresses  []string
				PQC        json.RawMessage            `json:"pqcauth"`
				PublicKeys map[string]json.RawMessage `json:"account_public_keys"`
			}
			raw, err := os.ReadFile(filepath.Join(dir, "load-genesis.json"))
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(raw, &prepared))
			var accounts []authtypes.GenesisAccount
			var balances []banktypes.Balance
			for _, address := range prepared.Addresses {
				var pk cryptotypes.PubKey
				require.NoError(t, a.AppCodec().UnmarshalInterfaceJSON(prepared.PublicKeys[address], &pk))
				accounts = append(accounts, authtypes.NewBaseAccount(sdk.MustAccAddressFromBech32(address), pk, 0, 0))
				balances = append(balances, banktypes.Balance{Address: address, Coins: sdk.NewCoins(sdk.NewInt64Coin("peaka", 1000000))})
			}
			genesis, err := simtestutil.GenesisStateWithValSet(a.AppCodec(), app.NewDefaultGenesisState(a.AppCodec()), tmtypes.NewValidatorSet([]*tmtypes.Validator{tmtypes.NewValidator(ed25519.GenPrivKey().PubKey(), 1)}), accounts, balances...)
			require.NoError(t, err)
			genesis[pqctypes.ModuleName] = prepared.PQC
			var auth authtypes.GenesisState
			a.AppCodec().MustUnmarshalJSON(genesis[authtypes.ModuleName], &auth)
			require.EqualValues(t, 7, auth.Params.TxSigLimit)
			if tc.limit == 8 {
				auth.Params.TxSigLimit = 8
				genesis[authtypes.ModuleName] = a.AppCodec().MustMarshalJSON(&auth)
			}
			raw, err = json.Marshal(genesis)
			require.NoError(t, err)
			cp := tmtypes.DefaultConsensusParams().ToProto()
			stamp := time.Unix(1700000000, 0)
			_, err = a.InitChain(&abci.RequestInitChain{ChainId: chainID, Time: stamp, InitialHeight: 1, ConsensusParams: &cp, AppStateBytes: raw})
			require.NoError(t, err)
			c := &pqcChain{app: a, stamp: stamp}
			c.block(t, nil)
			ctx := a.NewContext(true)
			numbers := map[string]uint64{}
			for _, address := range prepared.Addresses {
				numbers[address] = a.AccountKeeper.GetAccount(ctx, sdk.MustAccAddressFromBech32(address)).GetAccountNumber()
			}
			cfg["phase"], cfg["account_numbers"] = "sign", numbers
			p = a.PQCAuthKeeper.GetParams(ctx)
			cfg["params"] = json.RawMessage(a.AppCodec().MustMarshalJSON(&p))
			generate()
			var signed struct{ Tx []byte }
			raw, err = os.ReadFile(filepath.Join(dir, "load-txs.jsonl"))
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(raw, &signed))
			require.NoError(t, pqcante.ValidateCanonicalPQCAuthWire(signed.Tx))
			var wire txtypes.TxRaw
			require.NoError(t, wire.Unmarshal(signed.Tx))
			require.Len(t, wire.Signatures, tc.count)
			var body txtypes.TxBody
			require.NoError(t, body.Unmarshal(wire.BodyBytes))
			require.Len(t, body.ExtensionOptions, 1)
			extension := body.ExtensionOptions[0].Value
			require.LessOrEqual(t, len(extension), int(pqctypes.MaxPQCAuthBytes))
			var info txtypes.AuthInfo
			require.NoError(t, info.Unmarshal(wire.AuthInfoBytes))
			require.Equal(t, prepared.Addresses[tc.count-1], info.Fee.Payer)
			t.Logf("TxRaw=%d extension=%d classic_signatures=%d", len(signed.Tx), len(extension), tc.count)
			r, err := a.CheckTx(&abci.RequestCheckTx{Tx: signed.Tx})
			require.NoError(t, err)
			if !tc.accept {
				require.NotZero(t, r.Code)
				require.Contains(t, r.Log, "signatures: 8, limit: 7")
				return
			}
			require.Zero(t, r.Code, r.Log)
			result := c.block(t, signed.Tx)
			require.Zero(t, result.Code, result.Log)
		})
	}
}

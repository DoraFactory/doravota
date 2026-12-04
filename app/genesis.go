package app

import (
	"encoding/json"
	"fmt"

	pqctypes "github.com/DoraFactory/doravota/x/pqcauth/types"
	tmproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cosmos/cosmos-sdk/codec"
	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
)

// The genesis state of the blockchain is represented here as a map of raw json
// messages key'd by a identifier string.
// The identifier is used to determine which module genesis information belongs
// to so it may be appropriately routed during init chain.
// Within this application default genesis information is retrieved from
// the ModuleBasicManager which populates json from each BasicModule
// object provided to it during init.
type GenesisState map[string]json.RawMessage

// NewDefaultGenesisState generates the default state for the application.
func NewDefaultGenesisState(cdc codec.JSONCodec) GenesisState {
	return ModuleBasics.DefaultGenesis(cdc)
}

// ValidatePQCStartCapacity checks prices before InitGenesis writes any state.
// Decode only the parameter fields; even a funded genesis can be large.
func (g GenesisState) ValidatePQCStartCapacity(cdc codec.JSONCodec, cp *tmproto.ConsensusParams, kv storetypes.GasConfig) error {
	var section struct {
		Params json.RawMessage `json:"params"`
	}
	raw := g[pqctypes.ModuleName]
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, &section); err != nil {
		return err
	}
	if len(section.Params) == 0 {
		return nil
	}
	var params pqctypes.Params
	if err := cdc.UnmarshalJSON(section.Params, &params); err != nil {
		return err
	}
	if params.SlhVerificationGasFloor == 0 {
		return nil
	}
	if cp == nil || cp.Block == nil {
		return fmt.Errorf("SLH genesis requires consensus block parameters")
	}
	section.Params = nil
	if err := json.Unmarshal(g[authtypes.ModuleName], &section); err != nil {
		return err
	}
	var prices authtypes.Params
	if err := cdc.UnmarshalJSON(section.Params, &prices); err != nil {
		return err
	}
	if err := params.ValidateLifecycleGasCapacity(cp.Block.MaxGas, prices, kv); err != nil {
		return fmt.Errorf("SLH genesis capacity: %w", err)
	}
	return nil
}

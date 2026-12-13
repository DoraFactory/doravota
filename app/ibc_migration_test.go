package app_test

import (
	"encoding/binary"
	"encoding/json"
	"testing"

	"cosmossdk.io/core/header"
	"github.com/DoraFactory/doravota/app"
	"github.com/DoraFactory/doravota/app/upgrades/ibc113"
	tmproto "github.com/cometbft/cometbft/proto/tendermint/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	upgradetypes "github.com/cosmos/cosmos-sdk/x/upgrade/types"
	ibc "github.com/cosmos/ibc-go/v11/modules/core"
	connectiontypes "github.com/cosmos/ibc-go/v11/modules/core/03-connection/types"
	channeltypes "github.com/cosmos/ibc-go/v11/modules/core/04-channel/types"
	host "github.com/cosmos/ibc-go/v11/modules/core/24-host"
	hostv2 "github.com/cosmos/ibc-go/v11/modules/core/24-host/v2"
	ibctypes "github.com/cosmos/ibc-go/v11/modules/core/types"
	ibctm "github.com/cosmos/ibc-go/v11/modules/light-clients/07-tendermint"
	"github.com/stretchr/testify/require"
)

func TestPinnedIBCCoreMigrationVersion(t *testing.T) {
	require.EqualValues(t, 8, (ibc.AppModule{}).ConsensusVersion(), "Review automatic v11 channel migration before changing the pinned IBC dependency; never blindly skip an entire module migration")
}

func TestIBCChannelMigrationPreservesSequencesAndRejectsRepeat(t *testing.T) {
	a := policyTestApp(t)
	ctx := a.NewNextBlockContext(tmproto.Header{})
	key := a.GetKey("ibc")
	store := ctx.KVStore(key)
	a.IBCKeeper.ConnectionKeeper.SetConnection(ctx, "connection-0", connectiontypes.ConnectionEnd{ClientId: "07-tendermint-0", Counterparty: connectiontypes.Counterparty{ClientId: "07-tendermint-1"}, State: connectiontypes.OPEN})
	for i, tc := range []struct {
		state channeltypes.State
		order channeltypes.Order
	}{{channeltypes.OPEN, channeltypes.UNORDERED}, {channeltypes.OPEN, channeltypes.ORDERED}, {channeltypes.CLOSED, channeltypes.UNORDERED}, {channeltypes.INIT, channeltypes.UNORDERED}} {
		id := channeltypes.FormatChannelIdentifier(uint64(i))
		a.IBCKeeper.ChannelKeeper.SetChannel(ctx, "transfer", id, channeltypes.Channel{State: tc.state, Ordering: tc.order, ConnectionHops: []string{"connection-0"}, Counterparty: channeltypes.Counterparty{PortId: "transfer", ChannelId: id}, Version: "ics20-1"})
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, uint64(31000+i))
		store.Set([]byte("nextSequenceSend//"+id), b)
		a.IBCKeeper.ChannelKeeper.SetNextSequenceRecv(ctx, "transfer", id, uint64(100+i))
		a.IBCKeeper.ChannelKeeper.SetNextSequenceAck(ctx, "transfer", id, uint64(200+i))
		a.IBCKeeper.ChannelKeeper.SetPacketCommitment(ctx, "transfer", id, 7, []byte("pending-packet"))
	}
	store.Set([]byte("channel-0alias"), []byte("07-tendermint-0"))
	store.Set([]byte("clients/channel-0/counterparty"), []byte("retired"))
	const clientID = "07-tendermint-0"
	store.Set(host.FullClientStateKey(clientID), []byte("client"))
	store.Set([]byte("clients/"+clientID+"/counterparty"), []byte("real"))
	store.Set([]byte("nextSequenceSend//"+clientID), sdk.Uint64ToBigEndian(981))
	require.NoError(t, ibc113.MigrateSendSequences(ctx, key, a.IBCKeeper))
	require.Error(t, ibc113.MigrateSendSequences(ctx, key, a.IBCKeeper))
	require.False(t, store.Has([]byte("channel-0alias")))
	require.False(t, store.Has([]byte("clients/channel-0/counterparty")))
	require.Equal(t, []byte("real"), store.Get([]byte("clients/"+clientID+"/counterparty")))
	seq, ok := a.IBCKeeper.ChannelKeeperV2.GetNextSequenceSend(ctx, clientID)
	require.True(t, ok)
	require.EqualValues(t, 981, seq)
	for i := 0; i < 4; i++ {
		id := channeltypes.FormatChannelIdentifier(uint64(i))
		send, found := a.IBCKeeper.ChannelKeeper.GetNextSequenceSend(ctx, "transfer", id)
		require.True(t, found)
		require.EqualValues(t, 31000+i, send)
		recv, found := a.IBCKeeper.ChannelKeeper.GetNextSequenceRecv(ctx, "transfer", id)
		require.True(t, found)
		require.EqualValues(t, 100+i, recv)
		ack, found := a.IBCKeeper.ChannelKeeper.GetNextSequenceAck(ctx, "transfer", id)
		require.True(t, found)
		require.EqualValues(t, 200+i, ack)
		require.Equal(t, []byte("pending-packet"), a.IBCKeeper.ChannelKeeper.GetPacketCommitment(ctx, "transfer", id, 7))
		require.False(t, store.Has([]byte("nextSequenceSend//"+id)))
	}
}

func TestIBCChannelMigrationRejectsBadSourceWithoutWrites(t *testing.T) {
	for _, tc := range []struct {
		name        string
		value       []byte
		destination bool
	}{{"missing", nil, false}, {"short", []byte{1}, false}, {"zero", make([]byte, 8), false}, {"mixed", []byte{0, 0, 0, 0, 0, 0, 0, 9}, true}} {
		t.Run(tc.name, func(t *testing.T) {
			a := policyTestApp(t)
			ctx := a.NewNextBlockContext(tmproto.Header{})
			key := a.GetKey("ibc")
			store := ctx.KVStore(key)
			a.IBCKeeper.ChannelKeeper.SetChannel(ctx, "transfer", "channel-0", channeltypes.Channel{State: channeltypes.INIT})
			if tc.value != nil {
				store.Set([]byte("nextSequenceSend//channel-0"), tc.value)
			}
			if tc.destination {
				a.IBCKeeper.ChannelKeeper.SetNextSequenceSend(ctx, "transfer", "channel-0", 99)
			}
			snapshot := func() map[string]string {
				m := map[string]string{}
				it := store.Iterator(nil, nil)
				defer it.Close()
				for ; it.Valid(); it.Next() {
					m[string(it.Key())] = string(it.Value())
				}
				return m
			}
			before := snapshot()
			require.Error(t, ibc113.MigrateSendSequences(ctx, key, a.IBCKeeper))
			require.Equal(t, before, snapshot())
		})
	}
}

func TestIBCChannelMigrationRefusesUnsettledAlias(t *testing.T) {
	a := policyTestApp(t)
	ctx := a.NewNextBlockContext(tmproto.Header{})
	key := a.GetKey("ibc")
	store := ctx.KVStore(key)
	const id = "channel-1"
	a.IBCKeeper.ChannelKeeper.SetChannel(ctx, "transfer", id, channeltypes.Channel{State: channeltypes.OPEN})
	store.Set([]byte("nextSequenceSend//"+id), sdk.Uint64ToBigEndian(2))
	store.Set(hostv2.PacketCommitmentKey(id, 1), []byte("packet"))
	require.ErrorContains(t, ibc113.MigrateSendSequences(ctx, key, a.IBCKeeper), "unsettled")
	require.True(t, store.Has([]byte("nextSequenceSend//"+id)))
	require.False(t, store.Has(host.NextSequenceSendKey("transfer", id)))
}

func TestHistoricalIBCExportRequiresMigratedLayout(t *testing.T) {
	a := newPQCChain(t).app
	ctx := a.NewContext(true)
	upgrades := ctx.KVStore(a.GetKey(upgradetypes.StoreKey))
	marker := []byte("vota/pqcauth/validation/slh-dsa-sha2-128s/ibc-v11.3.0")
	upgrades.Delete(marker)
	key := a.GetKey("ibc")
	store := ctx.KVStore(key)
	old := []byte("nextSequenceSend//channel-1")
	a.IBCKeeper.ChannelKeeper.SetChannel(ctx, "transfer", "channel-1", channeltypes.Channel{State: channeltypes.OPEN})
	store.Set(old, sdk.Uint64ToBigEndian(73))

	for _, modules := range [][]string{nil, {"ibc"}, {"bank", "ibc"}} {
		for _, zero := range []bool{false, true} {
			out, err := a.ExportAppStateAndValidators(zero, nil, modules)
			require.ErrorContains(t, err, "use the dorad binary matching that height")
			require.Empty(t, out.AppState)
		}
	}
	_, err := a.ExportAppStateAndValidators(false, nil, []string{"bank"})
	require.NoError(t, err)
	require.False(t, upgrades.Has(marker))
	require.Equal(t, sdk.Uint64ToBigEndian(73), store.Get(old))
	require.False(t, store.Has(host.NextSequenceSendKey("transfer", "channel-1")))

	// A marker alone must not mask a partially migrated layout.
	upgrades.Set(marker, []byte{1})
	_, err = a.ExportAppStateAndValidators(false, nil, []string{"ibc"})
	require.ErrorContains(t, err, "legacy send sequences remain")
	upgrades.Delete(marker)
	require.NoError(t, ibc113.MigrateSendSequences(ctx, key, a.IBCKeeper))
	upgrades.Set(marker, []byte{1})
	out, err := a.ExportAppStateAndValidators(false, nil, []string{"ibc"})
	require.NoError(t, err)
	var state map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(out.AppState, &state))
	var gs ibctypes.GenesisState
	require.NoError(t, a.AppCodec().UnmarshalJSON(state["ibc"], &gs))
	require.Equal(t, []channeltypes.PacketSequence{channeltypes.NewPacketSequence("transfer", "channel-1", 73)}, gs.ChannelGenesis.SendSequences)
}

func TestIBCMixedSequenceExport(t *testing.T) {
	a := newPQCChain(t).app
	ctx := a.NewNextBlockContext(tmproto.Header{})
	a.IBCKeeper.ChannelKeeper.SetChannel(ctx, "transfer", "channel-1", channeltypes.Channel{State: channeltypes.OPEN})
	a.IBCKeeper.ChannelKeeper.SetNextSequenceSend(ctx, "transfer", "channel-1", 73)
	a.IBCKeeper.ClientKeeper.SetClientState(ctx, "07-tendermint-1", &ibctm.ClientState{ChainId: "other-1"})
	a.IBCKeeper.ChannelKeeperV2.SetNextSequenceSend(ctx, "07-tendermint-1", 11)
	state, err := a.ModuleManager().ExportGenesisForModules(ctx, a.AppCodec(), []string{"ibc"})
	require.NoError(t, err)
	var gs ibctypes.GenesisState
	require.NoError(t, a.AppCodec().UnmarshalJSON(state["ibc"], &gs))
	require.Equal(t, []channeltypes.PacketSequence{channeltypes.NewPacketSequence("transfer", "channel-1", 73)}, gs.ChannelGenesis.SendSequences)
	require.Len(t, gs.ChannelV2Genesis.SendSequences, 1)
	require.EqualValues(t, 11, gs.ChannelV2Genesis.SendSequences[0].Sequence)
}

// Exercise both changes at the governance boundary. Corruption in a later
// channel must leave the preceding sequence and SLH activation untouched.
func TestIBCAndSLHUpgradeBoundary(t *testing.T) {
	a := newPQCChain(t).app
	ctx := a.NewNextBlockContext(tmproto.Header{ChainID: "policy-test", Height: 20}).WithHeaderInfo(header.Info{Height: 20})
	ctx = ctx.WithConsensusParams(a.GetConsensusParams(ctx))
	marker := []byte("vota/pqcauth/validation/slh-dsa-sha2-128s/ibc-v11.3.0")
	ctx.KVStore(a.GetKey(upgradetypes.StoreKey)).Delete(marker)
	plan := upgradetypes.Plan{Name: app.PQCSLHUpgradeName, Height: 21}
	require.NoError(t, a.UpgradeKeeper.ScheduleUpgrade(ctx, plan))
	ctx = ctx.WithBlockHeight(plan.Height).WithHeaderInfo(header.Info{Height: plan.Height})
	k := a.IBCKeeper.ChannelKeeper
	store := ctx.KVStore(a.GetKey("ibc"))
	for i, port := range []string{"transfer", "icahost"} {
		id := channeltypes.FormatChannelIdentifier(uint64(i))
		k.SetChannel(ctx, port, id, channeltypes.Channel{State: channeltypes.OPEN})
		store.Set([]byte("nextSequenceSend//"+id), sdk.Uint64ToBigEndian(uint64(90+i)))
	}
	for _, bad := range []string{"nextSequenceSend//channel-1", "nextSequenceSend//channel-9", "nextSequenceSend//07-tendermint-1"} {
		failed, _ := ctx.CacheContext()
		partial := failed.KVStore(a.GetKey("ibc"))
		if bad == "nextSequenceSend//channel-1" {
			partial.Delete([]byte(bad))
		} else {
			partial.Set([]byte(bad), sdk.Uint64ToBigEndian(7))
		}
		_, err := a.PreBlocker(failed, nil)
		require.ErrorContains(t, err, "IBC")
		require.True(t, partial.Has([]byte("nextSequenceSend//channel-0")))
		require.False(t, partial.Has(host.NextSequenceSendKey("transfer", "channel-0")))
		require.False(t, failed.KVStore(a.GetKey(upgradetypes.StoreKey)).Has(marker))
		require.Zero(t, a.PQCAuthKeeper.GetParams(failed).SlhVerificationGasFloor)
	}
	_, err := a.PreBlocker(ctx, nil)
	require.NoError(t, err)
	require.True(t, ctx.KVStore(a.GetKey(upgradetypes.StoreKey)).Has(marker))
	require.Positive(t, a.PQCAuthKeeper.GetParams(ctx).SlhVerificationGasFloor)
	require.Equal(t, sdk.Uint64ToBigEndian(90), store.Get(host.NextSequenceSendKey("transfer", "channel-0")))
	require.Equal(t, sdk.Uint64ToBigEndian(91), store.Get(host.NextSequenceSendKey("icahost", "channel-1")))
}

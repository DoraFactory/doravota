// Package ibc113 moves v1.2.0's shared send sequences to ibc-go v11.3.0.
// Both dependencies report IBC core consensus version 8.
package ibc113

import (
	"fmt"
	"strings"

	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	clienttypes "github.com/cosmos/ibc-go/v11/modules/core/02-client/types"
	clientv2 "github.com/cosmos/ibc-go/v11/modules/core/02-client/v2/types"
	channeltypes "github.com/cosmos/ibc-go/v11/modules/core/04-channel/types"
	channelv2 "github.com/cosmos/ibc-go/v11/modules/core/04-channel/v2/types"
	host "github.com/cosmos/ibc-go/v11/modules/core/24-host"
	hostv2 "github.com/cosmos/ibc-go/v11/modules/core/24-host/v2"
	ibckeeper "github.com/cosmos/ibc-go/v11/modules/core/keeper"
)

// MigrateSendSequences validates every source before writing. Packet commitments,
// acknowledgements, receipts, and receive/ack sequences keep their original keys.
func MigrateSendSequences(ctx sdk.Context, key *storetypes.KVStoreKey, k *ibckeeper.Keeper) error {
	store := ctx.KVStore(key)
	ports := make(map[string]string)
	var invalid error
	k.ChannelKeeper.IterateChannels(ctx, func(ch channeltypes.IdentifiedChannel) bool {
		_, duplicate := ports[ch.ChannelId]
		if duplicate || !channeltypes.IsValidChannelID(ch.ChannelId) || store.Has(host.FullClientStateKey(ch.ChannelId)) {
			invalid = fmt.Errorf("ambiguous IBC channel %q", ch.ChannelId)
			return true
		}
		ports[ch.ChannelId] = ch.PortId
		return false
	})
	if invalid != nil {
		return invalid
	}

	moves, err := collectMoves(store, ports)
	if err != nil {
		return err
	}
	for _, m := range moves {
		store.Set(m.destination, m.value)
		store.Delete(m.source)
		if m.channel != "" {
			store.Delete([]byte(m.channel + "alias"))
			store.Delete(host.FullClientKey(m.channel, clientv2.CounterpartyKey()))
		}
	}
	return nil
}

type move struct {
	source, destination, value []byte
	channel                    string
}

func collectMoves(store storetypes.KVStore, ports map[string]string) ([]move, error) {
	var moves []move
	// The old prefix already ended in a slash before the separator was appended.
	const prefix = host.KeyNextSeqSendPrefix + "/"
	it := storetypes.KVStorePrefixIterator(store, []byte(prefix))
	defer it.Close()
	for ; it.Valid(); it.Next() {
		path := string(it.Key())
		id, legacy := strings.CutPrefix(path, prefix+"/")
		value := it.Value()
		if !legacy || len(value) != 8 || sdk.BigEndianToUint64(value) == 0 {
			return nil, fmt.Errorf("invalid or already migrated IBC send sequence %q", path)
		}
		m := move{source: []byte(path), value: append([]byte(nil), value...)}
		if port, found := ports[id]; found {
			// Vota has no v2 transfer route. Never retire an alias if its
			// packet still requires acknowledgement, timeout or a callback.
			for _, prefix := range [][]byte{hostv2.PacketCommitmentPrefixKey(id), channelv2.AsyncPacketPrefixKey(id)} {
				pending := storetypes.KVStorePrefixIterator(store, prefix)
				found := pending.Valid()
				pending.Close()
				if found {
					return nil, fmt.Errorf("unsettled IBC v2 alias packets for %q", id)
				}
			}
			m.destination = host.NextSequenceSendKey(port, id)
			m.channel = id
			delete(ports, id)
		} else {
			// Genuine v2 clients use a client identifier, never a v1 alias.
			if _, _, err := clienttypes.ParseClientIdentifier(id); err != nil || !store.Has(host.FullClientStateKey(id)) {
				return nil, fmt.Errorf("orphaned IBC send sequence %q", path)
			}
			m.destination = hostv2.NextSequenceSendKey(id)
		}
		if store.Has(m.destination) {
			return nil, fmt.Errorf("mixed IBC send sequence layout for %q", id)
		}
		moves = append(moves, m)
	}
	if len(ports) != 0 {
		return nil, fmt.Errorf("missing %d IBC send sequences", len(ports))
	}
	return moves, nil
}

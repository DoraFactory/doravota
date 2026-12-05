package ante

import (
	"context"
	"math"
	"slices"
	"testing"

	pqccrypto "github.com/DoraFactory/doravota/x/pqcauth/crypto"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
	"github.com/cosmos/cosmos-sdk/client"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	txtypes "github.com/cosmos/cosmos-sdk/types/tx"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

type simulationSizePriceKeeper struct {
	accountKeeperMock
	price uint64
}

func (k simulationSizePriceKeeper) GetParams(context.Context) authtypes.Params {
	return authtypes.Params{TxSizeCostPerByte: k.price}
}

func TestSimulationSizeChargeMatchesTxRaw(t *testing.T) {
	ctx, keeper, accounts, config, _ := setupAnteTest(t)
	owner := accounts.account.GetAddress().String()
	full := &types.ExtensionPQCAuth{FormatVersion: types.FormatVersionV1}
	for i, algo := range []types.Algorithm{types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S, types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S, types.Algorithm_ALGORITHM_ML_DSA_65} {
		a, err := types.CryptoAlgorithm(algo)
		require.NoError(t, err)
		_, size, err := pqccrypto.Sizes(a)
		require.NoError(t, err)
		full.Signatures = append(full.Signatures, types.SignerPQCSignature{
			Signer: owner, SignerIndex: uint32(127 + i), KeyId: uint64(16383 + i),
			Algorithm: algo, PolicyVersion: math.MaxUint64, Signature: make([]byte, size),
		})
	}
	// The third entry grows the payload, Any, and TxBody past 2^14.
	partial := &types.ExtensionPQCAuth{FormatVersion: full.FormatVersion, Signatures: full.Signatures[:2]}
	require.Less(t, partial.Size(), 1<<14)
	require.Greater(t, full.Size(), 1<<14)
	builder := config.NewTxBuilder()
	require.NoError(t, builder.SetMsgs(&types.MsgSetProtection{Owner: owner}))
	encode := func(ext *types.ExtensionPQCAuth, padding int) []byte {
		t.Helper()
		options := builder.(client.ExtendedTxBuilder)
		options.SetExtensionOptions()
		if ext != nil {
			opt, err := codectypes.NewAnyWithValue(ext)
			require.NoError(t, err)
			options.SetExtensionOptions(opt)
		}
		bz, err := config.TxEncoder()(builder.GetTx())
		require.NoError(t, err)
		var raw txtypes.TxRaw
		require.NoError(t, raw.Unmarshal(bz))
		if ext == partial && padding > 0 {
			// A TxBody length prefix can be nonminimal even with a canonical Any.
			// This already-paid byte disappears when replacing the partial option.
			for offset := 0; offset < len(raw.BodyBytes); {
				field, _, n := protowire.ConsumeField(raw.BodyBytes[offset:])
				require.Positive(t, n)
				if field == 1023 {
					_, _, tagLen := protowire.ConsumeTag(raw.BodyBytes[offset:])
					_, lengthLen := protowire.ConsumeVarint(raw.BodyBytes[offset+tagLen:])
					end := offset + tagLen + lengthLen
					raw.BodyBytes[end-1] |= 0x80
					raw.BodyBytes = slices.Insert(raw.BodyBytes, end, byte(0))
					break
				}
				offset += n
			}
		}
		if padding > 0 {
			// Noncritical unknown field preserved in the original signing body.
			raw.BodyBytes = protowire.AppendTag(raw.BodyBytes, 1024, protowire.BytesType)
			raw.BodyBytes = protowire.AppendBytes(raw.BodyBytes, make([]byte, padding))
		}
		bz, err = raw.Marshal()
		require.NoError(t, err)
		return bz
	}
	const descriptor = "simulated pqcauth transaction bytes"
	for _, padding := range []int{0, 1 << 14} {
		complete := encode(full, padding)
		for _, ext := range []*types.ExtensionPQCAuth{nil, partial} {
			present := encode(ext, padding)
			tx, err := config.TxDecoder()(present)
			require.NoError(t, err)
			delta := uint64(len(complete) - len(present))
			for _, price := range []uint64{0, 91, math.MaxUint64/uint64(len(complete)) + 1, math.MaxUint64} {
				meter := newRecordingGasMeter()
				d := NewVerifyPQCDecorator(keeper, simulationSizePriceKeeper{accounts, price})
				err := d.chargeMissingExtensionBytes(ctx.WithGasMeter(meter).WithTxBytes(present), tx, ext, full)
				if price > math.MaxUint64/uint64(len(complete)) {
					require.ErrorIs(t, err, types.ErrInvalidParams)
					require.Empty(t, meter.chargesFor(descriptor))
					continue
				}
				require.NoError(t, err)
				require.Equal(t, []gasCharge{{amount: price * delta, descriptor: descriptor}}, meter.chargesFor(descriptor))
			}
		}
	}
}

package ante

import (
	"bytes"
	"math"
	"strings"
	"testing"

	"github.com/DoraFactory/doravota/x/pqcauth/types"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/stretchr/testify/require"
)

func TestFixedExtensionCaps(t *testing.T) {
	p := types.DefaultParams()
	for _, count := range []uint32{2, types.MaxPQCSigners, types.MaxPQCSigners + 1} {
		ext := types.ExtensionPQCAuth{FormatVersion: types.FormatVersionV1}
		for i := uint32(0); i < count; i++ {
			e := validExtensionEntry()
			e.Signer = strings.Repeat("x", 1023)
			e.SignerIndex, e.KeyId, e.PolicyVersion = math.MaxUint32-count+1+i, math.MaxUint64, math.MaxUint64
			ext.Signatures = append(ext.Signatures, e)
		}
		tx := extensionOptionsTxStub{critical: []*codectypes.Any{encodedExtension(t, ext)}}
		_, found, err := ExtractExtension(tx, p)
		if count <= types.MaxPQCSigners {
			require.NoError(t, err)
			require.True(t, found)
		} else {
			require.ErrorContains(t, err, "too many PQC signer")
		}
	}
	tx := extensionOptionsTxStub{critical: []*codectypes.Any{{TypeUrl: types.ExtensionPQCAuthTypeURL, Value: make([]byte, types.MaxPQCAuthBytes+1)}}}
	_, _, err := ExtractExtension(tx, p)
	require.ErrorContains(t, err, "exceeds size limit")
}

func TestEightSLHSignaturesFitOperationalExtension(t *testing.T) {
	p := types.DefaultParams()
	ext := types.ExtensionPQCAuth{FormatVersion: types.FormatVersionV1}
	for i := uint32(0); i < types.MaxPQCSigners; i++ {
		entry := validExtensionEntry()
		entry.Signer = sdk.AccAddress(bytes.Repeat([]byte{byte(i + 1)}, 20)).String()
		entry.SignerIndex = i
		entry.KeyId, entry.PolicyVersion = math.MaxUint64, math.MaxUint64
		entry.Algorithm = types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S
		entry.Signature = make([]byte, 7856)
		ext.Signatures = append(ext.Signatures, entry)
	}
	option := encodedExtension(t, ext)
	require.LessOrEqual(t, len(option.Value), int(types.MaxPQCAuthBytes))
	tx := extensionOptionsTxStub{critical: []*codectypes.Any{option}}
	_, _, err := ExtractExtension(tx, p)
	require.ErrorIs(t, err, types.ErrUnsupportedAlgorithm)
	p.SlhVerificationGasFloor = 25_000
	_, found, err := ExtractExtension(tx, p)
	require.NoError(t, err)
	require.True(t, found)
}

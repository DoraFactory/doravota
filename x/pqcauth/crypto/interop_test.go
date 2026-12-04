package pqccrypto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/stretchr/testify/require"
)

func vectorBytes(t *testing.T, value string) []byte {
	t.Helper()
	bz, err := hex.DecodeString(value)
	require.NoError(t, err)
	return bz
}

func TestIndependentSLHSignDoc(t *testing.T) {
	var v struct{ Domain, Seed, Random, Message, PK, SK, Signature, Deterministic string }
	raw, err := os.ReadFile("testdata/slh-pqcauth-sign-doc.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &v))
	pk, sk, err := GenerateKey(AlgorithmSLHDSASHA2128s, bytes.NewReader(vectorBytes(t, v.Seed)))
	require.NoError(t, err)
	require.Equal(t, vectorBytes(t, v.SK), sk)
	require.Equal(t, vectorBytes(t, v.PK), pk)
	msg, domain := vectorBytes(t, v.Message), []byte(v.Domain)
	for _, tc := range []struct {
		random    []byte
		signature string
	}{{vectorBytes(t, v.Random), v.Signature}, {pk[:16], v.Deterministic}} {
		expected := vectorBytes(t, tc.signature)
		require.NoError(t, Verify(AlgorithmSLHDSASHA2128s, pk, msg, domain, expected))
		sig, err := signSLH(sk, msg, domain, bytes.NewReader(tc.random))
		require.NoError(t, err)
		require.Equal(t, expected, sig)
	}
}

func TestSLHExternalPureACVP(t *testing.T) {
	var vectors struct {
		Cases []struct {
			Mode, SK, PK, Message, Context, AdditionalRandomness, Signature string
			TestPassed                                                      bool
			TcID                                                            int
		}
	}
	raw, err := os.ReadFile("testdata/slh-acvp.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.Len(t, vectors.Cases, 3)
	for _, v := range vectors.Cases {
		msg := slhdsa.NewMessage(vectorBytes(t, v.Message))
		ctx, signature := vectorBytes(t, v.Context), vectorBytes(t, v.Signature)
		if v.Mode == "sigGen" {
			sk, err := decodeSLHPrivateKey(vectorBytes(t, v.SK))
			require.NoError(t, err)
			actual, err := slhdsa.SignRandomized(sk, bytes.NewReader(vectorBytes(t, v.AdditionalRandomness)), msg, ctx)
			require.NoError(t, err)
			require.Equal(t, signature, actual)
		} else {
			pk := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
			require.NoError(t, pk.UnmarshalBinary(vectorBytes(t, v.PK)))
			require.Equal(t, v.TestPassed, slhdsa.Verify(&pk, msg, signature, ctx), "ACVP tcId %d", v.TcID)
		}
	}
}

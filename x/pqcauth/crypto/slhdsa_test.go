package pqccrypto

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/stretchr/testify/require"
)

// ACVP SLH-DSA keyGen, SHA2-128s, tgId=1/tcId=1 from CIRCL v1.6.5 testdata.
func TestSLHKeyEncoding(t *testing.T) {
	material, err := hex.DecodeString("AC379F047FAAB2004F3AE32350AC9A3D829FFF0AA59E956A87F3971C4D58E7100566D240CC519834322EAFBCC73C79F5")
	require.NoError(t, err)
	wantPub, err := hex.DecodeString("0566D240CC519834322EAFBCC73C79F5A4B84F02E8BF0CBD54017B2D3C494B57")
	require.NoError(t, err)
	pub, priv, err := GenerateKey(AlgorithmSLHDSASHA2128s, bytes.NewReader(material))
	require.NoError(t, err)
	require.Equal(t, wantPub, pub)
	require.Equal(t, append(material, wantPub[16:]...), priv)
	derived, err := PublicKeyFromPrivate(AlgorithmSLHDSASHA2128s, priv)
	require.NoError(t, err)
	require.Equal(t, pub, derived)
	priv[len(priv)-1] ^= 1
	_, err = PublicKeyFromPrivate(AlgorithmSLHDSASHA2128s, priv)
	require.ErrorIs(t, err, ErrInvalidPrivateKey)
	_, _, err = GenerateKey(AlgorithmSLHDSASHA2128s, bytes.NewReader(material[:47]))
	require.Error(t, err)
}

func TestSLHPureEnvelope(t *testing.T) {
	const algorithm = AlgorithmSLHDSASHA2128s
	pub, priv, err := GenerateKey(algorithm, bytes.NewReader(make([]byte, 48)))
	require.NoError(t, err)
	doc, domain := []byte("canonical document"), []byte("domain")
	// FIPS 205 deterministic signing uses PK.seed for the hedging input.
	sig, err := signSLH(priv, doc, domain, bytes.NewReader(pub[:16]))
	require.NoError(t, err)
	require.Len(t, sig, 7856)
	key := slhdsa.PrivateKey{ID: slhdsa.SHA2_128s}
	require.NoError(t, key.UnmarshalBinary(priv))
	oracle, err := slhdsa.SignDeterministic(&key, slhdsa.NewMessage(append([]byte("\x00\x06domain"), doc...)), nil)
	require.NoError(t, err)
	require.Equal(t, oracle, sig)
	require.NoError(t, Verify(algorithm, pub, doc, domain, sig))
	require.ErrorIs(t, Verify(algorithm, pub, doc, []byte("other"), sig), ErrInvalidSignature)
	require.ErrorIs(t, Verify(algorithm, pub, doc, domain, sig[:3309]), ErrInvalidSignature)
	require.ErrorIs(t, Verify(algorithm, pub, doc, domain, append(bytes.Clone(sig), 0)), ErrInvalidSignature)
	require.ErrorIs(t, Verify(algorithm, pub[:31], doc, domain, sig), ErrInvalidPublicKey)
	sig[len(sig)-1] ^= 1
	require.ErrorIs(t, Verify(algorithm, pub, doc, domain, sig), ErrInvalidSignature)
}

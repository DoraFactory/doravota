package pqccrypto

import (
	"bytes"
	"io"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	slhPublicKeySize   = 32
	slhPrivateKeySize  = 64
	slhKeyMaterialSize = 48
	slhSignatureSize   = 7856
)

func generateSLHKey(entropy io.Reader) ([]byte, []byte, error) {
	pub, priv, err := slhdsa.GenerateKey(entropy, slhdsa.SHA2_128s)
	if err != nil {
		return nil, nil, err
	}
	pk, err := pub.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	sk, err := priv.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return pk, sk, nil
}

// Recompute PK.root from the three encoded KeyGen inputs. CIRCL's private
// key unmarshaller only decodes the stored root and cannot check consistency.
func decodeSLHPrivateKey(encoded []byte) (*slhdsa.PrivateKey, error) {
	if len(encoded) != slhPrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	pub, priv, err := slhdsa.GenerateKey(bytes.NewReader(encoded[:slhKeyMaterialSize]), slhdsa.SHA2_128s)
	if err != nil {
		return nil, err
	}
	pk, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pk, encoded[slhPrivateKeySize-slhPublicKeySize:]) {
		return nil, ErrInvalidPrivateKey
	}
	return &priv, nil
}

func signSLH(privateKey, message, context []byte, entropy io.Reader) ([]byte, error) {
	if len(context) > MaxContextSize {
		return nil, ErrContextTooLarge
	}
	key, err := decodeSLHPrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	msg := slhdsa.NewMessage(domainSeparatedMessage(message, context))
	// CIRCL reads 16 hedging bytes (OS randomness when entropy is nil).
	return slhdsa.SignRandomized(key, entropy, msg, nil)
}

func verifySLH(publicKey, message, context, signature []byte) error {
	if len(publicKey) != slhPublicKeySize {
		return ErrInvalidPublicKey
	}
	if len(signature) != slhSignatureSize {
		return ErrInvalidSignature
	}
	key := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	if err := key.UnmarshalBinary(publicKey); err != nil {
		return ErrInvalidPublicKey
	}
	msg := slhdsa.NewMessage(domainSeparatedMessage(message, context))
	if !slhdsa.Verify(&key, msg, signature, nil) {
		return ErrInvalidSignature
	}
	return nil
}

package pqccrypto

import (
	"errors"
	"fmt"
	"io"

	cmtmldsa65 "github.com/cometbft/cometbft/crypto/mldsa65"
)

// Algorithm is the wire-level identifier of a post-quantum signature algorithm.
// Values are append-only once they are enabled on a network.
type Algorithm uint32

const (
	AlgorithmUnspecified    Algorithm = 0
	AlgorithmMLDSA65        Algorithm = 1
	AlgorithmSLHDSASHA2128s Algorithm = 2
)

const MaxContextSize = 255

const MaxSignatureSize = slhSignatureSize

func ValidSignatureSize(size int) bool {
	return size == cmtmldsa65.SignatureSize || size == slhSignatureSize
}

var (
	ErrUnsupportedAlgorithm = errors.New("unsupported PQC signature algorithm")
	ErrInvalidPublicKey     = errors.New("invalid PQC public key")
	ErrInvalidPrivateKey    = errors.New("invalid PQC private key")
	ErrInvalidSignature     = errors.New("invalid PQC signature")
	ErrContextTooLarge      = errors.New("PQC signature context exceeds 255 bytes")
)

// Sizes returns the canonical public-key and signature sizes for algorithm.
func Sizes(algorithm Algorithm) (publicKeySize int, signatureSize int, err error) {
	switch algorithm {
	case AlgorithmMLDSA65:
		return cmtmldsa65.PubKeySize, cmtmldsa65.SignatureSize, nil
	case AlgorithmSLHDSASHA2128s:
		return slhPublicKeySize, slhSignatureSize, nil
	default:
		return 0, 0, fmt.Errorf("%w: %d", ErrUnsupportedAlgorithm, algorithm)
	}
}

// PrivateKeySize returns the canonical encoded private-key size for algorithm.
func PrivateKeySize(algorithm Algorithm) (int, error) {
	switch algorithm {
	case AlgorithmMLDSA65:
		return cmtmldsa65.PrivKeySize, nil
	case AlgorithmSLHDSASHA2128s:
		return slhPrivateKeySize, nil
	default:
		return 0, fmt.Errorf("%w: %d", ErrUnsupportedAlgorithm, algorithm)
	}
}

// Verify validates a detached post-quantum signature. It performs strict
// length checks before entering the cryptographic library so malformed
// transaction data cannot trigger unchecked slice access.
func Verify(algorithm Algorithm, publicKey, message, context, signature []byte) error {
	if len(context) > MaxContextSize {
		return ErrContextTooLarge
	}

	switch algorithm {
	case AlgorithmMLDSA65:
		return verifyMLDSA65(publicKey, message, context, signature)
	case AlgorithmSLHDSASHA2128s:
		return verifySLH(publicKey, message, context, signature)
	default:
		return fmt.Errorf("%w: %d", ErrUnsupportedAlgorithm, algorithm)
	}
}

// GenerateKey reads from the OS random source when entropy is nil.
func GenerateKey(algorithm Algorithm, entropy io.Reader) (publicKey, privateKey []byte, err error) {
	switch algorithm {
	case AlgorithmMLDSA65:
		return GenerateMLDSA65Key(entropy)
	case AlgorithmSLHDSASHA2128s:
		return generateSLHKey(entropy)
	default:
		return nil, nil, fmt.Errorf("%w: %d", ErrUnsupportedAlgorithm, algorithm)
	}
}

// Sign applies the PQCAuth envelope and the algorithm's production signing mode.
func Sign(algorithm Algorithm, privateKey, message, context []byte) ([]byte, error) {
	switch algorithm {
	case AlgorithmMLDSA65:
		return SignMLDSA65(privateKey, message, context, false)
	case AlgorithmSLHDSASHA2128s:
		return signSLH(privateKey, message, context, nil)
	default:
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedAlgorithm, algorithm)
	}
}

func PublicKeyFromPrivate(algorithm Algorithm, privateKey []byte) ([]byte, error) {
	switch algorithm {
	case AlgorithmMLDSA65:
		return MLDSA65PublicKeyFromPrivate(privateKey)
	case AlgorithmSLHDSASHA2128s:
		key, err := decodeSLHPrivateKey(privateKey)
		if err != nil {
			return nil, err
		}
		return key.PublicKey().MarshalBinary()
	default:
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedAlgorithm, algorithm)
	}
}

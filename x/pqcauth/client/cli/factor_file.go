package cli

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"

	pqccrypto "github.com/DoraFactory/doravota/x/pqcauth/crypto"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
	cmttypes "github.com/cometbft/cometbft/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const factorFormat = "doravota/pqcauth/keygen-material/v1"
const maxFactorFileBytes = 16 << 10

// All fields identifying the key are authenticated, including its intended use.
type factorIdentity struct {
	Format        string `json:"format"`
	AlgorithmName string `json:"algorithm"`
	Owner         string `json:"owner"`
	Role          string `json:"role"`
	ChainID       string `json:"chain_id"`
	NetworkID     []byte `json:"network_id"`
	Public        []byte `json:"public_key_base64"`
}

type factorFile struct {
	Identity   factorIdentity `json:"identity"`
	Salt       []byte         `json:"salt"`
	Nonce      []byte         `json:"nonce"`
	Ciphertext []byte         `json:"ciphertext"`
}

func (id factorIdentity) validateBinding() error {
	addr, err := sdk.AccAddressFromBech32(id.Owner)
	if err != nil || addr.String() != id.Owner {
		return errors.New("factor owner must be a canonical account address")
	}
	if _, err := parseKeyRole(id.Role); err != nil {
		return err
	}
	if id.ChainID == "" || len(id.ChainID) > cmttypes.MaxChainIDLen || len(id.NetworkID) < 16 || len(id.NetworkID) > 64 {
		return errors.New("invalid chain ID or PQCAuth network ID")
	}
	return nil
}

func keyMaterialSize(algorithm types.Algorithm) (int, error) {
	switch algorithm {
	case types.Algorithm_ALGORITHM_ML_DSA_65:
		return 32, nil
	case types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S:
		return 48, nil
	default:
		return 0, types.ErrUnsupportedAlgorithm
	}
}

// v1 uses fixed KDF costs matching the SDK armor's Argon2id parameters. File
// inputs cannot select the memory, iteration count, or parallelism.
func factorCipher(password string, salt []byte) (cipher.AEAD, error) {
	key := argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, chacha20poly1305.KeySize)
	defer clear(key)
	return chacha20poly1305.NewX(key)
}

func sealFactor(id factorIdentity, material []byte, password string, peer *string) ([]byte, error) {
	algorithm, err := parseAlgorithm(id.AlgorithmName)
	if err != nil {
		return nil, err
	}
	switch algorithm {
	case types.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S:
		return sealSignerFactor(id, material, password, peer)
	case types.Algorithm_ALGORITHM_ML_DSA_65:
		return sealLegacyFactor(id, material, password)
	default:
		return nil, types.ErrUnsupportedAlgorithm
	}
}

func sealLegacyFactor(id factorIdentity, material []byte, password string) ([]byte, error) {
	file := factorFile{Identity: id, Salt: make([]byte, 16), Nonce: make([]byte, chacha20poly1305.NonceSizeX)}
	if _, err := rand.Read(file.Salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(file.Nonce); err != nil {
		return nil, err
	}
	aead, err := factorCipher(password, file.Salt)
	if err != nil {
		return nil, err
	}
	aad, err := json.Marshal(id)
	if err != nil {
		return nil, err
	}
	file.Ciphertext = aead.Seal(nil, file.Nonce, material, aad)
	return json.MarshalIndent(file, "", "  ")
}

type fileFactor struct {
	identity          factorIdentity
	algorithm         types.Algorithm
	material, private []byte
	peerFingerprint   *string
}

func (f *fileFactor) close() {
	clear(f.material)
	clear(f.private)
	f.material = nil
	f.private = nil
}

func openFactor(data []byte, password string) (*fileFactor, error) {
	var header map[string]json.RawMessage
	if len(data) > maxFactorFileBytes || json.Unmarshal(data, &header) != nil {
		return nil, errors.New("invalid or unsupported encrypted factor file")
	}
	if _, ok := header["v"]; ok {
		return openSignerFactor(header, password)
	}
	var file factorFile
	if json.Unmarshal(data, &file) != nil || file.Identity.Format != factorFormat {
		return nil, errors.New("invalid or unsupported encrypted factor file")
	}
	id := file.Identity
	if err := id.validateBinding(); err != nil {
		return nil, err
	}
	algorithm, err := parseAlgorithm(id.AlgorithmName)
	if err != nil {
		return nil, err
	}
	size, err := keyMaterialSize(algorithm)
	if err != nil {
		return nil, err
	}
	ca, err := types.CryptoAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}
	pubSize, _, err := pqccrypto.Sizes(ca)
	if err != nil {
		return nil, err
	}
	if len(id.Public) != pubSize || len(file.Salt) != 16 || len(file.Nonce) != chacha20poly1305.NonceSizeX || len(file.Ciphertext) != size+chacha20poly1305.Overhead {
		return nil, errors.New("invalid encrypted factor lengths")
	}
	aad, err := json.Marshal(id)
	if err != nil {
		return nil, err
	}
	aead, err := factorCipher(password, file.Salt)
	if err != nil {
		return nil, err
	}
	material, err := aead.Open(nil, file.Nonce, file.Ciphertext, aad)
	if err != nil {
		return nil, errors.New("incorrect password or damaged factor file")
	}
	pub, priv, err := pqccrypto.GenerateKey(ca, bytes.NewReader(material))
	if err != nil || !bytes.Equal(pub, id.Public) {
		clear(material)
		clear(priv)
		return nil, errors.New("factor key material does not match stored public key")
	}
	return &fileFactor{identity: id, algorithm: algorithm, material: material, private: priv}, nil
}

func (f *fileFactor) Algorithm() types.Algorithm { return f.algorithm }
func (f *fileFactor) PublicKey(ctx context.Context) ([]byte, error) {
	return bytes.Clone(f.identity.Public), ctx.Err()
}

func (f *fileFactor) Sign(ctx context.Context, message, domain []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id := f.identity
	var owner, chain string
	var network []byte
	var role types.KeyRole
	switch string(domain) {
	case types.TxSignatureContext:
		var doc types.PQCSignDocV1
		if err := doc.Unmarshal(message); err != nil {
			return nil, err
		}
		if doc.Algorithm != f.algorithm {
			return nil, types.ErrUnsupportedAlgorithm
		}
		owner, chain, network, role = doc.Signer, doc.ChainId, doc.NetworkId, types.KeyRole_KEY_ROLE_SIGNING
	case types.RecoverySignatureContext:
		var doc types.RecoverySignDocV1
		if err := doc.Unmarshal(message); err != nil {
			return nil, err
		}
		if doc.Signer != doc.Owner {
			return nil, errors.New("recovery signer does not match owner")
		}
		owner, chain, network, role = doc.Owner, doc.ChainId, doc.NetworkId, types.KeyRole_KEY_ROLE_RECOVERY
	case types.RegisterProofContext, types.RotateProofContext, types.RotateRecoveryContext, types.RecoveryKeyProofContext:
		var doc types.KeyProofDocV1
		if err := doc.Unmarshal(message); err != nil {
			return nil, err
		}
		expected, err := proofContext(doc.Purpose, doc.Role)
		if err != nil || !bytes.Equal(expected, domain) || doc.Algorithm != f.algorithm || !bytes.Equal(doc.PublicKey, id.Public) {
			return nil, errors.New("proof does not match factor key or purpose")
		}
		owner, chain, network, role = doc.Owner, doc.ChainId, doc.NetworkId, doc.Role
	default:
		return nil, errors.New("unknown PQCAuth signing domain")
	}
	expectedRole, err := parseKeyRole(id.Role)
	if err != nil || owner != id.Owner || chain != id.ChainID || !bytes.Equal(network, id.NetworkID) || role != expectedRole {
		return nil, errors.New("factor file does not match the signer, chain, network or key role")
	}
	ca, err := types.CryptoAlgorithm(f.algorithm)
	if err != nil {
		return nil, err
	}
	return pqccrypto.Sign(ca, f.private, message, domain)
}

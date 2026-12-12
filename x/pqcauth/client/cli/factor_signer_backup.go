package cli

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	pqcclient "github.com/DoraFactory/doravota/x/pqcauth/client"
	pqccrypto "github.com/DoraFactory/doravota/x/pqcauth/crypto"
	"github.com/DoraFactory/doravota/x/pqcauth/types"
)

const signerBackupKDF = "PBKDF2-SHA256-600000"

type signerBase64 []byte

func (v *signerBase64) UnmarshalJSON(raw []byte) error {
	var encoded string
	if err := json.Unmarshal(raw, &encoded); err != nil {
		return err
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != encoded {
		return errors.New("invalid base64 in Signer backup")
	}
	*v = decoded
	return nil
}

// Plain backups use Signer's v5 (ML) or v6 (SLH) seed representation.
type plainSignerBackup struct {
	Version     int          `json:"v"`
	Format      string       `json:"format"`
	Algorithm   int          `json:"algorithm,omitempty"`
	Owner       string       `json:"owner"`
	Chain       string       `json:"chain_id"`
	Network     signerBase64 `json:"network_id"`
	Role        string       `json:"role"`
	Fingerprint string       `json:"public_key_sha256"`
	Peer        *string      `json:"peer_sha256"`
	Seed        signerBase64 `json:"seed"`
}

func marshalPlainFactor(id factorIdentity, seed []byte, peer *string) ([]byte, error) {
	b := plainSignerBackup{Version: 5, Format: id.AlgorithmName + "-plaintext-seed", Owner: id.Owner, Chain: id.ChainID,
		Network: id.NetworkID, Role: id.Role, Fingerprint: pqcclient.PublicKeySHA256(id.Public), Peer: peer, Seed: seed}
	switch id.AlgorithmName {
	case slhName:
		b.Version, b.Algorithm = 6, 2
	case mlName:
	default:
		return nil, types.ErrUnsupportedAlgorithm
	}
	return json.MarshalIndent(b, "", "  ")
}

func openPlainFactor(data []byte, fields map[string]json.RawMessage) (*fileFactor, error) {
	var b plainSignerBackup
	err := json.Unmarshal(data, &b)
	defer clear(b.Seed)
	if err != nil {
		return nil, errors.New("invalid plaintext PQC key")
	}
	// Reject mixed plaintext/encrypted files and ambiguous version/algorithm combinations.
	names := []string{"v", "format", "owner", "chain_id", "network_id", "role", "public_key_sha256", "peer_sha256", "seed"}
	name := mlName
	switch {
	case b.Version == 5 && b.Algorithm == 0:
	case b.Version == 6 && b.Algorithm == 2:
		names = append(names, "algorithm")
		name = slhName
	default:
		return nil, types.ErrUnsupportedAlgorithm
	}
	if len(fields) != len(names) {
		return nil, errors.New("unexpected plaintext key fields")
	}
	for _, field := range names {
		if _, ok := fields[field]; !ok {
			return nil, errors.New("missing plaintext key field")
		}
	}
	id := factorIdentity{Format: factorFormat, AlgorithmName: name, Owner: b.Owner, Role: b.Role, ChainID: b.Chain, NetworkID: b.Network}
	if err := id.validateBinding(); err != nil {
		return nil, err
	}
	alg, err := parseAlgorithm(name)
	if err != nil {
		return nil, err
	}
	size, err := keyMaterialSize(alg)
	if err != nil {
		return nil, err
	}
	if b.Format != name+"-plaintext-seed" || len(b.Seed) != size || !signerFingerprint(b.Fingerprint) ||
		(b.Peer != nil && (!signerFingerprint(*b.Peer) || *b.Peer == b.Fingerprint)) {
		return nil, errors.New("invalid plaintext PQC key metadata")
	}
	ca, err := types.CryptoAlgorithm(alg)
	if err != nil {
		return nil, err
	}
	pub, priv, err := pqccrypto.GenerateKey(ca, bytes.NewReader(b.Seed))
	if err != nil || pqcclient.PublicKeySHA256(pub) != b.Fingerprint {
		clear(priv)
		return nil, errors.New("PQC key fingerprint mismatch")
	}
	id.Public = pub
	return &fileFactor{identity: id, algorithm: alg, material: bytes.Clone(b.Seed), private: priv, peerFingerprint: b.Peer, plaintext: true}, nil
}

type signerFactorBackup struct {
	Version           int             `json:"v"`
	Chain             string          `json:"chain_id"`
	Network           string          `json:"network_id"`
	Owner             string          `json:"owner"`
	Role              string          `json:"role"`
	PublicFingerprint string          `json:"public_key_sha256"`
	KDF               string          `json:"kdf"`
	Algorithm         types.Algorithm `json:"algorithm"`
	PeerFingerprint   *string         `json:"peer_sha256"`
	Salt              signerBase64    `json:"salt"`
	IV                signerBase64    `json:"iv"`
	Ciphertext        signerBase64    `json:"ct"`
}

// Signer authenticates the UTF-8 bytes of JSON.stringify on this ordered array.
// JSON.stringify leaves HTML characters and U+2028/U+2029 unescaped. Match
// escaped backslash pairs first so a literal "\u2028" remains literal.
func (b signerFactorBackup) aad() ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	err := enc.Encode([]any{b.Version, b.Chain, b.Network, b.Owner, b.Role, b.PublicFingerprint, b.KDF, b.Algorithm, b.PeerFingerprint})
	if err != nil {
		return nil, err
	}
	unescape := strings.NewReplacer(`\\`, `\\`, `\u2028`, "\u2028", `\u2029`, "\u2029")
	return []byte(unescape.Replace(strings.TrimSuffix(out.String(), "\n"))), nil
}

func signerFactorCipher(password string, salt []byte) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, password, salt, 600000, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Match Signer's new-password requirements when creating a portable backup.
// Reading existing files always uses the password supplied for that file.
func signerBackupPasswordOK(password string) bool {
	length := utf8.RuneCountInString(password)
	if !utf8.ValidString(password) || length < 15 || length > 128 ||
		strings.TrimFunc(password, func(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' }) != password {
		return false
	}
	var letter, digit, symbol bool
	for _, r := range password {
		switch {
		case unicode.IsControl(r):
			return false
		case r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z':
			letter = true
		case r >= '0' && r <= '9':
			digit = true
		case r >= '!' && r <= '~':
			symbol = true
		}
	}
	// Block common words padded with ASCII digits or punctuation. Compare
	// only the whole password and keep the original input for encryption.
	word := strings.TrimFunc(password, func(r rune) bool {
		return r >= ' ' && r <= '~' && !unicode.IsLetter(r)
	})
	switch strings.ToLower(word) {
	case "password", "passwordpassword", "qwerty", "qwertyuiop", "letmein", "welcome", "admin", "administrator",
		"iloveyou", "changeme", "abc", "abcdef", "abcdefgh", "dorafactory", "pqcsigner":
		return false
	}
	return letter && digit && symbol
}

func sealSignerFactor(id factorIdentity, material []byte, password string, peer *string) ([]byte, error) {
	algorithm, err := parseAlgorithm(id.AlgorithmName)
	if err != nil {
		return nil, err
	}
	b := signerFactorBackup{
		Version: 7, Algorithm: algorithm, KDF: signerBackupKDF,
		Chain: id.ChainID, Network: base64.StdEncoding.EncodeToString(id.NetworkID),
		Owner: id.Owner, Role: id.Role, PublicFingerprint: pqcclient.PublicKeySHA256(id.Public),
		PeerFingerprint: peer, Salt: make([]byte, 16), IV: make([]byte, 12),
	}
	if _, err := rand.Read(b.Salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(b.IV); err != nil {
		return nil, err
	}
	aead, err := signerFactorCipher(password, b.Salt)
	if err != nil {
		return nil, err
	}
	aad, err := b.aad()
	if err != nil {
		return nil, err
	}
	b.Ciphertext = aead.Seal(nil, b.IV, material, aad)
	return json.MarshalIndent(b, "", "  ")
}

func signerFingerprint(s string) bool {
	if len(s) != sha256.Size*2 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func openSignerFactor(fields map[string]json.RawMessage, password string) (*fileFactor, error) {
	// Require an explicit peer_sha256, including for independent (null) factors.
	// Exact field names also prevent Go's case-insensitive struct matching from
	// interpreting the same JSON differently from a browser.
	names := []string{"v", "chain_id", "network_id", "owner", "role", "public_key_sha256", "kdf", "algorithm", "peer_sha256", "salt", "iv", "ct"}
	if len(fields) != len(names) {
		return nil, errors.New("invalid Signer backup fields")
	}
	for _, name := range names {
		if _, ok := fields[name]; !ok {
			return nil, errors.New("invalid Signer backup fields")
		}
	}
	// Decode the effective fields exactly as JSON.parse does (last occurrence wins).
	data, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	var b signerFactorBackup
	if json.Unmarshal(data, &b) != nil || b.Version != 7 || b.KDF != signerBackupKDF {
		return nil, errors.New("unsupported Signer backup version, algorithm or KDF")
	}
	ca, err := types.CryptoAlgorithm(b.Algorithm)
	if err != nil {
		return nil, err
	}
	size, err := keyMaterialSize(b.Algorithm)
	if err != nil {
		return nil, err
	}
	network, err := base64.StdEncoding.Strict().DecodeString(b.Network)
	if err != nil || base64.StdEncoding.EncodeToString(network) != b.Network {
		return nil, errors.New("invalid Signer backup network ID")
	}
	id := factorIdentity{Format: factorFormat, AlgorithmName: algorithmName(b.Algorithm), ChainID: b.Chain, NetworkID: network, Owner: b.Owner, Role: b.Role}
	if err := id.validateBinding(); err != nil {
		return nil, err
	}
	if !signerFingerprint(b.PublicFingerprint) || b.PeerFingerprint != nil && (!signerFingerprint(*b.PeerFingerprint) || *b.PeerFingerprint == b.PublicFingerprint) {
		return nil, errors.New("invalid Signer backup key fingerprint")
	}
	if len(b.Salt) != 16 || len(b.IV) != 12 || len(b.Ciphertext) != size+16 {
		return nil, errors.New("invalid encrypted Signer backup lengths")
	}
	aad, err := b.aad()
	if err != nil {
		return nil, err
	}
	aead, err := signerFactorCipher(password, b.Salt)
	if err != nil {
		return nil, err
	}
	material, err := aead.Open(nil, b.IV, b.Ciphertext, aad)
	if err != nil {
		return nil, errors.New("incorrect password or damaged factor file")
	}
	pub, priv, err := pqccrypto.GenerateKey(ca, bytes.NewReader(material))
	if err != nil || pqcclient.PublicKeySHA256(pub) != b.PublicFingerprint {
		clear(material)
		clear(priv)
		return nil, errors.New("factor key material does not match stored public key fingerprint")
	}
	id.Public = pub
	return &fileFactor{identity: id, algorithm: b.Algorithm, material: material, private: priv, peerFingerprint: b.PeerFingerprint}, nil
}

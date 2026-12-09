package ante

import (
	"bytes"

	errorsmod "cosmossdk.io/errors"
	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/DoraFactory/doravota/x/pqcauth/types"
	"google.golang.org/protobuf/encoding/protowire"
)

var extensionPQCAuthTypeURLBytes = []byte(types.ExtensionPQCAuthTypeURL)

// CanonicalPQCAuthTxDecoder rejects wire-level PQC extension malleability
// before the SDK interface unpacker can normalize Any.Value. Ante operates on
// an already decoded transaction, so it cannot recover the original extension
// bytes by itself.
func CanonicalPQCAuthTxDecoder(next sdk.TxDecoder) sdk.TxDecoder {
	return func(txBytes []byte) (sdk.Tx, error) {
		// Preserve the SDK's single-decode path for ordinary transactions. An
		// exact PQC Any type URL must occur verbatim in its protobuf body.
		if bytes.Contains(txBytes, extensionPQCAuthTypeURLBytes) {
			if err := ValidateCanonicalPQCAuthWire(txBytes); err != nil {
				return nil, err
			}
		}
		return next(txBytes)
	}
}

// ValidateCanonicalPQCAuthWire bounds PQC extension bytes/entries before any
// generated decoder allocates them, then verifies original wire encoding.
// Governed limits, placement and cryptographic checks remain in Ante.
func ValidateCanonicalPQCAuthWire(txBytes []byte) error {
	value, err := preflightPQCWire(txBytes)
	if err != nil || value == nil {
		return err
	}
	var extension types.ExtensionPQCAuth
	if err := extension.Unmarshal(value); err != nil {
		return errorsmod.Wrap(types.ErrInvalidExtension, "cannot decode pqcauth extension")
	}
	canonical, err := extension.Marshal()
	if err != nil || !bytes.Equal(canonical, value) {
		return errorsmod.Wrap(types.ErrInvalidExtension, "non-canonical pqcauth extension encoding")
	}
	return nil
}

// walkWire visits length-delimited slices without copying or allocating decoded
// messages. Groups are not part of the transaction/extension schemas.
func walkWire(raw []byte, visit func(protowire.Number, []byte) error) error {
	for len(raw) > 0 {
		number, kind, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return types.ErrInvalidExtension.Wrap("invalid protobuf tag")
		}
		raw = raw[n:]
		var size int
		switch kind {
		case protowire.VarintType:
			_, size = protowire.ConsumeVarint(raw)
		case protowire.Fixed32Type:
			_, size = protowire.ConsumeFixed32(raw)
		case protowire.Fixed64Type:
			_, size = protowire.ConsumeFixed64(raw)
		case protowire.BytesType:
			var value []byte
			value, size = protowire.ConsumeBytes(raw)
			if size >= 0 {
				if err := visit(number, value); err != nil {
					return err
				}
			}
		default:
			return types.ErrInvalidExtension.Wrap("unsupported protobuf wire type")
		}
		if size < 0 {
			return types.ErrInvalidExtension.Wrap("truncated protobuf field")
		}
		raw = raw[size:]
	}
	return nil
}

// A canonical Any contains exactly the type URL followed by its encoded value.
var pqcAnyPrefix = protowire.AppendTag(
	protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), extensionPQCAuthTypeURLBytes),
	2, protowire.BytesType,
)

func preflightPQCWire(raw []byte) ([]byte, error) {
	var extension []byte
	err := walkWire(raw, func(field protowire.Number, body []byte) error {
		if field != 1 {
			return nil
		}
		return walkWire(body, func(field protowire.Number, option []byte) error {
			if field != 1023 && field != 2047 {
				return nil
			}
			isPQC := false
			if err := walkWire(option, func(field protowire.Number, data []byte) error {
				if field == 1 && bytes.Equal(data, extensionPQCAuthTypeURLBytes) {
					isPQC = true
				}
				return nil
			}); err != nil {
				return err
			}
			if !isPQC {
				return nil
			}
			if extension != nil {
				return types.ErrInvalidExtension.Wrap("duplicate pqcauth extension")
			}
			payload, ok := bytes.CutPrefix(option, pqcAnyPrefix)
			if !ok {
				return types.ErrInvalidExtension.Wrap("non-canonical pqcauth Any")
			}
			value, n := protowire.ConsumeBytes(payload)
			if n < 0 || n != len(payload) || n != protowire.SizeBytes(len(value)) {
				return types.ErrInvalidExtension.Wrap("non-canonical pqcauth Any")
			}
			if err := preflightPQCExtension(value, types.AbsoluteMaxPQCAuthBytes, types.AbsoluteMaxPQCSigners); err != nil {
				return err
			}
			extension = value
			return nil
		})
	})
	return extension, err
}

func preflightPQCExtension(raw []byte, maxBytes, maxSigners uint32) error {
	if uint64(len(raw)) > uint64(maxBytes) {
		return types.ErrInvalidExtension.Wrap("pqcauth extension exceeds size limit")
	}
	count := uint32(0)
	err := walkWire(raw, func(field protowire.Number, _ []byte) error {
		if field == 2 {
			count++
			if count > maxSigners {
				return types.ErrInvalidExtension.Wrap("too many PQC signer entries")
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if count == 0 {
		return types.ErrInvalidExtension.Wrap("empty pqcauth signer entries")
	}
	return nil
}

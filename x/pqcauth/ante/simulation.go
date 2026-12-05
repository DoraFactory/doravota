package ante

import (
	"math"

	"github.com/DoraFactory/doravota/x/pqcauth/types"
	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	authsigning "github.com/cosmos/cosmos-sdk/x/auth/signing"
	"google.golang.org/protobuf/encoding/protowire"
)

func (d VerifyPQCDecorator) chargeMissingExtensionBytes(ctx sdk.Context, tx sdk.Tx, present, full *types.ExtensionPQCAuth) error {
	payloadSize := full.Size()
	if payloadSize > int(types.MaxPQCAuthBytes) {
		return types.ErrInvalidExtension.Wrap("simulated PQC extension exceeds byte limit")
	}
	adaptable, ok := tx.(authsigning.V2AdaptableTx)
	if !ok {
		return types.ErrInvalidExtension.Wrap("protobuf body bytes are required for size estimation")
	}
	// Start at the original wire length to preserve unknown noncritical fields.
	// In TxRaw only body_bytes and its length prefix grow.
	body := adaptable.GetSigningTxData().BodyBytes
	bodyLen := uint64(len(body))
	const extensionOptionsField = 1023
	anySize := len(pqcAnyPrefix) + protowire.SizeBytes(payloadSize)
	completedField := protowire.SizeTag(extensionOptionsField) + protowire.SizeBytes(anySize)
	var originalField int
	if present != nil {
		// ExtractExtension already required the PQC option to be the last critical
		// option. Credit its actual field framing, even a nonminimal body varint.
		for len(body) > 0 {
			number, _, n := protowire.ConsumeField(body)
			if n < 0 {
				return types.ErrInvalidExtension.Wrap("malformed transaction body")
			}
			if number == extensionOptionsField {
				originalField = n
			}
			body = body[n:]
		}
		if originalField == 0 || originalField >= completedField {
			return types.ErrInvalidExtension.Wrap("inconsistent PQC option size")
		}
	}
	missing := uint64(completedField - originalField)
	missing += uint64(protowire.SizeVarint(bodyLen+missing) - protowire.SizeVarint(bodyLen))

	// The SDK already metered the auth-params lookup in ConsumeTxSizeGasDecorator.
	// This second, simulation-only lookup supplies the same price without charging
	// an additional store read that a fully populated transaction would never make.
	price := d.accountKeeper.GetParams(ctx.WithGasMeter(storetypes.NewInfiniteGasMeter())).TxSizeCostPerByte
	// Check the completed wire charge, including the bytes already priced by x/auth.
	if price != 0 && uint64(len(ctx.TxBytes()))+missing > math.MaxUint64/price {
		return types.ErrInvalidParams.Wrap("simulated PQC transaction size gas overflows uint64")
	}
	ctx.GasMeter().ConsumeGas(missing*price, "simulated pqcauth transaction bytes")
	return nil
}

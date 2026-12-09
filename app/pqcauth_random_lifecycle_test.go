package app_test

import (
	"fmt"
	"math/rand"
	"testing"

	pqc "github.com/DoraFactory/doravota/x/pqcauth/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/stretchr/testify/require"
)

// Each seed exercises every transition in shuffled order on one continuously
// committed chain. The expected IDs, versions and deadlines come from the
// sequence of inputs, independently of the state returned by the application.
func TestPQCAuthRandomLifecycleBoundaries(t *testing.T) {
	for seed := int64(1); seed <= 8; seed++ {
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			runRandomLifecycle(t, rand.New(rand.NewSource(seed)))
		})
	}
}

func runRandomLifecycle(t *testing.T, rng *rand.Rand) {
	params := pqc.DefaultParams()
	params.RecoveryDelayBlocks = uint64(4 + rng.Intn(5))
	c := newPQCChain(t, params)
	signing, recovery, _ := reviewEnrollWithRecovery(t, c)
	owner := sdk.AccAddress(c.key.PubKey().Address())
	k := c.app.PQCAuthKeeper
	signingID, recoveryID, version, nextID := uint64(1), uint64(2), uint64(1), uint64(3)
	ctx := func() sdk.Context { return c.app.NewContext(true).WithBlockHeight(c.height) }
	policyAtHeight := func() pqc.AccountPolicy {
		t.Helper()
		key, p, ok := k.GetActiveSigningKey(ctx(), owner)
		require.True(t, ok)
		require.Equal(t, signingID, key.KeyId)
		require.Equal(t, signingID, p.CurrentSigningKeyId)
		require.Equal(t, recoveryID, p.RecoveryKeyId)
		require.Equal(t, version, p.PolicyVersion)
		require.True(t, p.SelfEnforced)
		rk, found := k.GetKey(ctx(), owner, recoveryID)
		require.True(t, found)
		require.True(t, rk.IsEffective(c.height))
		require.Equal(t, nextID, k.GetKeySequence(ctx(), owner).NextKeyId)
		return p
	}
	settled := func() {
		t.Helper()
		p := policyAtHeight()
		require.Zero(t, p.PendingEffectiveHeight)
		require.Zero(t, p.PendingSigningKeyId)
		require.Zero(t, p.PendingRecoveryKeyId)
		require.Zero(t, p.PendingPolicyVersion)
		require.Equal(t, pqc.PolicyChangeKind_POLICY_CHANGE_KIND_UNSPECIFIED, p.PendingChangeKind)
	}
	keyAtHeight := func(id uint64, active bool) pqc.PQCKeyRecord {
		t.Helper()
		key, ok := k.GetKey(ctx(), owner, id)
		require.True(t, ok)
		require.Equal(t, active, key.IsEffective(c.height))
		return key
	}
	const alg = pqc.Algorithm_ALGORITHM_ML_DSA_65
	operations := []string{"rotate-signing", "rotate-recovery", "recover", "cancel-early", "cancel-last-block"}
	for round := 0; round < 3; round++ {
		for _, index := range rng.Perm(len(operations)) {
			op := operations[index]
			settled()
			candidate := capacityFactor(t, c)
			id := nextID
			requestHeight := c.height + 1
			activation := requestHeight + 1
			oldID := signingID
			pendingSigning, pendingRecovery := id, uint64(0)
			var kind pqc.PolicyChangeKind
			var raw []byte
			switch op {
			case "rotate-signing":
				kind = pqc.PolicyChangeKind_POLICY_CHANGE_KIND_ROTATE_SIGNING
				pub, proof := reviewProof(t, c, candidate, id, pqc.KeyRole_KEY_ROLE_SIGNING, pqc.PurposeRotateSigning, version, pqc.RotateProofContext)
				raw = c.tx(t, c.key, signing, &pqc.MsgRotateKey{
					Owner:            owner.String(),
					ExpectedNewKeyId: id,
					NewAlgorithm:     alg,
					NewPublicKey:     pub,
					NewKeyProof:      proof,
				})
			case "rotate-recovery":
				kind = pqc.PolicyChangeKind_POLICY_CHANGE_KIND_ROTATE_RECOVERY
				oldID = recoveryID
				pendingSigning, pendingRecovery = signingID, id
				pub, proof := reviewProof(t, c, candidate, id, pqc.KeyRole_KEY_ROLE_RECOVERY, pqc.PurposeRotateRecovery, version, pqc.RotateRecoveryContext)
				raw = c.tx(t, c.key, signing, &pqc.MsgRotateRecoveryKey{
					Owner:            owner.String(),
					ExpectedNewKeyId: id,
					NewAlgorithm:     alg,
					NewPublicKey:     pub,
					NewKeyProof:      proof,
				})
			default:
				kind = pqc.PolicyChangeKind_POLICY_CHANGE_KIND_RECOVER_SIGNING
				activation = requestHeight + int64(params.RecoveryDelayBlocks)
				pub, proof := reviewProof(t, c, candidate, id, pqc.KeyRole_KEY_ROLE_SIGNING, pqc.PurposeRecoverSigning, version, pqc.RecoveryKeyProofContext)
				msg := &pqc.MsgRecoverKey{
					Owner:                       owner.String(),
					RecoveryKeyId:               recoveryID,
					ExpectedNewSigningKeyId:     id,
					ExpectedRecoveryDelayBlocks: params.RecoveryDelayBlocks,
					NewSigningAlgorithm:         alg,
					NewSigningPublicKey:         pub,
					NewSigningKeyProof:          proof,
				}
				seq := c.app.AccountKeeper.GetAccount(ctx(), owner).GetSequence()
				raw = recoverTxAtSequenceForRecheck(t, c, msg, recovery, seq)
			}
			t.Logf("%s key=%d request=%d activation=%d", op, id, requestHeight, activation)
			result := c.block(t, raw)
			require.Zero(t, result.Code, result.Log)
			nextID++
			cancelHeight := int64(0)
			switch op {
			case "cancel-early":
				cancelHeight = requestHeight + 1 + rng.Int63n(activation-requestHeight-2)
			case "cancel-last-block":
				cancelHeight = activation - 1
			}
			cancel := &pqc.MsgCancelRecovery{Owner: owner.String(), ExpectedPendingSigningKeyId: id, ExpectedPendingPolicyVersion: version + 1}
			for c.height < activation {
				if cancelHeight != 0 && c.height >= cancelHeight {
					settled()
					require.Zero(t, keyAtHeight(oldID, true).InactiveFromHeight)
					require.Equal(t, pqc.KeyStatus_KEY_STATUS_REVOKED, keyAtHeight(id, false).Status)
				} else {
					p := policyAtHeight()
					require.Equal(t, kind, p.PendingChangeKind)
					require.EqualValues(t, activation, p.PendingEffectiveHeight)
					require.Equal(t, version+1, p.PendingPolicyVersion)
					require.Equal(t, pendingSigning, p.PendingSigningKeyId)
					require.Equal(t, pendingRecovery, p.PendingRecoveryKeyId)
					require.EqualValues(t, activation, keyAtHeight(oldID, true).InactiveFromHeight)
					require.EqualValues(t, activation, keyAtHeight(id, false).EffectiveHeight)
				}
				switch c.height + 1 {
				case cancelHeight:
					result = c.block(t, c.tx(t, c.key, signing, cancel))
					require.Zero(t, result.Code, result.Log)
				case activation:
					if op == "recover" {
						// The newly effective key authorizes the transaction. The original
						// challenge window itself must already be closed at this exact block.
						result = c.block(t, c.tx(t, c.key, candidate, cancel))
						require.Equal(t, pqc.ErrNoPendingRecovery.ABCICode(), result.Code, result.Log)
						require.Equal(t, pqc.ErrNoPendingRecovery.Codespace(), result.Codespace)
					} else {
						c.block(t, nil)
					}
				default:
					c.block(t, nil)
				}
			}
			if cancelHeight == 0 {
				version++
				if op == "rotate-recovery" {
					recovery, recoveryID = candidate, id
				} else {
					signing, signingID = candidate, id
				}
			}
			for offset := 0; offset <= 1; offset++ {
				if offset == 1 {
					c.block(t, nil)
				}
				settled()
				keyAtHeight(oldID, cancelHeight != 0)
				keyAtHeight(id, cancelHeight == 0)
			}
			audit := k.AuditState(ctx(), 100)
			require.True(t, audit.Consistent, "height %d: %+v", c.height, audit.Issues)
		}
	}
}

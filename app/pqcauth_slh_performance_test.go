package app_test

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"

	pqctypes "github.com/DoraFactory/doravota/x/pqcauth/types"
	abci "github.com/cometbft/cometbft/abci/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/stretchr/testify/require"
)

// Opt-in raw samples for the same classic owner / independent classic payer
// workloads. Signatures are prepared before timing. Finalize excludes Commit.
func TestPQCAuthTransactionPerformance(t *testing.T) {
	path := os.Getenv("PQC_TX_BENCH_JSONL")
	if path == "" {
		t.Skip("set PQC_TX_BENCH_JSONL to a new results file")
	}
	rounds := 8
	if input := os.Getenv("PQC_TX_BENCH_ROUNDS"); input != "" {
		n, err := strconv.Atoi(input)
		require.NoError(t, err)
		require.Positive(t, n)
		rounds = n
	}
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	require.NoError(t, err)
	defer func() { require.NoError(t, out.Close()) }()
	enc := json.NewEncoder(out)
	algs := []pqctypes.Algorithm{pqctypes.Algorithm_ALGORITHM_ML_DSA_65, pqctypes.Algorithm_ALGORITHM_SLH_DSA_SHA2_128S}
	for round := 0; round < rounds; round++ {
		for i := range algs {
			algo := algs[(round+i)%2]
			t.Run(algo.String()+"/"+strconv.Itoa(round), func(t *testing.T) {
				p := minimumCapacityParams()
				p.SlhVerificationGasFloor = pqctypes.MinimumSLHVerificationGas
				const blockGas = 3_000_000
				c := newPQCChainWithBlockGas(t, blockGas, p)
				defer func() { require.NoError(t, c.app.Close()) }()
				ownerKey := c.key
				c.key = c.other
				payer := lifecycleFactor(t, c, algo)
				result := c.block(t, c.tx(t, c.key, nil, lifecycleRegister(t, c, payer, lifecycleFactor(t, c, algo))))
				require.Zero(t, result.Code, result.Log)
				c.block(t, nil)
				c.key = ownerKey
				owner := sdk.AccAddress(c.key.PubKey().Address()).String()
				ctx := c.app.NewContext(true)
				prices := c.app.PQCAuthKeeper.GetParams(ctx)
				price, err := prices.VerificationGasFor(algo)
				require.NoError(t, err)
				auth := c.app.AccountKeeper.GetParams(ctx)
				budget := lifecycleGasBudget(t, c, prices, blockGas)
				submit := func(operation string, raw []byte) {
					t.Helper()
					tx, err := c.app.TxConfig().TxDecoder()(raw)
					require.NoError(t, err)
					feeTx := tx.(sdk.FeeTx)
					require.Equal(t, []byte(c.other.PubKey().Address()), feeTx.FeePayer())
					start := time.Now()
					simulated, _, err := c.app.Simulate(raw)
					simTime := time.Since(start)
					require.NoError(t, err)
					start = time.Now()
					check, err := c.app.CheckTx(&abci.RequestCheckTx{Tx: raw})
					checkTime := time.Since(start)
					require.NoError(t, err)
					require.Zero(t, check.Code, check.Log)
					c.block(t, nil)
					start = time.Now()
					recheck, err := c.app.CheckTx(&abci.RequestCheckTx{Tx: raw, Type: abci.CheckTxType_Recheck})
					recheckTime := time.Since(start)
					require.NoError(t, err)
					require.Zero(t, recheck.Code, recheck.Log)
					c.height++
					req := abci.RequestFinalizeBlock{Height: c.height, Time: c.stamp.Add(time.Duration(c.height) * time.Second), Txs: [][]byte{raw}}
					start = time.Now()
					final, err := c.app.FinalizeBlock(&req)
					finalTime := time.Since(start)
					require.NoError(t, err)
					require.Len(t, final.TxResults, 1)
					receipt := final.TxResults[0]
					require.Zero(t, receipt.Code, receipt.Log)
					_, err = c.app.Commit()
					require.NoError(t, err)
					require.LessOrEqual(t, len(raw), 32<<10)
					require.LessOrEqual(t, simulated.GasUsed, uint64(budget))
					require.LessOrEqual(t, receipt.GasUsed, int64(budget))
					require.NoError(t, enc.Encode(map[string]any{
						"algorithm": algo.String(), "operation": operation, "round": round,
						"tx_raw_bytes": len(raw), "independent_fee_payer": true, "fee": feeTx.GetFee().String(),
						"verification_gas_per_factor": price, "slh_floor": prices.SlhVerificationGasFloor,
						"gas_per_tx_byte": auth.TxSizeCostPerByte, "gas_per_secp256k1": auth.SigVerifyCostSecp256k1,
						"lifecycle_budget": budget, "block_max_gas": blockGas, "gas_wanted": receipt.GasWanted,
						"simulate_gas": simulated.GasUsed, "check_gas": check.GasUsed, "recheck_gas": recheck.GasUsed,
						"gas_used": receipt.GasUsed, "finalize_budget_remaining": int64(budget) - receipt.GasUsed,
						"simulate_ns": simTime.Nanoseconds(), "check_ns": checkTime.Nanoseconds(),
						"recheck_ns": recheckTime.Nanoseconds(), "finalize_ns": finalTime.Nanoseconds(),
					}))
					c.block(t, nil)
				}
				signing, recovery := lifecycleFactor(t, c, algo), lifecycleFactor(t, c, algo)
				submit("register", capacityPayerTx(t, c, lifecycleRegister(t, c, signing, recovery), nil, payer, nil))
				submit("transfer", capacityPayerTx(t, c, selectionSend(c.key, c.other), signing, payer, nil))
				next := lifecycleFactor(t, c, algo)
				pub, proof := reviewProof(t, c, next, 3, pqctypes.KeyRole_KEY_ROLE_SIGNING, pqctypes.PurposeRotateSigning, 1, pqctypes.RotateProofContext)
				submit("rotate", capacityPayerTx(t, c, &pqctypes.MsgRotateKey{Owner: owner, ExpectedNewKeyId: 3, NewAlgorithm: algo, NewPublicKey: pub, NewKeyProof: proof}, signing, payer, nil))
				newRecovery := lifecycleFactor(t, c, algo)
				pub, proof = reviewProof(t, c, newRecovery, 4, pqctypes.KeyRole_KEY_ROLE_RECOVERY, pqctypes.PurposeRotateRecovery, 2, pqctypes.RotateRecoveryContext)
				submit("rotate_recovery", capacityPayerTx(t, c, &pqctypes.MsgRotateRecoveryKey{Owner: owner, ExpectedNewKeyId: 4, NewAlgorithm: algo, NewPublicKey: pub, NewKeyProof: proof}, next, payer, nil))
				replacement := lifecycleFactor(t, c, algo)
				pub, proof = reviewProof(t, c, replacement, 5, pqctypes.KeyRole_KEY_ROLE_SIGNING, pqctypes.PurposeRecoverSigning, 3, pqctypes.RecoveryKeyProofContext)
				submit("recover", capacityPayerTx(t, c, &pqctypes.MsgRecoverKey{Owner: owner, RecoveryKeyId: 4, ExpectedNewSigningKeyId: 5, ExpectedRecoveryDelayBlocks: p.RecoveryDelayBlocks, NewSigningAlgorithm: algo, NewSigningPublicKey: pub, NewSigningKeyProof: proof}, nil, payer, newRecovery))
			})
		}
	}
}

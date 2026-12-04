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
				c := newPQCChainWithBlockGas(t, 3_000_000, p)
				defer func() { require.NoError(t, c.app.Close()) }()
				ownerKey := c.key
				c.key = c.other
				payer := lifecycleFactor(t, c, algo)
				result := c.block(t, c.tx(t, c.key, nil, lifecycleRegister(t, c, payer, lifecycleFactor(t, c, algo))))
				require.Zero(t, result.Code, result.Log)
				c.block(t, nil)
				c.key = ownerKey
				owner := sdk.AccAddress(c.key.PubKey().Address()).String()
				submit := func(operation string, raw []byte) {
					start := time.Now()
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
					require.NoError(t, enc.Encode(map[string]any{"algorithm": algo.String(), "operation": operation, "round": round, "tx_raw_bytes": len(raw), "gas_wanted": receipt.GasWanted, "gas_used": receipt.GasUsed, "check_ns": checkTime.Nanoseconds(), "recheck_ns": recheckTime.Nanoseconds(), "finalize_ns": finalTime.Nanoseconds()}))
					c.block(t, nil)
				}
				signing, recovery := lifecycleFactor(t, c, algo), lifecycleFactor(t, c, algo)
				submit("register", capacityPayerTx(t, c, lifecycleRegister(t, c, signing, recovery), nil, payer, nil))
				submit("transfer", capacityPayerTx(t, c, selectionSend(c.key, c.other), signing, payer, nil))
				next := lifecycleFactor(t, c, algo)
				pub, proof := reviewProof(t, c, next, 3, pqctypes.KeyRole_KEY_ROLE_SIGNING, pqctypes.PurposeRotateSigning, 1, pqctypes.RotateProofContext)
				submit("rotate", capacityPayerTx(t, c, &pqctypes.MsgRotateKey{Owner: owner, ExpectedNewKeyId: 3, NewAlgorithm: algo, NewPublicKey: pub, NewKeyProof: proof}, signing, payer, nil))
				replacement := lifecycleFactor(t, c, algo)
				pub, proof = reviewProof(t, c, replacement, 4, pqctypes.KeyRole_KEY_ROLE_SIGNING, pqctypes.PurposeRecoverSigning, 2, pqctypes.RecoveryKeyProofContext)
				submit("recover", capacityPayerTx(t, c, &pqctypes.MsgRecoverKey{Owner: owner, RecoveryKeyId: 2, ExpectedNewSigningKeyId: 4, ExpectedRecoveryDelayBlocks: p.RecoveryDelayBlocks, NewSigningAlgorithm: algo, NewSigningPublicKey: pub, NewSigningKeyProof: proof}, nil, payer, recovery))
			})
		}
	}
}

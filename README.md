# Dora Vota

## v1.0.0 candidate

`feature/wasm-readonly-archive` is the canonical candidate for the direct 0.5.0 to 1.0.0 upgrade: Cosmos SDK 0.55, retained IBC, and read-only historical Wasm storage without wasmd/wasmvm or contract execution. The release tag and binary version are `v1.0.0`; the governance plan and Cosmovisor directory are also `v1.0.0`. Earlier runtime-preserving 1.0.0 artifacts are superseded. See [upgrade scope and validation requirements](docs/WASM-RETIREMENT.md) before scheduling an upgrade.

The Dora Vota mainnet is an appchain built exclusively for the Dora community, supporting essential applications such as quadratic voting and MACI (Minimal Anti-collusion Infrastructure) for voting, public good funding, and governance.

## System Requirements
This system spec has been tested by many users and validators and found to be comfortable:

- support AMD, ARM, Apple M1 and M2, At least 8 cores
- 64GB RAM (A lot can be in swap)
- 1TB NVMe Storage
- 100MBPS bidirectional internet connection

You can run Dora Vota Node on lower-spec hardware for each component, but you may find that it is not highly performant or prone to crashing.

## Documentation
For the most up to date documentation please visit [docs.dorafactory.org](https://docs.dorafactory.org/docs/vota)

### SLH-DSA at genesis and on upgrade

A new genesis defaults to ML-DSA only. To opt in to SLH-DSA on **a new chain**, use the following before first startup. Validate the final genesis again after setting the validators and gas parameters.

```sh
dorad init my-node --chain-id example-1 --default-denom peaka --enable-slh-dsa
jq -e '.app_state.pqcauth.params.slh_verification_gas_floor == "1800"' ~/.dora/config/genesis.json
dorad genesis validate --new-chain
```

For an imported ML-only genesis, agree on the final genesis with all validators before initialization. The import preserves the original settings. To enable SLH at launch, explicitly set the same field to `"1800"` in the agreed genesis and check block capacity. Never edit a live database or reinitialize a running node to change this value.

The initialization marker records the current IBC layout even when the SLH floor is zero. Once initialized on this layout, an ML-only chain needs a separate coordinated software upgrade to activate SLH. Parameter governance cannot change the floor. Do not replay the legacy IBC migration.

The in-place v1.2.0 upgrade uses the combined handler. Before release, set the release version, freeze the binary and check that the governance plan and Cosmovisor upgrade directory both match the handler name `pqcauth-slh-ibc-v11.3.0` exactly.

### Historical exports across the IBC v11.3.0 upgrade

For `dorad export --height H`, use an offline database copy that retains height
`H` and the binary that wrote that state. Use v1.2.0 for the block immediately
before `pqcauth-slh-ibc-v11.3.0` and the upgraded binary from the upgrade block
onward. Both versions report IBC core version 8, but the send sequence keys differ.
The upgraded binary rejects full and IBC-inclusive exports from earlier heights
before preparing genesis, including with `--for-zero-height`. Exporting only
unrelated modules omits IBC state and cannot replace a full export.

## Contributing
Anyone who encounters problems while running the Dora Vota node and using the `dorad` binary application can submit a PR to this repository to contribute your code. We warmly welcome valuable feedback from the community developers.


# Dora Vota

## v1.3.0-rc.1

This candidate targets an in-place upgrade from v1.2.0. [VERSION](VERSION) identifies the binary. [UPGRADE_PLAN](UPGRADE_PLAN) identifies the registered upgrade handler. Use the exact plan name `pqcauth-slh-ibc-v11.3.0` in the governance proposal and the Cosmovisor path `cosmovisor/upgrades/pqcauth-slh-ibc-v11.3.0/bin/dorad`. The tag sets no upgrade height.

Build the Linux candidate from a clean checkout of the tag and review the binary hash and plan in `release/build-info.txt`.

```sh
ALLOW_PRERELEASE=true VERSION=$(cat VERSION) COMMIT_SHA=$(git rev-parse HEAD) bash scripts/build-bridge-release.sh
```

Before production scheduling, rehearse on a recent copy of the target chain and verify the state and migration checks in the [changelog](CHANGELOG.md). See the [Wasm retirement notes](docs/WASM-RETIREMENT.md) for the historical v1.0.0 migration.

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


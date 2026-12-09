# evm-rescue-7702

A minimal [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegate and scripts for rescuing assets from a compromised wallet, on any EVM chain that supports EIP-7702.

## How it works

1. The compromised account signs an EIP-7702 authorization, off-chain, that points its code at `RescueDelegate`.
2. A separate, clean wallet (the **rescuer**) sends a type-4 transaction that carries that authorization and calls `execute(Call[] calls, bool stopOnFail)` on the compromised account.
3. `execute` runs every call in its `calls` list, one after another, inside that single transaction. With `stopOnFail = true`, any failed call reverts the whole batch, so the batch is atomic: either every transfer in it goes through, or none do.
4. The rescuer pays the gas. Nothing has to be sent to the compromised account first, so the attacker never gets a window to grab incoming gas.
5. If there are more transfers than fit in one transaction, the scripts split them into batches (`BATCH_SIZE`, default 400). Only the first batch carries the authorization; later batches reuse the delegation it installed. Each batch is its own atomic transaction.

## Contract

`contracts/RescueDelegate.sol`

| Function | Purpose |
|---|---|
| `execute(Call[] calls, bool stopOnFail)` | Runs a list of arbitrary calls (token transfers, NFT transfers, custom calls) in one transaction. |
| `sweepToken(address token, address to)` | Moves the account's full ERC-20 balance, read at execution time. |
| `sweepNative(address payable to)` | Moves the account's remaining native balance. |

Only the rescuer address set in the constructor (`RESCUER`), or the account itself, can call these functions. Note: the attacker still holds the compromised key, so this is not a lock. It only stops other parties from using the delegate.

## Scripts

| Script | What it does | Keys needed |
|---|---|---|
| `script/rescue.mjs` | `derive`, `inventory`, `deploy`, `plan <delegate>`, `run <delegate>`: builds the asset list into batches, simulates each batch, and sends the sponsored type-4 transactions one batch at a time. Writes `rescue-plan.json` (progress). | rescuer key; compromised key for the authorization (only while the delegation is not installed) |
| `script/dryrun.mjs` | Key-free rehearsal on a **local** anvil fork: installs the 7702 designation with `anvil_setCode`, impersonates the rescuer, runs every batch with `stopOnFail=false` and reports each failing transfer. | none (uses Anvil's default test key for the local fork only) |
| `script/simulate.mjs` | Key-free simulation of every batch on the live chain with `eth_simulateV1` and state overrides. Nothing is sent. | none |

## Setup

```bash
forge build          # compiles contracts/RescueDelegate.sol into out/ (the scripts read the artifact)
npm install          # viem, @scure/bip39
cp .env.example .env # fill in addresses and RPC; never put keys in .env
```

Requires [Foundry](https://book.getfoundry.sh/) and Node 22+. Solidity 0.8.28, EVM version Cancun (needed for EIP-7702).

### Asset list (`assets.json`)

A JSON array. Supported entry types:

```json
[
  {"type": "erc721",  "address": "0xYOUR_NFT_CONTRACT",   "tokenIds": ["1", "2"]},
  {"type": "erc1155", "address": "0xYOUR_1155_CONTRACT",  "tokenIds": ["1"]},
  {"type": "erc20",   "address": "0xYOUR_TOKEN_CONTRACT", "symbol": "X"},
  {"type": "call",    "to": "0xYOUR_CONTRACT", "data": "0x...", "value": "0"},
  {"type": "native"}
]
```

Before each run, ownership and balances are re-checked on-chain and anything no longer held is skipped. `native` is always swept last.

## Usage

```bash
# 0. offline: check that the seed phrase derives the compromised address
node script/rescue.mjs derive

# 1. read-only: what does the compromised wallet still hold?
node script/rescue.mjs inventory

# 2. deploy the delegate (the rescuer pays)
node script/rescue.mjs deploy

# 3. simulate every batch, send nothing
node script/rescue.mjs plan <delegateAddress>

# 4. execute, batch by batch (each batch = one atomic transaction)
node script/rescue.mjs run <delegateAddress>

# optional rehearsals, no keys:
anvil --fork-url "$RPC_URL" --hardfork prague --port 8545
node script/dryrun.mjs [batchSize]
node script/simulate.mjs [batchSize]
```

If a batch fails simulation, `plan`/`run` bisect it to isolate and drop only the reverting transfers (listed under `dropped` in `rescue-plan.json`). If a batch reverts on-chain, the run stops; fix the asset list and resume with `START_BATCH=<n>`.

## Environment variables

See `.env.example`.

| Variable | Required | Purpose |
|---|---|---|
| `RPC_URL` | yes (online commands) | JSON-RPC endpoint |
| `CHAIN_ID` | yes (online commands) | chain id, checked against the RPC before sending |
| `COMPROMISED_ADDRESS` | yes | the compromised wallet |
| `RESCUER_ADDRESS` | dryrun/simulate | the clean rescuer wallet (stand-in for rehearsals) |
| `RESCUE_TO` | no | destination for assets; defaults to the rescuer address |
| `BLOCKED_ADDRESSES` | no | comma-separated addresses that may never be the rescuer or destination |
| `MULTICALL3` | no | Multicall3 contract for batched ownership checks; without it, checks run one by one |
| `EXPLORER_URL` | no | explorer base URL, only for printing tx links |
| `ASSETS` | no | path to the asset list (default `./assets.json`) |
| `BATCH_SIZE` | no | transfers per transaction (default 400) |
| `START_BATCH` | no | resume from this batch index |
| `ANVIL_RPC_URL` | no | local fork RPC for `dryrun.mjs` (default `http://127.0.0.1:8545`) |
| `SIM_DELEGATE_ADDRESS` | simulate | unused scratch address that holds the delegate code during simulation |
| `COMPROMISED_PK` / `COMPROMISED_MNEMONIC` | run | compromised wallet key or seed phrase (shell only) |
| `RESCUER_PK` / `RESCUER_MNEMONIC` | deploy/run | clean rescuer key or seed phrase (shell only); must be a different seed |
| `*_PATH`, `*_PASSPHRASE`, `*_SCAN` | no | derivation path, BIP-39 passphrase, scan depth for mnemonic derivation |

## Safety

- Never commit private keys, seed phrases, `.env` files, rescue plans or asset lists. The `.gitignore` excludes them.
- Keys and seed phrases are read from environment variables only and are never printed.
- The rescuer must be a brand-new wallet on a different seed from the compromised wallet. The script refuses if both mnemonics match.
- Rehearse with `plan`, `dryrun.mjs` or `simulate.mjs` before `run`.

## License

MIT

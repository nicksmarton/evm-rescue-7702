# evm-rescue-7702

A minimal [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegate for rescuing assets from a compromised wallet.

## How it works

1. The compromised account signs an EIP-7702 authorization, off-chain, that points its code at `RescueDelegate`.
2. A separate, clean wallet (the **rescuer**) sends a type-4 transaction that carries that authorization and calls `execute(Call[] calls, bool stopOnFail)` on the compromised account.
3. `execute` runs every call in its `calls` list, one after another, inside that single transaction. With `stopOnFail = true`, any failed call reverts the whole batch, so the batch is atomic: either every transfer in it goes through, or none do.
4. The rescuer pays the gas. Nothing has to be sent to the compromised account first, so the attacker never gets a window to grab incoming gas.
5. Later batches reuse the delegation that the first batch installed. Each batch is its own atomic transaction.

## Contract

`contracts/RescueDelegate.sol`

| Function | Purpose |
|---|---|
| `execute(Call[] calls, bool stopOnFail)` | Runs a list of arbitrary calls (token transfers, NFT transfers, protocol calls) in one transaction. |
| `sweepToken(address token, address to)` | Moves the account's full ERC-20 balance, read at execution time. |
| `sweepNative(address payable to)` | Moves the account's remaining native balance. |

Only the rescuer address set in the constructor (`RESCUER`), or the account itself, can call these functions. Note: the attacker still holds the compromised key, so this is not a lock. It only stops other parties from using the delegate.

## Build

```bash
forge build
```

Requires [Foundry](https://book.getfoundry.sh/). Solidity 0.8.28, EVM version Cancun (needed for EIP-7702).

## Safety

Never commit private keys, seed phrases, `.env` files, rescue plans or asset inventories. The `.gitignore` excludes them.

## License

MIT

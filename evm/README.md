# QPipeRouter

The EVM side of QPipe's router payments: one small contract, deployed once per chain, that pays a QPipe order and records which order it was for.

## Why

QPipe releases QU when Qubic's EvmLogRead oracle proves a stablecoin payment. A plain ERC-20 `Transfer` log can't show which order it pays, so an old or unrelated transfer between the same addresses could be claimed. Tokens with EIP-3009 (USDC, EURC) solve this with a signed nonce. Tokens without it (USDT, USDT0, DAI and others) pay through this router instead.

## What it does

```solidity
function pay(address token, address seller, uint256 amount, bytes32 orderRef) external
event Paid(bytes32 indexed orderRef, address indexed payer, address indexed token, address seller, uint256 amount)
```

`pay` calls `token.transferFrom(msg.sender, seller, amount)` and then emits `Paid`. One payment therefore produces, in order:

| Log | Emitter | Content |
|---|---|---|
| k | the token | `Transfer(payer, seller, amount)` |
| k + 1 | the router | `Paid(orderRef, payer, token, seller, amount)` |

QPipe checks both. The `Transfer` proves the money reached the seller; `Paid` ties it to the reservation (`orderRef` is the reservation's `authNonce`). The buyer submits the transaction hash and `k`.

`Paid`'s signature hash is `0x060bb954af967ecb7aa08a0072a7f8fe308ceee2f5d15f4a9d4a5275a5fe79e9` (`QPIPE_PAID_TOPIC_0..3` in `QPipe.h`).

**What it never does:** hold funds (tokens go straight from payer to seller), take a fee, accept ether, or keep any state. It has no owner, no admin and no upgrade path.

**Tokens:** works with tokens that return `true` and with tokens that return nothing (USDT). Anything else (returning `false`, odd return data, a non-contract address) reverts. A token that charges a transfer fee makes the seller's `Transfer` smaller than `Paid`; QPipe compares both with the exact amount and rejects such a payment rather than settling short.

## Same address on every chain

The router is deployed through the standard deterministic deployment proxy (`0x4e59b44847b379578588920cA78FbF26c0B4956C`) with a fixed salt, and the compiler settings are pinned (`foundry.toml`: solc 0.8.28, optimizer 10,000 runs, `paris`, no metadata hash). The address depends only on the bytecode, so it is the same on every chain:

```
QPipeRouter: 0x5e1D27e21237dCfBfbA2f4b0529a5CF3B8350359
```

(It changes if the source or compiler settings change. `forge script script/Deploy.s.sol` prints the current one.)

## Deploy

```sh
forge script script/Deploy.s.sol --rpc-url <chain RPC> --broadcast --account <keystore name>
```

Without `--broadcast` it only prints the address. If the router is already deployed on that chain, nothing is sent. After deploying, verify the source on the chain's explorer, then register each token for router payments on QPipe (`RegisterTokenCandidate` with proof = router and this address) for a shareholder vote.

## Test

```sh
forge test                    # 17 tests, incl. 2,000-run fuzzing and CREATE2 address checks
python3 test/mutations.py     # 12 deliberate bugs, each must fail a test
```

The tests cover: payment and balances, exact log order and contents (also for tokens that emit `Approval` first), tokens without a return value, fee-on-transfer, every revert path, rejected ether, someone else paying an order, the `Paid` hash constant, and deployment at the predicted address on different chains.

**Before mainnet:** have the contract reviewed independently, deploy on a testnet first (Sepolia is supported by EvmLogRead) and run one real payment end to end.

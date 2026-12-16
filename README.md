# QPipe: trustless peer-to-peer QU ⇄ stablecoin swaps on Qubic, verified by oracles

| File | What it is |
|---|---|
| `QPipe.h` | The contract (struct `QPIPE`, share asset `QPIPE`) |
| `proposal/YYYY-MM-DD-QPipe.md` | Computor proposal, in the format of `qubic/proposal/SmartContracts` |
| `core-integration/qpipe-core.patch` | Everything for the `qubic/core` PR: the contract, its registration as index 32, the core GoogleTest file and the Visual Studio project entries. Applies cleanly to current `develop` |
| `core-integration/contract_qpipe.cpp` | The core GoogleTest file on its own (70 tests, `TEST(ContractQPipe, …)`) |
| `core-integration/qpipe_typecheck.cpp` | Type-checks `QPipe.h` against core's real QPI, QX, QSWAP and oracle headers on Linux |
| `test/` | Native test suite with a QPI and oracle mock (`mock_qpi.h`, `qpipe_mock_test.cpp`) |
| `evm/` | **QPipeRouter**, the EVM contract for router payments (USDT and other tokens without EIP-3009), with Foundry tests and a deterministic deploy script. See [`evm/README.md`](evm/README.md) |

## Status

- **contract-verify: PASSED**
- **Type-checks inside current `qubic/core` `develop`**, registered through `contract_def.h`. The only error clang reports in QPipe's path is inside core's own `qpi_proposals_impl.h`, the same one QUtil, CCF and GQMPROP trigger (clang-only; MSVC builds core)
- **Type-checks against core's real headers:** `core-integration/qpipe_typecheck.cpp` compiles `QPipe.h` with g++ and clang next to the real QX, QSWAP and oracle interfaces
- **88 test scenarios pass** under AddressSanitizer and UBSan, including router payments (settlement, every field of `Paid` checked, the token's own `Transfer` still required, the old-payment attack on a router token, log-index bounds, mixed offers, router candidates through a vote), seller confirmation (without a proof, during verification, after the deadline, on buy-request fills and piped trades), and the market-price features (feed subscription and renewal, floating prices with floors and ceilings, price guards and stop-losses, stale prices), the QSwap pipe (asset delivered in the same step, QU fallback in five failure cases, target checks, a minimum QSwap can't meet refused at reservation and at each piped fill, stranded-asset retry), a regression test for the old-payment attack, a real signed USDC payment on Base settled from the oracle's actual replies, and three that check the log decoder against real mainnet bytes (native USDC on Base, a non-Transfer log, and a USDT0 transfer used only as sample bytes: USDT0 isn't tradable on QPipe). The governance tests run core's own shareholder-proposal macros, copied verbatim into the mock
- **Randomized stress test (fuzzing):** `FuzzManyPartialTradesKeepsEveryInvariant` runs random sequences of offers (some accepting a router token), buy requests, partial fills, payments (right, wrong and replayed with their original nonce), oracle failures, expiries, cancellations by owners and strangers, market moves, stale prices, price guards, QSwap failures, plain transfers, seller confirmations (and strangers trying) and epoch changes, and after every action checks: every QU the contract holds is owed to someone, offers' reserved QU matches their live reservations, pair locks match reservations, no QU is created or lost anywhere, QPipe keeps no unrecorded asset, no payment settles twice, no wrong payment settles, and buyers receive exactly what they're owed. 5,000 runs × 600 steps (77,088 settlements, 44,477 blocked replays) pass. It found two bugs, both fixed: a sold-out offer stayed in the table, and a buy request emptied by an unpaid last fill stayed open with the buyer's leftover bond. Set `QPIPE_FUZZ_RUNS`, `QPIPE_FUZZ_STEPS` and `QPIPE_FUZZ_SEED` to run more
- **Mutation check:** 116 safeguards (the original 87 plus 29 for router payments, the shared amount decoder and seller confirmation) were each disabled in turn, and a test caught every one
- **Core GoogleTest file written:** `test/contract_qpipe.cpp`, 70 tests in core's own harness (real oracle engine, real shareholder voting, real QX share transfers, and the real QSwap contract for the pipe). It type-checks against core's headers, but core's test suite only builds with MSVC on Windows, so it has **not been run yet**: run it in Visual Studio or let the PR's BuildTests workflow run it
- **Not done yet:** core developer review, independent audit, multi-node testnet run

## Governance: no admin

There is no admin identity. Nobody can move user funds, and every setting changes only through Qubic's standard shareholder proposals (`IMPLEMENT_DEFAULT_SHAREHOLDER_PROPOSAL_VOTING`, compatible with qubic-cli), applied in `END_EPOCH` by `FinalizeGovernance`:

| Variable | # | Hard limits |
|---|---|---|
| Taker fee (bps) | 0 | ≤ 100 |
| Bond (bps) | 1 | ≤ 1,000 |
| Minimum bond (QU) | 2 | ≤ 1,000,000 |
| Burn share of fees (%) | 3 | ≤ 100 |
| Expiry caller share (%) | 4 | ≤ 50 |
| Max QU per trade | 5 | 1M – 1T |
| Max QU per offer/request | 6 | ≥ per-trade cap, ≤ 10T |
| Grace ticks | 7 | 60 – 86,400 |
| Buyer failure limit | 8 | 1 – 20 |
| Min payment window (ticks) | 9 | ≥ 60, ≤ max window |
| Max payment window (ticks) | 10 | ≤ 86,400 |
| Proposal fee (QU) | 11 | ≤ 1B |
| Activate token candidate | 12 | value = candidate id; must exist and be under 4 epochs old |
| Enable token | 13 | value = token index < token count |
| Disable token | 14 | value = token index < token count |
| Token candidate fee (QU) | 15 | 100M–100B; 1B at launch |
| Max market price age (ticks) | 16 | 60–86,400; 1,200 at launch |
| Price source | 17 | 0 MEXC (launch), 1 Gate, 2 Gate + MEXC, 3 Binance + MEXC; used from the next subscription |

Each proposal is yes/no on one variable. It passes with two-thirds of the 676 shares voting and "yes" above a third of all shares. Voting rights are fixed when the proposal is created. A passed proposal outside the limits changes nothing and logs `QPIPE_LOG_GOVERNANCE_REJECTED`.

**New tokens:** `RegisterTokenCandidate` (anyone; the candidate fee, 1B QU at launch, is burned and adjustable by vote via variable 15 within 100M–100B) validates the address format and chain and stores the token unchangeably with a unique id; shareholders then vote variable 12 with that id. The launch whitelist (9 tokens: USDC on 6 chains, EURC on Ethereum, Base and Avalanche) is fixed in `INITIALIZE`; every token records its currency (USD or EUR) and an offer or buy request may only accept one currency, because it has one price; each address is checked byte for byte by the `LaunchWhitelistIsFixedAndCorrect` test.

## Payment rails

Every token, offer, buy request and reservation belongs to one **rail**: one kind of oracle proof.

| Rail | Value | Oracle | Chains |
|---|---|---|---|
| EVM log | `QPIPE_RAIL_EVM_LOG` = 1 | `EvmLogRead`: an ERC-20 `Transfer` plus a companion log that ties it to the reservation (an EIP-3009 `AuthorizationUsed`, or a QPipeRouter `Paid`) | Every chain `EvmLogRead` serves: Ethereum, Arbitrum, BSC, Polygon, Base, Optimism, Avalanche, Fantom (Sepolia for tests) |
| Future | 2, 3, … | A new oracle interface per chain family | e.g. Tron, Solana, Bitcoin, TON |

**How a payment is tied to its reservation.** The oracle's reply has no block time, and a contract can't check an Ethereum signature, so a plain `Transfer` log can't prove *who* paid or *when*. Without more, an attacker could name someone else's address and claim an old transfer from it to the seller (`OldUnrelatedTransferCannotBeClaimed` reproduces this). Each reservation therefore has an `authNonce`, derived from the reservation, that the payment must carry. Each token says how (`Token.proof`):

| Proof | Tokens | The buyer… | QPipe checks |
|---|---|---|---|
| `QPIPE_PROOF_EIP3009` | USDC, EURC (the launch whitelist) | signs a `transferWithAuthorization` with `nonce = authNonce` | log `paymentIndex − 1`: `AuthorizationUsed(buyer, authNonce)` from the token |
| `QPIPE_PROOF_ROUTER` | USDT, USDT0, DAI and any other ERC-20, once voted in with its router | approves the exact amount, then calls `QPipeRouter.pay(token, seller, amount, authNonce)` | log `paymentIndex + 1`: `Paid(authNonce, buyer, token, seller, amount)` from the token's whitelisted router |

In both cases log `paymentIndex` must be the token's own `Transfer(buyer, seller, exact amount)`. The router ([`evm/`](evm/README.md)) never holds funds, has no owner and is deployed at the same address on every chain; its address is part of each router token's whitelist entry, so a payment through any other contract fails. A token that charges a transfer fee delivers less than `Paid` says, and is rejected rather than settled short.

**Seller confirmation.** `ConfirmPayment` lets the seller settle a reservation without any proof, for a buyer who paid outside the app (a plain transfer, a wrong log index) or during an oracle outage. Only the seller can lose by confirming, so nothing else is checked; the trade settles exactly as if the proof had passed (bond back, fee taken, QSwap pipe honoured), and no payment reference is marked used.

**New EVM chains need no change to QPipe.** Token candidates are accepted on any chain that `OI::EvmLogRead::isSupportedChain` accepts, so a chain added to the oracle in core becomes usable with the next core release.

**A new chain family is a contract upgrade**, because each oracle interface has its own query and reply types. The upgrade is small and self-contained:

1. A `QPIPE_RAIL_*` constant
2. Its address format in `CheckAddress`
3. Its chain check in `RegisterTokenCandidate`
4. A query branch in `SubmitPayment` (build the query, fee, `QUERY_ORACLE`)
5. A notification (like `NotifyEvmLog`) that checks the reply and calls `ResolvePayment` with the verdict

Escrow, deadlines, bonds, the oracle-failure rule, replay protection and settlement are shared in `ResolvePayment` and don't change.

**Why each offer has one rail:** a seller's payout address has a different format on each chain family, so an offer stores one address and may only accept tokens of its own rail. A seller who wants payment on EVM chains and on Solana posts two offers. One EVM address already works across every EVM chain.

**Payment references are 64 bytes** so that 64-byte transaction ids (Solana signatures) fit without changing the interface. On the EVM rail the tx hash goes in bytes 0–31 and bytes 32–63 must be zero; otherwise the same payment could be submitted under two different keys.

## Before submitting

1. **No admin to set.** Nothing in the contract needs your identity.
2. **Index and epochs:** the patch uses index 32 (next free after QPUMP) and placeholder epoch 250. Set the real construction epoch (proposal epoch + 2) and re-check the index when you open the PR.
3. **Router:** have `evm/src/QPipeRouter.sol` reviewed independently, deploy it on Sepolia and run a real router payment end to end, then deploy it on each mainnet chain (`evm/script/Deploy.s.sol`, same address everywhere), verify the source on each explorer, and register router tokens (USDT on Ethereum, Arbitrum, …) as candidates for a vote.
4. **Verify the launch whitelist** (native USDC and EURC, from Circle's developer docs; confirm each EURC contract answers `version()` and `authorizationState` like USDC) once more against Circle's published list before opening the PR. The signed-payment proof itself is done: a real EIP-3009 payment on Base was read through the oracle (queries 197617372343828480 and 197617572059807744) and both test suites settle a reservation on those exact replies.
5. **Run the core test file.** `test/contract_qpipe.cpp` is written and type-checked but needs one Windows run (Visual Studio 2022, `--gtest_filter=ContractQPipe.*`) before the PR. Fix anything it finds and re-run the mock suite and contract-verify.
6. **Ask the core developers** whether `EvmLogRead` is enabled for contract-initiated queries on mainnet, how independent the oracle machines' data sources are, and what the plans and interface shapes are for non-EVM payment oracles.
7. **Independent audit** of the contract, with findings fixed and the report linked in the proposal. Bridges and value-holding contracts on Qubic have been audited before their votes.
8. **Multi-node testnet run** against Ethereum Sepolia (supported by `EvmLogRead`), with full trades in both directions and a governance vote; publish the results.
9. **Freeze the code.** Open the proposal only after the PR is approved; any significant change after the vote needs a second proposal.
10. Fill in the links in the proposal, apply `core-integration/qpipe-core.patch` on a named `feature/YYYY-MM-DD-QPipe` from `develop`, open the PR, then submit the proposal through GQMPROP early in the epoch (before Sunday) so computors have time to read it. Plan IPO demand in advance: all 676 shares must sell or the contract isn't constructed.

### Lessons from earlier proposals

| What went wrong elsewhere | How QPipe handles it |
|---|---|
| Dependencies on outside services (e.g. an AI-API app) | None: QPI and core's own oracle only; no server, API, library or operator |
| Thin first submissions resubmitted later (QTRY-V2: 63 lines, then 3,167 with code) | Full design, code, tests and real oracle evidence in the first submission |
| Projects stalling when the team went quiet (Nostromo) | No admin, no milestones, no funding request: the contract runs and is governed without the authors |
| Centralised control questioned on value-moving contracts (bridges moved to multisig + audit) | No admin at all; changes only by shareholder vote within hard limits; audit before the vote |
| Exit routes for stolen funds after the October 2026 seed hack | Answered directly in the proposal's computor FAQ |

## Running the tests

**Core suite (Windows):** apply `core-integration/qpipe-core.patch` to a `qubic/core` checkout, open `Qubic.sln` in Visual Studio 2022, build the `test` project and run it with `--gtest_filter=ContractQPipe.*`.

**Router (any OS):** `cd evm && forge test` (17 tests) and `python3 test/mutations.py` (12 deliberate bugs). See [`evm/README.md`](evm/README.md).

**Mock suite (any OS):** needs g++ (C++20) and GoogleTest. The mock includes the real `EvmLogRead.h` (copied into `test/`).

```sh
cd test
g++ -std=c++20 -O1 -g -fsanitize=address,undefined -Dprotected=public \
  -I "$GTEST_DIR/include" qpipe_mock_test.cpp \
  "$GTEST_DIR/lib/libgtest_main.a" "$GTEST_DIR/lib/libgtest.a" -lpthread -o qpipe_test
./qpipe_test
```

## Interface

| # | Procedure | Who |
|---|---|---|
| 1 | CreateOffer (send QU to lock; choose rail, payout address, accepted tokens, fixed or floating price, optional price guard) | Seller |
| 2 | CancelOffer | Seller |
| 3 | Reserve (send bond; optional pipe target: QSwap asset and minimum amount) | Buyer |
| 4 | CreateBuyRequest (send bond; choose rail, paying address, accepted tokens, fixed or floating price, optional price guard, optional pipe target) | Buyer |
| 5 | CancelBuyRequest | Buyer |
| 6 | FillBuyRequest (send QU + fee) | Seller |
| 7 | SubmitPayment (send the oracle fees: 2,000 QU on EVM, two log queries; `paymentIndex` is the `Transfer` log) | Buyer |
| 8 | ExpireReservation | Anyone |
| 9 | RegisterTokenCandidate (send the candidate fee, 1B QU at launch, burned; includes the proof kind and, for router tokens, the router address) | Anyone |
| 10 | SubscribePriceFeed (once per epoch; send the subscription fee, about 10,000 QU, or nothing to pay from the fee pool) | Anyone |
| 11 | RetryPipeDelivery (send QSwap's transfer fee; unspent QU is returned) | Anyone |
| 12 | ConfirmPayment (settle without a proof: the seller says the payment arrived) | Seller |
| 65534 / 65535 | SetShareholderProposal / SetShareholderVotes (standard interface) | QPIPE shareholders |
| — | NotifyEvmLog, NotifyPriceFeed | Oracle notifications only |

Functions: GetOffer, GetBuyRequest, GetReservation (with token and expirable flag), GetTokens, GetInfo, IsPaymentUsed (rail, chain, reference, index), ListOffers, ListBuyRequests (paged, 8 per page), GetTokenCandidates (9), GetMarketPrice (10: price, age, subscription, source, fresh flag), GetStrandedAsset (11), FindReservation (12: the live reservation between a buyer's and a seller's payout address, so an app can find what its Reserve created), GetPriceHistory (13: the last 512 market-price samples, one about every 15 minutes), GetRecentTrades (14: the last 128 settled trades with price, amount, token and side), plus the standard shareholder functions 65531–65535 (proposal fees, indices, proposal, votes, results).

**Frontend notes**
- Addresses are 32-byte words. On the EVM rail they are right-aligned like an EVM log topic.
- **Paying with a router token (`proof` = 1):** read `authNonce` and `requiredMicro` from `GetReservation` and the router from `GetTokens`. Have the buyer's wallet `approve(router, amount)` on the token for **exactly** the amount (raw units), then call `router.pay(token, sellerAddr, amount, authNonce)`. Submit the transaction hash with `paymentIndex` = the receipt-local index of the token's `Transfer` log (the router's `Paid` is the next log). Exact approvals leave nothing approved after the payment. On Ethereum, USDT requires an existing non-zero allowance to be set to 0 before a new one. Never show the seller's address as a "send to" destination: a plain transfer can't be proven.
- **Seller confirmation:** show sellers their open reservations with the expected amount and a "Payment received" button that calls `ConfirmPayment`.
- **Paying with an EIP-3009 token (EVM, `proof` = 0):** read `authNonce` from `GetReservation`, then have the buyer's wallet sign EIP-712 `TransferWithAuthorization` on the token's contract (read its `name()` and `version()` for the EIP-712 domain) with `from` = the reservation's buyer address, `to` = seller address, `value` = `requiredMicro` in raw units, `nonce` = `authNonce`, `validAfter` = 0 and `validBefore` set so the payment can't land after the reservation expires: the reservation's deadline converted to time, minus the chain's finality time and a safety margin (an authorization that executes after expiry pays the seller but can no longer settle). Submit `transferWithAuthorization(...)` from the buyer's wallet (or any relayer: a relayer can only execute the exact signed transfer, so front-running it is harmless here). If the buyer abandons the trade, they can call `cancelAuthorization(nonce)` on the token so the signature can't be used later.
- `SubmitPayment` takes a 64-byte `paymentRef` and a `paymentIndex`. On EVM: tx hash in bytes 0–31, zeros after; `paymentIndex` is the **receipt-local** index of the `Transfer` log (the `AuthorizationUsed` log must be at `paymentIndex − 1`). Explorers show block-level log numbers, so read the index from the receipt rather than asking the user.
- The amount to pay is `requiredMicro` (6 decimals). Multiply by 10^(decimals − 6) for the token's raw units.
- Times are in ticks; `GetReservation` returns `currentTick` for countdowns.
- **Market price:** at the start of each epoch, call `SubscribePriceFeed` (with no QU it's paid from the fee pool if the pool can cover it). Show `GetMarketPrice` next to every offer, and warn when a fixed-price offer drifts far from it.
- **Floating offers and stop-losses:** `priceMode` 1 = floating, `marginBps` within ±2,000, `price` = floor (offers) or ceiling (requests), 0 = none. Default the floor to a sensible level so a briefly moved exchange price can't fill an offer cheaply. A stop-loss is `guardHigh` = trigger level. `Reserve` and `FillBuyRequest` return the `price` actually used; error 17 = no fresh market price, 18 = market outside the guard band. USD tokens only.
- **QSwap pipe (stablecoins to a Qubic asset):** set `swapAssetIssuer`, `swapAssetName` and `swapMinOut` on `Reserve` (or `swapMinPerMillion`, the minimum units per 1M QU, on `CreateBuyRequest`; it applies to every fill of at least 10M QU). Quote with QSwap's `QuoteExactQuInput` on the buyer's QU minus QPipe's fee, QSwap's transfer fee and QSwap's 100,000 QU flat fee, then set the minimum 1–3% below. Show the flat fee clearly: piped trades must deliver at least 10M QU so it stays under 1%. Warn on shallow pools. If the swap can't meet the minimum when the payment is proven, the buyer gets the QU instead (log type 15); a delivered asset is log type 14. Error 19 = no QSwap pool, no minimum, too small, or QSwap's quote right now is below the minimum: `Reserve` and every piped `FillBuyRequest` ask QSwap for a quote on exactly the QU delivery would swap, and refuse (refunding in full, locking nothing) if it can't meet the minimum, so the buyer never pays for a swap that is already impossible. A request's own creation isn't quoted, since prices move over its life. In the near-impossible case that passing the asset on fails, it's recorded (`GetStrandedAsset`, log type 16) and anyone can finish the delivery with `RetryPipeDelivery`.

# Smart Contract - QPipe

## Proposal
Allow deployment of the QPipe smart contract on Qubic.

### Available Options

> Option 0: No — do not allow deployment

> Option 1: Yes — allow deployment

---

## Executive Summary

QPipe is a contract that releases QU when a Qubic oracle proves something happened on another chain. This proposal deploys it with one proof, a stablecoin payment on an EVM chain read through `EvmLogRead`, so its first job is direct QU ⇄ USDC/EURC trades between two people: QU waits in the contract, the payment goes wallet to wallet, and the QU is released once the payment is proven. This is an initial deployment proposal: the contract does not yet exist on-chain and changes nothing in any existing contract.

- **No custody of stablecoins.** No vault, no wrapped token, no multisig holding user funds. The contract never touches the stablecoin
- **No admin.** Nobody, including the authors, can move user funds or change a setting alone. Every change is a QPIPE shareholder vote, applied only inside hard limits written into the code
- **No outside dependencies.** No third-party service, API, server, library, AI model or off-chain operator. Computors run only QPipe's code, Qubic's own oracle interfaces, which are already in core (`EvmLogRead` for payments, `Price` for the optional market-price features), and QSwap when a buyer chooses the pipe
- **Trust-minimised settlement.** QU is released only when the computor quorum confirms a finalized payment that carries a code unique to the trade and matches it exactly: a signed USDC or EURC transfer (EIP-3009) at launch, or, for tokens shareholders add later, a payment through QPipe's small, ownerless router contract. An old or unrelated transfer can't be claimed, even one between the same two addresses for the same amount
- **The full proof works on mainnet.** A real signed USDC payment on Base (tx `0xb9f11147…34c2a`) was read through `EvmLogRead`: its `AuthorizationUsed` log (query 197617372343828480) and the `Transfer` right after it (query 197617572059807744), each answered in 6 ticks, pass every QPipe check. Earlier reads of plain transfers on Arbitrum (USDT0, query 197432403134775296) and Base (USDC, query 197605196111544320) confirm the oracle serves both chains
- **Multi-chain by design.** Launches with native USDC on Ethereum, Arbitrum, Base, Polygon, Optimism and Avalanche, and EURC on Ethereum, Base and Avalanche; new EVM chains need no code change; other chain families (Tron, Solana, …) are added by small upgrades when their Qubic oracles exist
- **Protection against volatility.** Offers and buy requests can follow the market (market price ± a margin, with a floor or ceiling) and can carry a price guard, including stop-losses, using a live QUBIC/USDT price from Qubic's `Price` oracle. If that price goes stale, market-priced offers simply pause
- **Stablecoins straight into Qubic assets.** A buyer can have their QU delivered as any asset with a QSwap pool, bought on QSwap in the same step the payment is proven. If the swap can't meet the buyer's minimum, they get the QU instead
- **Built to grow.** The same lock-and-prove design extends to new chains, Bitcoin, selling any Qubic token and, as separate contracts, event outcomes, parametric cover, bounties and marketplaces as Qubic's oracles grow (see *Built to grow*)
- **Damage is contained to one trade.** There is no pool to drain, and value at risk is capped per trade and per offer
- **No funding requested.** QPipe asks computors only to allow the contract. Its revenue is a 0.3% taker fee in QU: 80% to QPIPE shareholders each epoch, 20% burned to refill QPipe's own execution fee reserve (more, up to all of it, whenever the reserve is below its target)

---

## Why it is needed

Qubic contracts can now learn what happens on other chains through oracles, but there's no simple contract that turns that proof into a release of value. The most direct need is stablecoins: Qubic has none on-chain, and today moving between QU and a stablecoin means having an account somewhere. QPipe fills that with the oracle Qubic already has, and the same pattern is ready for each oracle that follows.

EVM stablecoin payments are the natural first rail: `EvmLogRead` already exists, a USDC or EURC transfer can be matched exactly, and it is what people most often need. QPipe never holds the stablecoin; each payment goes straight from buyer to seller and is proven on-chain.

## Built to grow: what the same design can do next

QPipe's core idea is general: **lock value on Qubic, release it when an oracle proves something happened elsewhere.** Today the "something" is a stablecoin payment. Each new Qubic oracle widens what can be proven, and so what can be built. None of this is promised or needed for launch; it shows where the design can go.

**Inside QPipe** (each needs a computor-approved update; open trades are never touched):

| Next step | Needs | What it adds |
|---|---|---|
| USDT on Tron, USDC on Solana | A Qubic oracle for those chains | The biggest stablecoin markets, as new rails |
| Native Bitcoin and Dogecoin | A transaction-read oracle for each (core already has a Dogecoin interface for mining) | QU for BTC or DOGE, peer to peer, with no wrapped coins |
| Sell Qubic tokens, not just QU | Contract update only | Any QX or QSwap token sold directly for stablecoins: an on-ramp for every Qubic project |
| Reverse pipe | Contract update only | A seller offers a token instead of QU; QPipe swaps it to QU on QSwap when the offer is taken (the launch pipe already works the other way, for buyers) |
| Recurring buys | App only (buy requests already fill in parts) | Dollar-cost averaging into QU at market price ± margin |

**The same pattern in new contracts** (each a separate proposal, judged on its own merits, including its own legal review, so QPipe itself stays a plain peer-to-peer swap):

- **Event outcomes**, once an event or sports-results oracle exists: two people lock QU on opposite outcomes and the oracle's result pays the winner. Prediction markets work the same way. Wagering is regulated in most places, so this would be its own contract and its own decision.
- **Parametric cover**: a payout released automatically when an oracle reports a flight delay, a weather reading or a price crossing a threshold.
- **Work and bounties**: funds locked for a task and released when an HTTP-read oracle confirms it was done, such as a pull request merged or a delivery marked complete by a courier's tracking page.
- **Goods marketplace**: a buyer's payment held until delivery is confirmed, with the same bond and expiry rules QPipe uses.
- **Pay any Qubic app in stablecoins**: other contracts could accept a proven USDC or EURC payment instead of QU, so users without QU can still use Qubic services.

Every one of these reuses what QPipe already has and has tested: exact-amount checks, replay protection, bonds and expiry, oracle-failure rules and shareholder governance. QPipe is the first, simplest use of a building block the Qubic ecosystem can keep reusing.

## How a trade works

| Step | Sell offer | Buy request |
|---|---|---|
| 1 | Seller locks QU with price, limits, payment rail, receiving address and accepted tokens | Buyer posts QU wanted, price, limits, payment rail, paying address; locks a QU bond (1%) |
| 2 | Buyer reserves part of the offer, posting a QU bond (1%) | Seller fills it, locking QU plus the taker fee |
| 3 | Buyer's wallet pays the exact amount from their declared address to the seller's, carrying the reservation's nonce: a USDC or EURC `transferWithAuthorization` (EIP-3009), or for a router token a `pay` call on QPipeRouter | Same |
| 4 | Buyer submits the transaction hash and the Transfer's log index; the contract queries the oracle for that log and its companion (the authorization just before it, or the router's `Paid` just after it) | Same |
| Seller confirms | The seller can also settle a reservation without any proof (`ConfirmPayment`), for example when a buyer paid outside the app | Same |
| 5 | When both logs match: QU to the buyer, bond back, fee to the contract | Same |
| No payment in time | QU returns to the offer; bond: 10% to whoever triggers the expiry, 25% burned, the rest to the seller | QU and fee return to the seller; bond share split the same way |

**Partial fills.** Offers and requests fill in pieces: many buyers can each reserve part of one offer, and many sellers can each fill part of one request, every piece being its own trade with its own payment and deadline. The final remainder of an offer or request can always be taken even when it is below the minimum trade size, as long as it still pays at least 0.10, so nothing is left stranded. A payment itself is never partial: each trade settles on one transfer of the exact amount.

## Launch token whitelist

Fixed in `INITIALIZE`, so trading starts without a vote. All are issued by Circle (USDC in dollars, EURC in euros), with addresses from Circle's developer documentation, and both are authorised under MiCA. EURC is listed on the three chains where both Circle and `EvmLogRead` support it. Launch tokens use EIP-3009 signed transfers for their payment proofs (see below). Tokens without EIP-3009 can only be added later by shareholder vote, as router tokens: each such candidate names the QPipeRouter address on its chain, and its payments are proven through the router. Which tokens to add is the shareholders' decision; regulatory status (for example authorisation under MiCA) is one of the things they should weigh.

| # | Token | Chain | Contract | Decimals | Currency |
|---|---|---|---|---|---|
| 0 | USDC | Ethereum | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` | 6 | USD |
| 1 | USDC | Arbitrum | `0xaf88d065e77c8cC2239327C5EDb3A432268e5831` | 6 | USD |
| 2 | USDC | Base | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | 6 | USD |
| 3 | USDC | Polygon | `0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359` | 6 | USD |
| 4 | USDC | Optimism | `0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85` | 6 | USD |
| 5 | USDC | Avalanche | `0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E` | 6 | USD |
| 6 | EURC | Ethereum | `0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c` | 6 | EUR |
| 7 | EURC | Base | `0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42` | 6 | EUR |
| 8 | EURC | Avalanche | `0xC891EB4cbdEFf6e073e859e987815Ed1505c2ACD` | 6 | EUR |

**One price, one currency.** Every token records the currency it is pegged to, and an offer or buy request may only accept tokens of one currency, since it has a single price. A seller who wants both dollars and euros posts two offers. Token candidates declare their currency when registered.

## Payment rails

Every token, offer, buy request and reservation belongs to one payment rail: one kind of oracle proof.

| Rail | Oracle | Status |
|---|---|---|
| EVM log | `EvmLogRead`: one ERC-20 `Transfer` log from a finalized receipt | At launch |
| Other chain families | A payment oracle per family (not yet available) | Added by computor-approved upgrade when the oracle exists |

New EVM chains need no change: tokens can be added on any chain `EvmLogRead` supports. A new chain family needs an upgrade because every oracle interface has its own data format, but the upgrade is contained to an address format, a query branch and a notification that checks the reply. Escrow, deadlines, bonds, the oracle-failure rule, replay protection and settlement are shared and stay untouched. Each offer uses one rail; one EVM address works on every EVM chain. Payment references are 64 bytes so 64-byte transaction ids (Solana signatures) fit later without changing the interface.

## Adding rails later

Every way QPipe can check a payment is a rail. At launch there is one, the EVM rail through `EvmLogRead`. New rails, such as a new Qubic oracle for another chain, can be added by a follow-up proposal (an update needs computor approval but no new IPO, and the state can be extended at the end), without touching open trades:

- **Unknown rails are refused today**, so nothing can use a new route until code for it has been voted in.
- **Settlement is shared.** Any new rail ends in the same settlement step that checks the exact amount, sender, recipient and replay, and handles bonds and fees.

Rules any new rail must follow:

1. **A payment is identified by what was paid, not how it was checked**, so one payment can never settle twice by switching route.
2. **No privileged keys.** Anything a rail trusts is fixed in code or changed only by shareholder vote within hard limits, like tokens today.
3. **Same failure rules.** A payment that fails its check counts as a buyer failure; an outage of the checking service never does.
4. **The oracle route stays** until computors decide otherwise.

## Payment verification (EVM rail)

**Why a plain transfer isn't enough.** The oracle confirms that address A sent address B an amount, but not when, and a Qubic contract can't check an Ethereum signature. With plain transfers, someone could name another person's address as theirs, size a trade to match an old A → seller transfer, and claim it. QPipe closes this by requiring every payment to carry a 32-byte **nonce** derived from the reservation itself (id, addresses, amount, chain, tick). No transaction made before the reservation can contain it. Each token says how the payment carries it:

- **EIP-3009 tokens (USDC, EURC):** the buyer's wallet signs `transferWithAuthorization` with that nonce, which only the owner of the buyer's address can do. In the same transaction the token emits `AuthorizationUsed(authorizer, nonce)` immediately followed by the `Transfer` it authorized.
- **Router tokens (added by vote):** the buyer approves the exact amount and calls `pay(token, seller, amount, nonce)` on QPipeRouter, a 30-line contract on each EVM chain, at the same address everywhere. It moves the tokens straight from the buyer to the seller with the token's own `transferFrom`, then emits `Paid(nonce, buyer, token, seller, amount)`. It never holds funds and has no owner, fee or upgrade path. Its address is part of each router token's whitelist entry.

The buyer submits the transaction hash and the Transfer's log index. The contract queries the Transfer and its companion log (two oracle queries) and settles only if all of these hold:

1. **Companion log**, by the token's proof kind:
   - EIP-3009 (index − 1): success, 3 topics, no data; emitted by the whitelisted token; topic 0 is `AuthorizationUsed(address,bytes32)`; the authorizer is the buyer's declared address; the nonce is this reservation's
   - Router (index + 1): success, 4 topics, 64 bytes of data; emitted by the token's whitelisted router; topic 0 is `Paid(bytes32,address,address,address,uint256)`; the order reference is this reservation's nonce; the payer is the buyer's address; the token is this token; the seller and amount match
2. **Transfer log** (index): success, 3 topics, 32 bytes of data; emitted by the token; topic 0 is `Transfer(address,address,uint256)`; from is the buyer's address; to is the seller's
3. The amount equals the exact required amount, including a unique tag of 0.000001–0.009999. Tokens with more than 6 decimals are scaled exactly; any remainder fails. A token that takes a transfer fee delivers less than the amount and is rejected
4. The payment (rail, chain, transaction hash, log index) has never settled anything before. It is checked when the proof is submitted and again when the oracle answers

If either query fails on the oracle side, the attempt never counts against the buyer. Only one reservation may be open per (seller address, buyer address) pair.

**Seller confirmation.** The seller can settle a reservation without any proof (`ConfirmPayment`): for a buyer who paid outside the app, used the wrong log index, or during an oracle outage. Only the seller can lose by confirming, so nothing else is checked. The trade settles exactly as a proven one would, and no payment is marked used.

## Market price: floating prices and price guards

QU is volatile; the stablecoin side is not. A fixed-price offer that is fair at breakfast can be cheap by lunch. QPipe gives both sides optional protection, using a live QUBIC/USDT price from Qubic's own `Price` oracle:

- **Live price feed.** QPipe subscribes to the `Price` oracle for QUBIC/USDT with one update a minute, which costs about 10,000 QU per epoch. Subscriptions end with each epoch, so anyone can renew it with `SubscribePriceFeed`; whoever calls pays, or the fee pool pays when the caller sends nothing. The query is fixed in the contract (QUBIC/USDT from the governance-chosen source: MEXC at launch, or Gate, Gate + MEXC, or Binance + MEXC), so callers can't redirect it. Only successful, sane replies to QPipe's own subscription update the price
- **Floating prices.** An offer or buy request can be priced at market × (1 + margin), with the margin between −20% and +20%. Offers can set a floor (never sell below) and requests a ceiling (never pay above). The price is taken at the moment of reservation and fixed into it, so the buyer always knows the exact amount to pay
- **Price guards.** Any offer or request can carry a band: it can only be taken while the market is between `guardLow` and `guardHigh` (either bound optional). A seller's **stop-loss** is an offer guarded by `guardHigh`: it stays dormant until the market falls to that level, then sells at its fixed price or at market minus a margin, never below its floor. A `guardLow` on a buy request stops it paying a fixed price after a crash
- **Fail safe.** If the last price is older than the governance setting (1,200 ticks at launch, votable between 60 and 86,400), floating and guarded offers and requests can't be taken at all. Fixed, unguarded trades never touch the feed and work exactly as before
- **Dollar tokens only.** The feed is in USDT, so these features are available only for USD-pegged tokens (USDC). EURC trades use fixed prices
- **Thin markets.** The reference price comes from exchange order books. Someone moving a thin book for a minute could make floating offers briefly cheap, so the frontend sets a floor by default and shareholders can switch to a combined source

## QSwap pipe: stablecoins to any Qubic asset

A buyer who wants a Qubic asset rather than QU doesn't need a second trade. When reserving, they can name a QSwap asset and the minimum amount they'll accept (on a buy request: a minimum per 1M QU, applied to every fill):

- **One step.** When the payment is proven, QPipe spends the buyer's QU on QSwap (`SwapExactQuForAsset`, with the buyer's minimum) and passes the asset to the buyer in the same step. The buyer pays stablecoins and receives the asset; there's nothing to come back for
- **Fails safe to QU.** If the swap isn't possible at that moment (the price moved past the minimum, the pool lost its liquidity, QSwap can't be called), QSwap returns the QU and QPipe sends it to the buyer, exactly as without the pipe. The seller is paid and settled the same way in every case
- **Checked up front.** A pipe target must name an existing QSwap pool, set a minimum, and deliver at least 10M QU, so QSwap's flat 100,000 QU fee stays under 1%. Smaller buy-request remainders simply arrive as QU. QPipe also asks QSwap for a quote when the trade is opened (each reservation, and each piped fill of a buy request) and refuses it if the pool can't give the buyer's minimum right then, before anyone pays or locks anything
- **QPipe keeps nothing.** QSwap's own fees come out of the buyer's QU; QPipe's fee is unchanged, and QU QSwap returns during a pipe is never mistaken for fee income. In the near-impossible case that passing the asset on fails after the swap, it's recorded for the buyer and anyone can finish the delivery (`RetryPipeDelivery`)
- **Optional.** Without a pipe target, nothing changes and QSwap is never called

## On-chain market data

So apps can show a price chart, a trade history and the open offers without relying on any outside API, QPipe keeps a little market data itself: the QUBIC/USDT price from Qubic's Price oracle sampled about every 15 minutes (the last 512 samples, about 5 days), and its last 128 settled trades (price, amount, stablecoin and side). Both are small fixed rings read by free functions; the list of open offers and buy requests comes from what the contract already holds.

## Failure handling

| Kind | Examples | Effect |
|---|---|---|
| Oracle-side | Timeout, unresolvable, query discarded at epoch end | Never counted against a buyer who submitted proof in time; the reservation is held and the buyer retries |
| Buyer-side | Transaction not found or not finalized, any check failing | Counted; after 5 (configurable) or once the grace period ends, the reservation can be expired |

A reservation can never expire while the oracle owes an answer. Deadlines are counted in ticks, so if the network halts, every deadline pauses with it.

## Governance: no admin

There is no admin identity in QPipe. Settings change only through Qubic's standard shareholder proposals (the same interface QUtil uses, compatible with qubic-cli):

- **Who can propose:** any QPIPE shareholder, one active proposal each, for a burned fee (1M QU, itself votable)
- **Who can vote:** one vote per share. Voting rights are fixed when a proposal is created, so buying shares mid-vote can't swing it
- **What passes:** at least two-thirds of all 676 shares must vote, and "yes" must win with more than a third of all shares. Accepted changes apply at the end of the epoch
- **Hard limits no vote can exceed:** frontend fee ≤ 0.5% (a constant, not votable), action fee ≤ 1M QU, reserve target ≤ 10T QU, burned bond share 10–50%, taker fee ≤ 1%, bond ≤ 10%, minimum bond ≤ 1M QU, keeper share ≤ 50%, per-trade cap ≤ 1T QU, per-offer cap ≤ 10T QU and ≥ the per-trade cap, payment windows 60–86,400 ticks with minimum ≤ maximum, grace 60–86,400 ticks, retry limit 1–20, proposal fee ≤ 1B QU, candidate fee 100M–100B QU, market price age 60–86,400 ticks, price source one of four listed. A proposal that passes but breaks any limit changes nothing
- **New tokens:** anyone registers a token as a candidate for a burned fee (1B QU at launch, so filling the 16 candidate slots to block real proposals is costly; shareholders can set it between 100M and 100B QU as the QU price moves); the contract validates its address format and chain and stores it unchangeably. Shareholders then vote to activate "candidate #N", so they vote on exactly that token. Unused candidates expire after 4 epochs; ids are never reused
- **Disabling a token** (for example if an issuer is compromised) is also a vote, and blocks new trades only; open reservations still settle against the stored token

**How shareholders vote, without the command line.** qpipe.org will have a Governance page. A shareholder connects the Qubic Wallet (WalletConnect) or MetaMask with the Qubic Snap and sees:
- how many votes they hold
- each open proposal in plain words ("Raise the action fee from 100 QU to 500 QU"), with the allowed range, the proposer's link, the running tally against the two thresholds, and a countdown to the epoch end
- Yes and No buttons, with an option to split their votes

A form for new proposals refuses values outside the contract's limits before anything is sent, and shows the 1M QU fee. Token votes show the token and router addresses linked to the explorer. Before the wallet opens, the page spells out what will be signed: the contract, the action, the proposal and that no QU is sent.

The page only prepares standard Qubic shareholder transactions (procedures 65534 and 65535) for the user's own wallet to sign. It holds no keys and has no special rights, and anyone can build another one. If qpipe.org went offline, shareholders could still propose and vote with any Qubic wallet or qubic-cli (`-setshareholderproposal`, `-shareholdervote`), so the page never becomes a point of control.

## Fees and revenue

| Source | Amount | Destination |
|---|---|---|
| Taker fee | 0.3% of settled QU (buyer on sell offers, seller on buy requests) | 80% QPIPE shareholders each epoch, 20% burned to refill QPipe's own execution fee reserve |
| Maker fee | 0 | Free listings |
| Oracle fees | 2,000 QU per proof submitted (two log queries), paid by the buyer | Burned by the oracle system |
| Action fee | 100 QU (votable, up to 1M) on each proof, cancel and refused call; whatever the caller sent beyond it is returned | Burned into QPipe's execution fee reserve |
| Lapsed bond | 25% of the bond of a reservation that wasn't paid in time (votable 10–50%) | Burned into QPipe's execution fee reserve |
| Frontend fee (optional) | Up to 0.5% of the trade, set by the app the taker uses, paid on settlement only | The frontend that brought the trade; QPipe keeps none of it |
| Forfeited bond | 1% of the trade, minimum 100,000 QU | 90% to the seller, 10% to whoever expires the reservation |
| Proposal / candidate fees | 1M / 1B QU | Burned; candidate fee adjustable by vote (100M–100B) |
| Price feed | About 10,000 QU per epoch (one update a minute) | Paid by whoever renews the subscription, or from the fee pool |
| QSwap pipe (optional) | QSwap's own fees: 100,000 QU flat plus 0.3%, from the buyer's QU | QSwap, under its own rules; nothing extra to QPipe |

## Questions computors may ask

**Does running QPipe make my node depend on anything outside Qubic?**
No. QPipe calls no external service, no API and no library. It uses only the QPI, two oracle interfaces already in core (`EvmLogRead` for payment proofs and `Price` for the optional market-price features) and one existing Qubic contract, QSwap, only for buyers who choose the pipe. Fixed-price trades never use the `Price` feed, and trades without a pipe never call QSwap. The website is optional and open source; the contract works through qubic-cli alone.

**Who controls it after launch? What if the team disappears?**
Nobody controls it. There is no admin key, no funding milestone and no off-chain operator. If the authors vanished tomorrow, trades would keep settling, fees would keep flowing to shareholders, and shareholders could still add tokens and tune settings by vote.

**Could it be used to cash out stolen QU?**
A thief could sell QU here, as on any exchange or OTC desk. QPipe makes that harder rather than easier: every trade is public on-chain and permanently links the Qubic seller to an EVM receiving address, per-trade and per-offer caps limit size, and the buyer must actively choose each offer. It holds no funds that could be frozen or redirected, so it cannot be used to launder through a pool.

**How far can the oracle be trusted?**
A payment counts only when 451 of 676 computors agree on the same finalized log. Value at risk is capped per trade and per offer until the oracle has a track record, and shareholders can raise the caps by vote. The independence of oracle machines' EVM data sources is the main open question for the core team, and the caps follow from it.

**Will it run out of fuel?**
Every Qubic contract has an execution fee reserve: a separate allowance that core keeps for it, not the QU the contract holds. Computors report how much computing each contract used, and the agreed amount is taken from its reserve. Users' QU locked in QPipe is never touched by these fees. A contract adds to its reserve by burning QU: the QU is destroyed and the same amount is added to the reserve. Anyone can also top up any contract's reserve by burning QU for it through QUtil (`BurnQubicForContract`).

If the reserve reaches zero, QPipe doesn't lose anything, but it pauses: calls to it are refused and the QU sent with them is returned, so no one can trade, cancel or settle until it's refilled. Its end-of-epoch step still runs, though, and that is where QPipe burns its fees, so it can refill itself at the next epoch end from fees it is already holding. Anyone can also refill it at any time through QUtil.

So at the end of every epoch, QPipe burns 20% of the fees it collected that week to refill its own reserve and pays the other 80% to shareholders. Shareholders can change the 20% by vote. The more QPipe is used, the more fuel it earns, so busy weeks pay for themselves. The QU paid to register a new token candidate is burned the same way.

The IPO's burned bids are the starting reserve. Three more things stop it running down:
- **A reserve target** (1B QU at launch, votable). While the reserve is below it, the epoch's fees are burned first, up to all of them, before any dividend.
- **A small action fee** (100 QU at launch, votable) on every proof, cancel and refused call, burned into the reserve, so nobody can make the contract work for free by sending calls it will refuse. Failures that aren't the caller's doing (the oracle refusing a proof's query) are still refunded in full.
- **A quarter of every lapsed bond is burned.** So reserving your own offer from a second wallet, to clog the reservation table, costs QU every time.

QPipe's routine work is light. Its heaviest job is clearing out old payment records (kept for 4 epochs as a second guard against a payment being claimed twice; the first is that every payment must carry its own trade's nonce), and that only runs when the table holding them is half full, not every epoch.

**Is this a bridge?**
No. Nothing is locked on the other chain, no wrapped token is minted, and no signer set holds funds. Each trade is two people paying each other, with Qubic checking the proof.

## Safety

- **No custody of stablecoins**, and no way for anyone to take user QU
- **The seller cannot refuse settlement**, and the buyer cannot receive QU without a finalized, exactly matching payment signed for that trade
- **Old payments can't be reused as proof**: each trade's payment must carry a nonce the contract generated for it, signed by the buyer's address. A test reproduces the old-payment attack this prevents
- **Replay-proof**: every payment settles at most once, checked twice; records are kept for at least 52 epochs
- **Launch caps**: 100B QU per trade and 1T QU per offer
- **Permissionless clean-up**: anyone can expire an overdue reservation and earns a share of the bond
- **Market-priced trades fail safe**: floating and guarded offers and requests can't be taken without a fresh market price, and a reservation's price never changes once made
- **Piped trades fail safe**: if the QSwap swap can't meet the buyer's minimum, the buyer receives the QU instead; QPipe never keeps the asset
- **A failed call returns everything but a small action fee** (100 QU at launch), which refills QPipe's execution fee reserve; failures that aren't the caller's doing are refunded in full
- **No table can be used to lose or lock funds.** Each was filled to capacity in a test: a full used-payments table still settles a valid payment (each proof is already bound to its reservation), a full stranded-asset table sends the buyer QU instead of attempting the swap, a full offer or request table replaces its smallest idle entry with a larger new one and refunds it in full, and a full reservation table only delays new reservations, at the cost of bonds
- **No testnet tokens, ever**: a token candidate on a chain the oracle doesn't serve, or on a known EVM testnet (Sepolia, Holesky, Hoodi, Base/Arbitrum/OP Sepolia, Amoy, Fuji, BSC testnet), is refused before any vote, even though `EvmLogRead` lists Sepolia. Testnet tokens are free, so a mistaken vote could otherwise let worthless payments buy real QU
- **QU sent by mistake goes back**: a plain transfer from a wallet to the contract address (not a procedure call) is returned to the sender at once through `POST_INCOMING_TRANSFER`. QU arriving from other contracts isn't bounced, to avoid loops between contracts; it joins the fee pool rather than being stranded

## Dependencies

None outside Qubic. QPI plus the `EvmLogRead` and `Price` oracle interfaces, and the QSwap contract (index 13) for the optional pipe; further oracle interfaces only when new rails are added by later proposals. Its shares trade on QX like any contract's.

## Capacity

Contract state is about 7.1 MB (7,108,816 bytes, measured against the real QPI; about 0.7% of the 1 GB limit): 4,096 offers, 4,096 buy requests, 8,192 open reservations, 16 tokens, 16 token candidates, 16 proposal slots, 64 stranded-asset records and 32,768 used-payment records, kept for 4 epochs.

## Testing and review

- Passes the official `contract-verify` compliance check
- Type-checks inside current `qubic/core` (`develop`) with no errors attributable to QPipe
- 102 native test scenarios pass under AddressSanitizer and UBSan, covering the frontend fee, the action fee, the reserve target, the bond burn, every table filled to capacity, router payments (every field of `Paid`, the token's own `Transfer` still required, transfer-fee tokens, the old-payment attack, router candidates through a vote), seller confirmation, every malformed or malicious log, replay, payment hijack, reuse of old or unrelated payments, forged or mismatched authorizations, either half of a proof failing or being lost, oracle timeouts, queries lost at epoch end, expiry payouts, both trade directions, partial fills and remainders, QU sent to the contract by mistake, the price feed subscription, floating prices with floors and ceilings, price guards and stop-losses, stale prices, the QSwap pipe (asset delivered, QU fallback in five failure cases, target checks, stranded-asset retry), the rail and one-currency rules and governance: shareholder-only proposals, quorum and majority, rights fixed at proposal time, every parameter at its limit, every out-of-bounds change rejected, the candidate token lifecycle and index wrap-around. The voting tests run core's own shareholder-proposal macros
- Two tests run the real signed USDC payment on Base through the contract using the oracle's actual replies for both logs: it settles a reservation made for that payment, and it is refused by a reservation it wasn't signed for, even with signer, payee and amount all matching
- Three more feed the contract's log decoder real mainnet bytes, to prove it reads `EvmLogRead` replies correctly: a USDC transfer on Base (log 66 of a 73-log transaction), a non-Transfer log that is rejected, and a USDT0 transfer on Arbitrum used purely as a sample of real Transfer bytes. These are decoding tests only. USDT0 is not a launch token and can't be traded, because it doesn't support EIP-3009
- 116 security checks were each disabled in turn; a test caught every one (the fee and table-limit safeguards added since have their own tests and will go through the same check before the vote)
- The router has its own suite (`evm/`): 17 Foundry tests including 2,000-run fuzzing, the exact log order QPipe relies on, tokens with and without return values, every revert path, and deployment at the same address on different chains; 12 deliberate bugs, each caught
- A randomized stress test runs thousands of random trading sequences (many partial fills, router and EIP-3009 tokens, seller confirmations, right, wrong and replayed payments, oracle failures, expiries, cancellations, market moves, QSwap failures and epoch changes) and checks after every action that no QU is created or lost, every QU held is owed to someone, and no payment settles twice or wrongly. It also uses frontend fees and votes the new fee settings at random. 2,000 runs of 600 actions pass. It found two bookkeeping bugs, both fixed and covered by tests: a sold-out offer wasn't removed from the table, and a buy request emptied by an unpaid last fill stayed open
- The same scenarios (74) are ported to `qubic/core`'s own GoogleTest harness (`test/contract_qpipe.cpp`), and **all 74 pass** compiled against the real QPI (core-lite, on Linux). They run against the real oracle engine (including a real `Price` subscription, matched against one built with core's own currency ids), real shareholder voting, real QX share transfers and the real QSwap contract (a pipe that buys the asset, and one that falls back to QU)
- **Before the vote:** a green run of the core GoogleTest suite in core's own MSVC build (it already passes against the real QPI on Linux), core developer review of the PR, an independent audit (contract and router), and a multi-node testnet run against Ethereum Sepolia, including a real router payment. The proposal is opened only after all four, and the code is frozen from then on

## Known limits

**QPipe is built for everyday amounts, not whales.** It suits someone moving a few hundred or a few thousand dollars between QU and stablecoins without an exchange account. Large holders moving big sums will usually do better elsewhere, because:

- **Costs grow with the trade.** The 0.3% taker fee is charged on every trade, and an app may add its own fee of up to 0.5%, so a taker can pay up to 0.8%. Large centralised exchanges often charge less, especially at volume tiers. Piping into a Qubic asset adds QSwap's 0.3%, its 100,000 QU flat fee and the price impact of the swap, which is large on shallow pools
- **Big amounts must be split.** One trade is capped at 100B QU and one offer or request at 1T QU at launch (both votable). A large amount becomes many trades, and each needs its own stablecoin payment (its own gas, which is significant on Ethereum), its own proof (2,100 QU) and its own payment window. Only one trade can be open at a time between the same buyer address and seller address
- **Capital is tied up.** The buyer locks a 1% bond for each trade until it settles, and a seller's QU stays locked in the offer until it is taken or cancelled
- **Liquidity is only what people post.** There is no order book depth or market maker. A large order fills only if enough counterparties offer that size at that price, and splitting it across many sellers takes time while the market moves
- **The buyer pays first.** Stablecoins go straight to the seller before the trade is proven. Oracle failures never count against the buyer and extend the grace period, and the seller can confirm a payment without a proof, but a payment that lands after the reservation has expired, or from a different address than the one declared, can't settle on-chain and relies on the seller's goodwill. The larger the payment, the more that matters
- **No speed advantage.** Each trade waits for EVM finality and an oracle reply, so it takes minutes

- At launch only EVM chains and EIP-3009 tokens (native USDC and EURC) are supported. Other ERC-20 tokens can be added by vote as router tokens once QPipeRouter is deployed on their chain. Tron, Solana and other chain families need their own Qubic payment oracles first
- Router payments need an approval first (exact amount by default, so nothing stays approved), and a token that charges transfer fees can't settle
- Buyers need a wallet that can sign EIP-712 typed data (MetaMask, Rabby, Coinbase Wallet and most WalletConnect wallets can); the app builds the signature request
- Floating prices and price guards are available for USD tokens only, because the `Price` feed is QUBIC/USDT
- Settlement waits for EVM finality, so trades take minutes rather than seconds
- A pipe's minimum is checked against QSwap at reservation, but the swap happens when the payment is proven, minutes later; if the pool moves in between, a tight minimum may fall back to QU, a loose one may get a worse rate. Many QSwap pools are shallow, so large piped buys move the price; the minimum protects the buyer
- Buy requests need the buyer to respond to a fill within the payment window; the frontend notifies them

## Links

- Core PR: [link to be added]
- Audit report: [link to be added]
- Testnet results: [link to be added]
- Frontend (open source) and design: [link to be added]
- Contact: [to be added]

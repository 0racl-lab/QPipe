using namespace QPI;

// ============================================================================
// QPipe (contract QPIPE) - trustless peer-to-peer QU <-> stablecoin swaps, verified by oracles
//
// QU is locked in this contract. The stablecoin (USDC or EURC at launch) moves
// wallet to wallet on another chain. The contract proves each payment with a
// Qubic oracle and only then releases the QU. No bridge, no wrapped token, no
// custody of the stablecoin, no arbitrator.
//
// Payment rails: every token, offer, buy request and reservation belongs to
// one rail, i.e. one kind of oracle proof:
//   QPIPE_RAIL_EVM_LOG (1): an ERC-20 payment proven by two logs read by the
//     EvmLogRead oracle: either an EIP-3009 transferWithAuthorization (USDC,
//     EURC) or a payment through QPipeRouter (USDT and other tokens without
//     EIP-3009; see evm/). Covers every EVM chain that oracle serves (Ethereum, Arbitrum,
//     BSC, Polygon, Base, Optimism, Avalanche, ...). New EVM chains need no
//     change here: they become usable when core adds them to EvmLogRead.
//   Further rails (e.g. Tron, Solana, Bitcoin) are added by a contract upgrade
//   when their oracle interfaces go live: one address check, one query branch
//   in SubmitPayment and one notification that verifies the reply and calls
//   ResolvePayment. Everything else (escrow, deadlines, bonds, replay
//   protection, settlement) is shared.
//
// Governance: there is no admin. Nobody can move user funds, and every
// setting is changed only by a QPIPE shareholder vote (Qubic's standard
// shareholder proposals, applied at END_EPOCH):
//   - Params (fees, bond, caps, windows, grace, retries) and the proposal fee:
//     one variable per proposal, applied only if the result stays inside the
//     compile-time bounds below.
//   - New tokens: anyone registers a candidate (validated, then immutable),
//     including its proof kind and, for router tokens, the router address;
//     shareholders vote to activate candidate #N. Tokens can be disabled and
//     re-enabled by vote. The launch whitelist is fixed in INITIALIZE.
//
// Two ways to trade, both ending in the same Reservation:
//   Sell offer : a seller locks QU; a buyer Reserves part of it (QU bond),
//                pays, submits the proof.
//   Buy request: a buyer posts a request with a QU bond; a seller fills it by
//                locking QU; the buyer pays and submits the proof.
//
// Payment check for the EVM rail: two consecutive logs of one transaction.
// The Transfer (log paymentIndex, CheckEvmTransfer) is the same for every token:
//   emitted by the whitelisted token, topicCount == 3, from == buyer address,
//   to == seller address, amount == exact required amount (includes a
//   per-reservation tag).
// Its companion ties it to this reservation, by the token's proof kind:
//   EIP-3009 (CheckEvmAuth), log paymentIndex - 1: AuthorizationUsed(authorizer,
//     nonce) from the token, authorizer == buyer address, nonce == authNonce.
//     The token emits it immediately before the Transfer it authorizes, and
//     only the owner of the buyer address can sign it.
//   Router (CheckRouterPaid), log paymentIndex + 1: Paid(orderRef, payer, token,
//     seller, amount) from the token's whitelisted QPipeRouter, orderRef ==
//     authNonce, payer == buyer address, token, seller and amount as above.
//     The router emits it immediately after the token's Transfer.
//   The authNonce is derived from the reservation, so no earlier payment can
//   carry it. This stops an old or unrelated transfer being claimed as payment.
// For every rail: (rail, chainId, paymentRef, paymentIndex) never used before.
//
// Seller confirmation: the seller can settle a reservation without a proof
// (ConfirmPayment), e.g. for a buyer who paid outside the app. Only the seller
// can lose by doing so.
//
// Market price features (USD tokens only): QPipe keeps a live QUBIC/USDT price from Qubic's Price
// oracle through a subscription (renewed once per epoch by anyone; paid by the caller or the fee pool).
//   Floating price: an offer or buy request priced at market * (1 + margin), margin within +-20%,
//     with an optional floor (offers) or ceiling (requests). The price is fixed at the moment of
//     reservation, so the buyer always knows the exact amount to pay.
//   Price guard: an offer or request can only be taken while the market is inside [guardLow, guardHigh]
//     (either bound optional). A stop-loss is an offer guarded by guardHigh: dormant until the market
//     falls to that level.
//   If the market price is older than params.maxPriceAgeTicks, floating and guarded offers and
//   requests cannot be taken at all (fail safe). Fixed, unguarded ones never depend on the feed.
//
// QSwap pipe: a buyer can ask for their QU to arrive as a Qubic asset instead. When the payment is
// proven, QPipe spends the buyer's QU on QSwap (SwapExactQuForAsset, with the buyer's minimum) and passes
// the asset on in the same step. If the swap is not possible (price past the minimum, no liquidity,
// QSwap unavailable) the buyer gets the QU, exactly as without the pipe. QSwap's fees come out of the
// buyer's QU. QPipe never keeps the asset: in the near-impossible case that passing it on fails, it is
// recorded for the buyer and anyone can retry the delivery (RetryPipeDelivery).
//
// Failure handling:
//   oracle-side failures (timeout, unresolvable, query lost at epoch end)
//   never count against a buyer who submitted proof in time; buyer-side
//   failures (tx not found / not finalized / check failed) are counted and
//   capped. Value at risk is capped per trade and per offer.
//
// Addresses are 32-byte words. On the EVM rail they are right-aligned exactly
// like an EVM log topic (upper 12 bytes zero). Payment references are 64
// bytes so that 64-byte transaction ids (e.g. Solana signatures) fit; EVM
// uses the first 32 bytes (tx hash) and requires the rest to be zero.
// Amounts are compared at 6 decimals ("micro"); tokens with more decimals
// are scaled exactly.
// ============================================================================

constexpr uint64 QPIPE_MAX_OFFERS = 4096;
constexpr uint64 QPIPE_MAX_REQUESTS = 4096;
constexpr uint64 QPIPE_MAX_RESERVATIONS = 8192;
constexpr uint64 QPIPE_MAX_TOKENS = 16;
constexpr uint64 QPIPE_MAX_USED_PAYMENTS = 32768;    // defence in depth: each proof is already bound to one reservation
constexpr uint64 QPIPE_LIST_PAGE = 8;

// Compile-time bounds no vote can exceed
constexpr uint64 QPIPE_MAX_TAKER_FEE_BPS = 100;            // 1%
constexpr uint64 QPIPE_MAX_BOND_BPS = 1000;                // 10%
constexpr uint64 QPIPE_MAX_KEEPER_PERCENT = 50;
constexpr uint64 QPIPE_MAX_PRICE = 1000000000ULL;          // micro-USDT per 1M QU (= 1,000 USDT per 1M QU)
constexpr uint64 QPIPE_MAX_TRADE_QU = 1000000000000ULL;    // absolute ceiling for params.maxTradeQu
constexpr uint64 QPIPE_MAX_OFFER_QU = 10000000000000ULL;   // absolute ceiling for params.maxOfferQu
constexpr uint64 QPIPE_MIN_FILL_QU = 1000000ULL;
constexpr uint64 QPIPE_MIN_PAYMENT_MICRO = 100000ULL;      // 0.10 USDT minimum per trade
constexpr uint64 QPIPE_TAG_MODULUS = 9999ULL;              // tag adds 0.000001 .. 0.009999 USDT
constexpr uint64 QPIPE_USED_PAYMENT_KEEP_EPOCHS = 4;
constexpr uint32 QPIPE_ORACLE_TIMEOUT_MS = 60000;
constexpr uint64 QPIPE_PAYMENT_REF_SIZE = 64;
constexpr uint64 QPIPE_MAX_LOG_INDEX = 1000000ULL;         // EVM: a receipt never has this many logs; keeps index + 1 in range
constexpr uint64 QPIPE_MIN_GRACE_TICKS = 60;
constexpr uint64 QPIPE_MAX_GRACE_TICKS = 86400;
constexpr uint64 QPIPE_MAX_BUYER_FAILURES_CAP = 20;
constexpr uint64 QPIPE_MIN_WINDOW_TICKS = 60;
constexpr uint64 QPIPE_MAX_WINDOW_TICKS = 86400;
constexpr uint64 QPIPE_MAX_FRONTEND_FEE_BPS = 50;           // 0.5%, fixed: no vote can raise it
constexpr uint64 QPIPE_DEFAULT_ACTION_FEE = 100;
constexpr uint64 QPIPE_MAX_ACTION_FEE = 1000000;
constexpr uint64 QPIPE_DEFAULT_RESERVE_TARGET = 1000000000ULL;   // 1B QU
constexpr uint64 QPIPE_MAX_RESERVE_TARGET = 10000000000000ULL;
constexpr uint64 QPIPE_DEFAULT_BOND_BURN_PERCENT = 25;
constexpr uint64 QPIPE_MIN_BOND_BURN_PERCENT = 10;          // self-dealing must always cost something
constexpr uint64 QPIPE_MAX_BOND_BURN_PERCENT = 50;

// Market price (Price oracle subscription, QUBIC/USDT)
constexpr uint8 QPIPE_PRICE_FIXED = 0;
constexpr uint8 QPIPE_PRICE_FLOATING = 1;
constexpr sint64 QPIPE_MAX_MARGIN_BPS = 2000;              // floating price: market +-20%
constexpr uint32 QPIPE_PRICE_FEED_PERIOD_MS = 60000;       // one update a minute
constexpr uint64 QPIPE_MIN_PRICE_AGE_TICKS = 60;
constexpr uint64 QPIPE_MAX_PRICE_AGE_TICKS = 86400;
constexpr uint64 QPIPE_PRICE_SOURCE_MEXC = 0;
constexpr uint64 QPIPE_PRICE_SOURCE_GATE = 1;
constexpr uint64 QPIPE_PRICE_SOURCE_GATE_MEXC = 2;         // mean of both
constexpr uint64 QPIPE_PRICE_SOURCE_BINANCE_MEXC = 3;      // mean of both
constexpr uint64 QPIPE_PRICE_SOURCE_COUNT = 4;
constexpr uint64 QPIPE_ID_QUBIC = 0x4349425551ULL;         // "QUBIC" packed into the first bytes of an id
constexpr uint64 QPIPE_ID_USDT = 0x54445355ULL;            // "USDT"

// QSwap pipe: the buyer's QU can be delivered as a Qubic asset bought on QSwap in the same step
constexpr sint64 QPIPE_QSWAP_SWAP_FEE = 100000;            // QSwap's flat fee per swap (QSWAP_ADDITIONAL_FEE)
constexpr uint64 QPIPE_MIN_PIPE_QU = 10000000ULL;          // piped trades deliver at least 100x that fee
constexpr uint64 QPIPE_MAX_SWAP_RATE = 1000000000000ULL;   // buy requests: max "minimum asset units per 1M QU"
constexpr uint64 QPIPE_MAX_STRANDED = 64;                  // asset deliveries waiting for a retry

// On-chain market data for trading apps: a price history and a tape of recent trades (ring buffers)
constexpr uint64 QPIPE_PRICE_HISTORY = 512;                // market price samples kept
constexpr uint32 QPIPE_PRICE_HISTORY_EVERY_TICKS = 900;    // one sample per ~15 minutes: about 5 days in all
constexpr uint64 QPIPE_TRADE_HISTORY = 128;                // settled trades kept

// Shareholder governance
constexpr uint64 QPIPE_CONTRACT_ASSET_NAME = 297699725393;  // "QPIPE"
constexpr uint16 QPIPE_PROPOSAL_SLOTS = 16;
constexpr sint64 QPIPE_DEFAULT_PROPOSAL_FEE = 1000000;     // burned; proposers must also possess a QPIPE share
constexpr sint64 QPIPE_MAX_PROPOSAL_FEE = 1000000000;
constexpr uint64 QPIPE_MAX_CANDIDATES = 16;
// Well-known EVM testnets. Testnet tokens are free, so no token on these chains may ever be listed,
// even if the oracle serves the chain (EvmLogRead lists Sepolia) and shareholders vote for it.
constexpr uint64 QPIPE_TESTNET_SEPOLIA = 11155111;
constexpr uint64 QPIPE_TESTNET_HOLESKY = 17000;
constexpr uint64 QPIPE_TESTNET_HOODI = 560048;
constexpr uint64 QPIPE_TESTNET_BASE_SEPOLIA = 84532;
constexpr uint64 QPIPE_TESTNET_ARBITRUM_SEPOLIA = 421614;
constexpr uint64 QPIPE_TESTNET_OP_SEPOLIA = 11155420;
constexpr uint64 QPIPE_TESTNET_POLYGON_AMOY = 80002;
constexpr uint64 QPIPE_TESTNET_AVALANCHE_FUJI = 43113;
constexpr uint64 QPIPE_TESTNET_BSC = 97;
// Token candidate fee: burned. There are only QPIPE_MAX_CANDIDATES slots, each held for
// QPIPE_CANDIDATE_KEEP_EPOCHS, so the fee must make filling them all to block real proposals costly.
// Shareholders can move it within these bounds to follow the QU price.
constexpr uint64 QPIPE_DEFAULT_CANDIDATE_FEE = 1000000000ULL;     // 1B QU
constexpr uint64 QPIPE_MIN_CANDIDATE_FEE = 100000000ULL;          // 100M QU
constexpr uint64 QPIPE_MAX_CANDIDATE_FEE = 100000000000ULL;       // 100B QU
constexpr uint64 QPIPE_CANDIDATE_KEEP_EPOCHS = 4;

// Governance variables (index of variableOptions.variable in a shareholder proposal)
constexpr uint64 QPIPE_GOV_TAKER_FEE_BPS = 0;
constexpr uint64 QPIPE_GOV_BOND_BPS = 1;
constexpr uint64 QPIPE_GOV_MIN_BOND = 2;
constexpr uint64 QPIPE_GOV_BURN_PERCENT = 3;
constexpr uint64 QPIPE_GOV_KEEPER_PERCENT = 4;
constexpr uint64 QPIPE_GOV_MAX_TRADE_QU = 5;
constexpr uint64 QPIPE_GOV_MAX_OFFER_QU = 6;
constexpr uint64 QPIPE_GOV_GRACE_TICKS = 7;
constexpr uint64 QPIPE_GOV_MAX_BUYER_FAILURES = 8;
constexpr uint64 QPIPE_GOV_MIN_WINDOW_TICKS = 9;
constexpr uint64 QPIPE_GOV_MAX_WINDOW_TICKS = 10;
constexpr uint64 QPIPE_GOV_PROPOSAL_FEE = 11;
constexpr uint64 QPIPE_GOV_ACTIVATE_CANDIDATE = 12;        // value = candidateId
constexpr uint64 QPIPE_GOV_ENABLE_TOKEN = 13;              // value = token index
constexpr uint64 QPIPE_GOV_DISABLE_TOKEN = 14;             // value = token index
constexpr uint64 QPIPE_GOV_CANDIDATE_FEE = 15;
constexpr uint64 QPIPE_GOV_MAX_PRICE_AGE_TICKS = 16;
constexpr uint64 QPIPE_GOV_PRICE_SOURCE = 17;              // value = QPIPE_PRICE_SOURCE_*; used from the next subscription
constexpr uint64 QPIPE_GOV_ACTION_FEE = 18;
constexpr uint64 QPIPE_GOV_RESERVE_TARGET = 19;
constexpr uint64 QPIPE_GOV_BOND_BURN_PERCENT = 20;
constexpr uint64 QPIPE_GOV_VARIABLE_COUNT = 21;

// Payment rails (0 is never valid, so zeroed records match no rail)
constexpr uint8 QPIPE_RAIL_EVM_LOG = 1;

// How an EVM-rail token's payment is tied to one reservation (Token.proof)
constexpr uint8 QPIPE_PROOF_EIP3009 = 0;    // AuthorizationUsed(buyer, authNonce) from the token, right before the Transfer
constexpr uint8 QPIPE_PROOF_ROUTER = 1;     // Paid(authNonce, buyer, token, seller, amount) from QPipeRouter, right after the Transfer
constexpr uint8 QPIPE_PROOF_COUNT = 2;

// Currency a token is pegged to. An offer or buy request has one price, so all the tokens it accepts
// must share one currency (a USD price must never be paid in EUR).
constexpr uint8 QPIPE_CURRENCY_USD = 0;
constexpr uint8 QPIPE_CURRENCY_EUR = 1;
constexpr uint8 QPIPE_CURRENCY_COUNT = 2;

// Reservation status / source
constexpr uint8 QPIPE_RES_RESERVED = 1;
constexpr uint8 QPIPE_RES_VERIFYING = 2;
constexpr uint8 QPIPE_SRC_OFFER = 1;
constexpr uint8 QPIPE_SRC_REQUEST = 2;

// Return codes
constexpr uint8 QPIPE_OK = 0;
constexpr uint8 QPIPE_ERR_FEE = 1;
constexpr uint8 QPIPE_ERR_NOT_AUTHORIZED = 2;      // e.g. cancelling someone else's offer
constexpr uint8 QPIPE_ERR_INVALID_INPUT = 3;
constexpr uint8 QPIPE_ERR_NOT_FOUND = 4;
constexpr uint8 QPIPE_ERR_CLOSED = 5;
constexpr uint8 QPIPE_ERR_CAPACITY = 6;
constexpr uint8 QPIPE_ERR_LIMITS = 7;
constexpr uint8 QPIPE_ERR_TOKEN = 8;
constexpr uint8 QPIPE_ERR_ADDRESS = 9;
constexpr uint8 QPIPE_ERR_PAIR_BUSY = 10;
constexpr uint8 QPIPE_ERR_WRONG_STATE = 11;
constexpr uint8 QPIPE_ERR_DEADLINE = 12;
constexpr uint8 QPIPE_ERR_PAYMENT_USED = 13;
constexpr uint8 QPIPE_ERR_ORACLE = 14;
constexpr uint8 QPIPE_ERR_NOT_EXPIRED = 15;
constexpr uint8 QPIPE_INFO_REVERTED = 16;      // expiry call found a lost oracle query and reopened the reservation
constexpr uint8 QPIPE_ERR_PRICE_STALE = 17;    // floating/guarded: no market price newer than params.maxPriceAgeTicks
constexpr uint8 QPIPE_ERR_PRICE_GUARD = 18;    // guarded: market outside the offer's or request's band
constexpr uint8 QPIPE_ERR_SWAP = 19;           // pipe target invalid: no QSwap pool, amount too small, no minimum

// Log types
constexpr uint32 QPIPE_LOG_OFFER_CREATED = 1;
constexpr uint32 QPIPE_LOG_OFFER_CANCELLED = 2;
constexpr uint32 QPIPE_LOG_REQUEST_CREATED = 3;
constexpr uint32 QPIPE_LOG_REQUEST_CANCELLED = 4;
constexpr uint32 QPIPE_LOG_RESERVED = 5;
constexpr uint32 QPIPE_LOG_PROOF_SUBMITTED = 6;
constexpr uint32 QPIPE_LOG_SETTLED = 7;
constexpr uint32 QPIPE_LOG_BUYER_FAILURE = 8;
constexpr uint32 QPIPE_LOG_ORACLE_FAILURE = 9;
constexpr uint32 QPIPE_LOG_EXPIRED = 10;
constexpr uint32 QPIPE_LOG_CANDIDATE_REGISTERED = 11;
constexpr uint32 QPIPE_LOG_GOVERNANCE_APPLIED = 12;     // refId = variable, amount = value
constexpr uint32 QPIPE_LOG_GOVERNANCE_REJECTED = 13;    // accepted by vote but outside bounds; nothing changed
constexpr uint32 QPIPE_LOG_PIPED = 14;                  // amount = asset units delivered to the buyer
constexpr uint32 QPIPE_LOG_PIPE_FALLBACK = 15;          // swap not possible: amount = QU delivered instead
constexpr uint32 QPIPE_LOG_PIPE_STRANDED = 16;          // bought but not yet passed on: refId = stranded id
constexpr uint32 QPIPE_LOG_SELLER_CONFIRMED = 17;       // the seller confirmed the payment; settled without an oracle proof
constexpr uint32 QPIPE_LOG_OFFER_EVICTED = 18;          // table full: this idle offer was the smallest, its QU returned
constexpr uint32 QPIPE_LOG_REQUEST_EVICTED = 19;        // table full: this idle request had the smallest bond, returned

// ERC-20 Transfer(address,address,uint256) topic, as four big-endian 64-bit words
constexpr uint64 QPIPE_TRANSFER_TOPIC_0 = 0xddf252ad1be2c89bULL;
constexpr uint64 QPIPE_TRANSFER_TOPIC_1 = 0x69c2b068fc378daaULL;
constexpr uint64 QPIPE_TRANSFER_TOPIC_2 = 0x952ba7f163c4a116ULL;
constexpr uint64 QPIPE_TRANSFER_TOPIC_3 = 0x28f55a4df523b3efULL;

// EIP-3009 AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce) topic. Emitted by the
// token contract immediately before the Transfer of a transferWithAuthorization payment (Circle's FiatToken v2: USDC, EURC).
constexpr uint64 QPIPE_AUTH_TOPIC_0 = 0x98de503528ee59b5ULL;
constexpr uint64 QPIPE_AUTH_TOPIC_1 = 0x75ef0c0a2576a824ULL;
constexpr uint64 QPIPE_AUTH_TOPIC_2 = 0x97bfc029a5685b20ULL;
constexpr uint64 QPIPE_AUTH_TOPIC_3 = 0x9e9ec333479b10a5ULL;

// QPipeRouter's Paid(bytes32 indexed orderRef, address indexed payer, address indexed token, address seller,
// uint256 amount) topic (evm/src/QPipeRouter.sol), as four big-endian 64-bit words
constexpr uint64 QPIPE_PAID_TOPIC_0 = 0x060bb954af967ecbULL;
constexpr uint64 QPIPE_PAID_TOPIC_1 = 0x7aa08a0072a7f8feULL;
constexpr uint64 QPIPE_PAID_TOPIC_2 = 0x308ceee2f5d15f4aULL;
constexpr uint64 QPIPE_PAID_TOPIC_3 = 0x9d4a5275a5fe79e9ULL;

// verdict of one oracle reply while a two-log proof is being verified
constexpr uint8 QPIPE_VERDICT_PENDING = 0;
constexpr uint8 QPIPE_VERDICT_OK = 1;
constexpr uint8 QPIPE_VERDICT_BAD = 2;          // the buyer's proof is wrong: counted
constexpr uint8 QPIPE_VERDICT_ORACLE_FAIL = 3;  // the oracle didn't answer: never counted

struct QPIPELogger
{
    uint32 _contractIndex;
    uint32 _type;
    uint64 refId;
    id actor;
    sint64 amount;
    sint8 _terminator;
};

struct QPIPE2
{
};

struct QPIPE : public ContractBase
{
public:
    DEFINE_SHAREHOLDER_PROPOSAL_TYPES(QPIPE_PROPOSAL_SLOTS, QPIPE_CONTRACT_ASSET_NAME);

    struct Token
    {
        Array<uint8, 32> address;   // token contract (EVM: right-aligned)
        Array<uint8, 32> router;    // QPIPE_PROOF_ROUTER: the QPipeRouter on this chain (right-aligned); else zero
        uint64 chainId;             // chain id within the rail (EVM chain id)
        uint8 decimals;             // 6..18
        uint8 enabled;
        uint8 rail;                 // QPIPE_RAIL_*
        uint8 currency;             // QPIPE_CURRENCY_*
        uint8 proof;                // QPIPE_PROOF_*: how a payment is tied to its reservation
    };

    struct Params
    {
        uint64 takerFeeBps;
        uint64 bondBps;
        uint64 minBond;
        uint64 burnPercent;
        uint64 keeperPercent;
        uint64 maxTradeQu;
        uint64 maxOfferQu;
        uint64 graceTicks;
        uint64 maxBuyerFailures;
        uint64 minWindowTicks;
        uint64 maxWindowTicks;
        uint64 candidateFee;        // QU burned per token candidate
        uint64 maxPriceAgeTicks;    // market price older than this can't be used
        uint64 priceSource;         // QPIPE_PRICE_SOURCE_*
        uint64 actionFee;           // QU burned per refused call, cancel and proof
        uint64 reserveTarget;       // while the execution fee reserve is below this, END_EPOCH burns more
        uint64 bondBurnPercent;     // share of a forfeited bond burned, so self-dealing costs QU
    };

    struct Offer
    {
        id seller;
        Array<uint8, 32> sellerAddr;
        uint64 price;               // micro-USDT per 1M QU; floating: the floor (0 = none)
        uint64 minFill;
        uint64 maxFill;
        uint64 quAvailable;
        uint64 quReserved;
        uint32 windowTicks;
        uint16 tokenMask;           // only tokens of this offer's rail
        uint16 createdEpoch;
        uint8 open;
        uint8 rail;
        sint64 marginBps;           // floating: market * (10000 + marginBps) / 10000
        uint64 guardLow;            // only takeable while market >= guardLow (0 = no bound)
        uint64 guardHigh;           // only takeable while market <= guardHigh (0 = no bound)
        uint8 priceMode;            // QPIPE_PRICE_*
    };

    struct BuyRequest
    {
        id buyer;
        Array<uint8, 32> buyerAddr;
        uint64 price;               // floating: the ceiling (0 = none)
        uint64 minFill;
        uint64 maxFill;
        uint64 quRemaining;
        uint64 bondRemaining;
        uint64 bondBps;             // bond rate fixed at creation
        uint32 windowTicks;
        uint32 activeFills;
        uint16 tokenMask;
        uint16 createdEpoch;
        uint8 open;
        uint8 rail;
        sint64 marginBps;
        uint64 guardLow;
        uint64 guardHigh;
        uint8 priceMode;
        id swapAssetIssuer;         // pipe target (swapAssetName 0 = deliver QU)
        uint64 swapAssetName;
        uint64 swapMinPerMillion;   // minimum asset units per 1M QU delivered
    };

    struct Reservation
    {
        id buyer;
        id seller;
        Array<uint8, 32> buyerAddr;
        Array<uint8, 32> sellerAddr;
        Array<uint8, QPIPE_PAYMENT_REF_SIZE> paymentRef;   // proof submitted (EVM: tx hash, zero padded)
        Array<uint8, 32> authNonce;     // EVM: unique to this reservation; the EIP-3009 nonce, or the router's orderRef
        uint64 sourceId;
        uint64 tradeQu;             // QU the price applies to
        uint64 quLocked;            // QU held for this reservation
        uint64 fee;                 // taker fee in QU, taken from quLocked on settlement
        uint64 bond;                // buyer's bond in QU
        uint64 requiredMicro;       // exact payment at 6 decimals, tag included
        uint64 paymentIndex;        // EVM: receipt-local index of the Transfer log
        sint64 pendingQueryId;      // EVM: query for the Transfer log
        sint64 authQueryId;         // EVM: query for the companion log (AuthorizationUsed before it, or Paid after it)
        uint32 deadlineTick;
        uint32 graceDeadlineTick;
        uint8 tokenIndex;
        uint8 sourceType;
        uint8 status;
        uint8 buyerFailures;
        uint8 proofInTime;
        uint8 rail;
        uint8 transferVerdict;      // QPIPE_VERDICT_*
        uint8 authVerdict;          // QPIPE_VERDICT_* of the companion log
        id swapAssetIssuer;         // pipe target (swapAssetName 0 = deliver QU)
        uint64 swapAssetName;
        sint64 swapMinOut;          // minimum asset units, else QU is delivered
        uint64 price;               // micro-units per 1M QU this trade was made at
        id frontend;                // the frontend that brought the taker (NULL_ID = none)
        uint64 frontendFee;         // QU paid to it on settlement only, out of quLocked
    };

    struct PricePoint
    {
        uint64 price;               // micro-USDT per 1M QU
        uint32 tick;
    };

    struct TradeRecord
    {
        uint64 price;               // micro-units per 1M QU
        uint64 qu;                  // QU traded
        uint32 tick;                // settlement tick
        uint8 tokenIndex;           // which stablecoin (and so which currency)
        uint8 sourceType;           // QPIPE_SRC_OFFER: a buyer took an offer; QPIPE_SRC_REQUEST: a seller filled a bid
    };

    struct StrandedAsset
    {
        id owner;
        id assetIssuer;
        uint64 assetName;
        sint64 amount;
    };

    struct PairKeyData
    {
        Array<uint8, 32> sellerAddr;
        Array<uint8, 32> buyerAddr;
    };

    struct PaymentKeyData
    {
        Array<uint8, QPIPE_PAYMENT_REF_SIZE> paymentRef;
        uint64 rail;
        uint64 chainId;
        uint64 paymentIndex;
    };

    struct TokenCandidate
    {
        Token token;                // enabled = 0 until activated
        id registrant;
        uint64 candidateId;         // unique, never reused
        uint16 registeredEpoch;
        uint8 used;
    };

    struct StateData
    {
        Params params;
        Array<Token, QPIPE_MAX_TOKENS> tokens;
        uint64 tokenCount;
        HashMap<uint64, Offer, QPIPE_MAX_OFFERS> offers;
        HashMap<uint64, BuyRequest, QPIPE_MAX_REQUESTS> requests;
        HashMap<uint64, Reservation, QPIPE_MAX_RESERVATIONS> reservations;
        HashMap<sint64, uint64, QPIPE_MAX_RESERVATIONS> queryToReservation;
        HashMap<id, uint64, QPIPE_MAX_RESERVATIONS> activePairs;
        HashMap<id, uint16, QPIPE_MAX_USED_PAYMENTS> usedPayments;
        uint64 nextOfferId;
        uint64 nextRequestId;
        uint64 nextReservationId;
        sint64 pendingFees;
        uint64 totalTrades;
        uint64 totalVolumeQu;
        sint64 totalFees;
        sint64 totalBurned;
        sint64 totalDividends;
        ProposalVotingT proposals;
        Array<TokenCandidate, QPIPE_MAX_CANDIDATES> candidates;
        uint64 nextCandidateId;
        sint64 proposalFee;
        sint64 priceSubscriptionId; // -1 = none this epoch
        uint64 marketPrice;         // micro-USDT per 1M QU, from the Price oracle
        uint32 marketPriceTick;     // tick of the last valid update
        HashMap<uint64, StrandedAsset, QPIPE_MAX_STRANDED> stranded;
        uint64 nextStrandedId;
        sint64 totalPiped;          // trades delivered as an asset
        uint8 pipeInProgress;       // set while QSwap is called, so its refunds aren't counted as fees
        Array<PricePoint, QPIPE_PRICE_HISTORY> priceHistory;   // ring: entry (n mod size) is the n-th sample
        uint64 priceHistoryCount;
        uint32 lastHistoryTick;
        Array<TradeRecord, QPIPE_TRADE_HISTORY> tradeHistory;   // ring, as above
        uint64 tradeHistoryCount;
        sint64 totalActionFees;     // action fees burned (also in totalBurned)
        sint64 totalFrontendFees;   // paid to frontends
        sint64 totalBondsBurned;    // forfeited-bond shares burned (also in totalBurned)
        uint64 totalEvicted;        // offers and requests replaced by larger ones while the table was full
    };

    // ------------------------------------------------------------------ I/O

    struct CreateOffer_input
    {
        Array<uint8, 32> sellerAddr;
        uint64 price;
        uint64 minFill;
        uint64 maxFill;
        uint32 windowTicks;
        uint16 tokenMask;
        uint8 rail;
        uint8 priceMode;            // QPIPE_PRICE_*
        sint64 marginBps;
        uint64 guardLow;
        uint64 guardHigh;
    };
    struct CreateOffer_output
    {
        uint64 offerId;
        uint8 returnCode;
    };

    struct CancelOffer_input
    {
        uint64 offerId;
    };
    struct CancelOffer_output
    {
        uint8 returnCode;
    };

    struct Reserve_input
    {
        Array<uint8, 32> buyerAddr;
        uint64 offerId;
        uint64 quAmount;
        uint8 tokenIndex;
        id swapAssetIssuer;         // optional pipe target: deliver as this QSwap asset
        uint64 swapAssetName;       // 0 = deliver QU
        sint64 swapMinOut;          // minimum asset units the buyer accepts
        id frontend;                // optional: the frontend paid on settlement
        uint64 frontendFeeBps;      // its fee, at most QPIPE_MAX_FRONTEND_FEE_BPS; out of the QU the buyer gets
    };
    struct Reserve_output
    {
        uint64 reservationId;
        uint64 requiredMicro;
        uint32 deadlineTick;
        uint8 returnCode;
        uint64 price;               // the price this reservation was made at
    };

    struct CreateBuyRequest_input
    {
        Array<uint8, 32> buyerAddr;
        uint64 price;
        uint64 quWanted;
        uint64 minFill;
        uint64 maxFill;
        uint32 windowTicks;
        uint16 tokenMask;
        uint8 rail;
        uint8 priceMode;
        sint64 marginBps;
        uint64 guardLow;
        uint64 guardHigh;
        id swapAssetIssuer;         // optional pipe target for every fill
        uint64 swapAssetName;       // 0 = deliver QU
        uint64 swapMinPerMillion;   // minimum asset units per 1M QU delivered
    };
    struct CreateBuyRequest_output
    {
        uint64 requestId;
        uint64 bond;
        uint8 returnCode;
    };

    struct CancelBuyRequest_input
    {
        uint64 requestId;
    };
    struct CancelBuyRequest_output
    {
        uint8 returnCode;
    };

    struct FillBuyRequest_input
    {
        Array<uint8, 32> sellerAddr;
        uint64 requestId;
        uint64 quAmount;
        uint8 tokenIndex;
        id frontend;                // optional: the frontend paid on settlement
        uint64 frontendFeeBps;      // its fee, at most QPIPE_MAX_FRONTEND_FEE_BPS; paid by the seller on top
    };
    struct FillBuyRequest_output
    {
        uint64 reservationId;
        uint64 requiredMicro;
        uint32 deadlineTick;
        uint8 returnCode;
        uint64 price;               // the price this fill was made at
    };

    struct SubmitPayment_input
    {
        Array<uint8, QPIPE_PAYMENT_REF_SIZE> paymentRef;   // EVM: tx hash in bytes 0..31, rest zero
        uint64 reservationId;
        uint64 paymentIndex;                              // EVM: receipt-local log index
    };
    struct SubmitPayment_output
    {
        sint64 queryId;             // Transfer log query
        sint64 authQueryId;         // companion log query (AuthorizationUsed or Paid)
        uint8 returnCode;
    };

    struct ExpireReservation_input
    {
        uint64 reservationId;
    };
    struct ExpireReservation_output
    {
        uint8 returnCode;
    };

    struct RegisterTokenCandidate_input
    {
        Array<uint8, 32> address;
        Array<uint8, 32> router;    // QPIPE_PROOF_ROUTER: the QPipeRouter on that chain; QPIPE_PROOF_EIP3009: zero
        uint64 chainId;
        uint8 decimals;
        uint8 rail;
        uint8 currency;             // QPIPE_CURRENCY_*
        uint8 proof;                // QPIPE_PROOF_*
    };
    struct RegisterTokenCandidate_output
    {
        uint64 candidateId;
        uint8 returnCode;
    };

    struct GetTokenCandidates_input
    {
    };
    struct GetTokenCandidates_output
    {
        Array<TokenCandidate, QPIPE_MAX_CANDIDATES> candidates;
        uint16 currentEpoch;
    };

    typedef OracleNotificationInput<OI::EvmLogRead> NotifyEvmLog_input;
    typedef NoData NotifyEvmLog_output;
    typedef OracleNotificationInput<OI::Price> NotifyPriceFeed_input;
    typedef NoData NotifyPriceFeed_output;

    struct SubscribePriceFeed_input
    {
    };
    struct SubscribePriceFeed_output
    {
        sint64 subscriptionId;
        uint8 returnCode;
    };

    struct GetMarketPrice_input
    {
    };
    struct GetMarketPrice_output
    {
        uint64 price;               // micro-USDT per 1M QU (0 = never received)
        uint32 updatedTick;
        uint32 currentTick;
        sint64 subscriptionId;      // -1 = no subscription this epoch (anyone can call SubscribePriceFeed)
        uint64 priceSource;
        bit fresh;                  // newer than params.maxPriceAgeTicks: floating and guarded trades allowed
    };

    struct RetryPipeDelivery_input
    {
        uint64 strandedId;
    };
    struct RetryPipeDelivery_output
    {
        sint64 delivered;           // asset units passed on (0 = still waiting)
        uint8 returnCode;
    };

    // The live reservation between a buyer's and a seller's payout address (there is at most one), so an
    // app can find the reservation its Reserve or FillBuyRequest transaction created.
    struct FindReservation_input
    {
        Array<uint8, 32> buyerAddr;
        Array<uint8, 32> sellerAddr;
    };
    struct FindReservation_output
    {
        uint64 reservationId;
        bit found;
    };

    // Market data for trading apps: the price history and recent trades, oldest first within each ring.
    struct GetPriceHistory_input
    {
    };
    struct GetPriceHistory_output
    {
        Array<PricePoint, QPIPE_PRICE_HISTORY> points;   // entry (n mod size) is the n-th sample
        uint64 count;                                     // samples recorded ever (min(count, size) are valid)
    };
    struct GetRecentTrades_input
    {
    };
    struct GetRecentTrades_output
    {
        Array<TradeRecord, QPIPE_TRADE_HISTORY> trades;  // entry (n mod size) is the n-th settled trade
        uint64 count;                                     // trades settled ever
    };

    struct GetStrandedAsset_input
    {
        uint64 strandedId;
    };
    struct GetStrandedAsset_output
    {
        StrandedAsset asset;
        bit found;
    };

    struct GetOffer_input
    {
        uint64 offerId;
    };
    struct GetOffer_output
    {
        Offer offer;
        bit found;
    };

    struct GetBuyRequest_input
    {
        uint64 requestId;
    };
    struct GetBuyRequest_output
    {
        BuyRequest request;
        bit found;
    };

    struct GetReservation_input
    {
        uint64 reservationId;
    };
    struct GetReservation_output
    {
        Reservation reservation;
        Token token;
        uint32 currentTick;
        bit found;
        bit expirable;
    };

    struct GetTokens_input
    {
    };
    struct GetTokens_output
    {
        Array<Token, QPIPE_MAX_TOKENS> tokens;
        uint64 tokenCount;
    };

    struct GetInfo_input
    {
    };
    struct GetInfo_output
    {
        Params params;
        sint64 proposalFee;
        uint64 nextCandidateId;
        uint64 offerCount;
        uint64 requestCount;
        uint64 reservationCount;
        uint64 usedPaymentCount;
        uint64 totalTrades;
        uint64 totalVolumeQu;
        sint64 pendingFees;
        sint64 totalFees;
        sint64 totalBurned;
        sint64 totalDividends;
        sint64 feeReserve;          // this contract's execution fee reserve now
        sint64 totalActionFees;
        sint64 totalFrontendFees;
        sint64 totalBondsBurned;
        uint64 totalEvicted;
    };

    struct IsPaymentUsed_input
    {
        Array<uint8, QPIPE_PAYMENT_REF_SIZE> paymentRef;
        uint64 chainId;
        uint64 paymentIndex;
        uint8 rail;
    };
    struct IsPaymentUsed_output
    {
        bit used;
    };

    struct ListOffers_input
    {
        sint64 startIndex;          // NULL_INDEX (-1) for the first page
    };
    struct ListOffers_output
    {
        Array<Offer, QPIPE_LIST_PAGE> offers;
        Array<uint64, QPIPE_LIST_PAGE> offerIds;
        sint64 nextIndex;           // pass back as startIndex; NULL_INDEX when done
        uint8 count;
    };

    struct ListBuyRequests_input
    {
        sint64 startIndex;
    };
    struct ListBuyRequests_output
    {
        Array<BuyRequest, QPIPE_LIST_PAGE> requests;
        Array<uint64, QPIPE_LIST_PAGE> requestIds;
        sint64 nextIndex;
        uint8 count;
    };

protected:
    // ------------------------------------------------------------- helpers

    // Exact payment at 6 decimals: tradeQu * price / 1e6, split to avoid overflow, plus a per-reservation tag.
    inline static uint64 requiredMicroFor(uint64 tradeQu, uint64 price, uint64 reservationId)
    {
        return div(tradeQu, 1000000ULL) * price + div(mod(tradeQu, 1000000ULL) * price, 1000000ULL) + 1 + mod(reservationId, QPIPE_TAG_MODULUS);
    }

    inline static uint64 baseMicroFor(uint64 tradeQu, uint64 price)
    {
        return div(tradeQu, 1000000ULL) * price + div(mod(tradeQu, 1000000ULL) * price, 1000000ULL);
    }

    // Valid EVM address word: upper 12 bytes zero, lower 20 bytes not all zero.
    struct CheckEvmWord_input
    {
        Array<uint8, 32> word;
    };
    struct CheckEvmWord_output
    {
        bit valid;
    };
    struct CheckEvmWord_locals
    {
        uint64 i;
        bit nonZero;
    };

    PRIVATE_FUNCTION_WITH_LOCALS(CheckEvmWord)
    {
        output.valid = true;
        locals.nonZero = false;
        for (locals.i = 0; locals.i < 32; locals.i++)
        {
            if (locals.i < 12 && input.word.get(locals.i) != 0)
            {
                output.valid = false;
            }
            if (locals.i >= 12 && input.word.get(locals.i) != 0)
            {
                locals.nonZero = true;
            }
        }
        if (!locals.nonZero)
        {
            output.valid = false;
        }
    }

    // Valid payout/payer address for a rail. New rails add their format check here.
    struct CheckAddress_input
    {
        Array<uint8, 32> word;
        uint8 rail;
    };
    struct CheckAddress_output
    {
        bit valid;
    };
    struct CheckAddress_locals
    {
        CheckEvmWord_input evmIn;
        CheckEvmWord_output evmOut;
    };

    PRIVATE_FUNCTION_WITH_LOCALS(CheckAddress)
    {
        output.valid = false;
        if (input.rail == QPIPE_RAIL_EVM_LOG)
        {
            locals.evmIn.word = input.word;
            CALL(CheckEvmWord, locals.evmIn, locals.evmOut);
            output.valid = locals.evmOut.valid;
        }
    }

    // Token mask valid for a new offer/request: non-empty, only existing tokens, all of the given rail.
    struct CheckTokenMask_input
    {
        uint16 tokenMask;
        uint8 rail;
    };
    struct CheckTokenMask_output
    {
        bit valid;
        uint8 currency;             // the mask's one currency (when valid)
    };
    struct CheckTokenMask_locals
    {
        uint64 i;
        uint8 currency;
        bit first;
    };

    PRIVATE_FUNCTION_WITH_LOCALS(CheckTokenMask)
    {
        output.valid = input.tokenMask != 0 && (input.tokenMask >> state.get().tokenCount) == 0;
        locals.first = true;
        locals.currency = 0;
        for (locals.i = 0; output.valid && locals.i < state.get().tokenCount; locals.i++)
        {
            if (((input.tokenMask >> locals.i) & 1) != 0)
            {
                if (state.get().tokens.get(locals.i).rail != input.rail)
                {
                    output.valid = false;
                }
                if (locals.first)
                {
                    locals.currency = state.get().tokens.get(locals.i).currency;
                    locals.first = false;
                }
                else if (state.get().tokens.get(locals.i).currency != locals.currency)
                {
                    output.valid = false;        // one price, one currency
                }
            }
        }
        output.currency = locals.currency;
    }

    // Token usable: index in range, enabled, allowed by mask, on the expected rail.
    struct CheckToken_input
    {
        uint64 tokenIndex;
        uint16 tokenMask;
        uint8 rail;
    };
    struct CheckToken_output
    {
        bit valid;
    };

    PRIVATE_FUNCTION(CheckToken)
    {
        output.valid = input.tokenIndex < state.get().tokenCount
            && state.get().tokens.get(input.tokenIndex).enabled != 0
            && ((input.tokenMask >> input.tokenIndex) & 1) != 0
            && state.get().tokens.get(input.tokenIndex).rail == input.rail;
    }

    // Price oracle reply -> micro-USDT per 1M QU. The oracle says QUBIC = USDT * numerator / denominator,
    // so the price is numerator * 1e12 / denominator, computed by long division to stay inside 64 bits.
    struct PriceFromReply_input
    {
        sint64 numerator;
        sint64 denominator;
    };
    struct PriceFromReply_output
    {
        uint64 price;
        bit valid;
    };
    struct PriceFromReply_locals
    {
        uint64 n;
        uint64 d;
        uint64 r;
        uint64 i;
    };

    PRIVATE_FUNCTION_WITH_LOCALS(PriceFromReply)
    {
        output.valid = false;
        output.price = 0;
        if (input.numerator <= 0 || input.denominator <= 0)
        {
            return;
        }
        locals.n = (uint64)input.numerator;
        locals.d = (uint64)input.denominator;
        for (locals.i = 0; locals.i < 20 && locals.d > 1000000000000000ULL; locals.i++)
        {
            locals.n = div(locals.n, 10ULL);
            locals.d = div(locals.d, 10ULL);
        }
        if (locals.d == 0 || locals.n >= locals.d)
        {
            return;                             // 1 QU worth 1 USDT or more: far above QPIPE_MAX_PRICE
        }
        locals.r = locals.n;
        for (locals.i = 0; locals.i < 4; locals.i++)
        {
            locals.r = locals.r * 1000ULL;
            output.price = output.price * 1000ULL + div(locals.r, locals.d);
            locals.r = mod(locals.r, locals.d);
        }
        output.valid = output.price > 0 && output.price <= QPIPE_MAX_PRICE;
    }

    // The price an offer or buy request trades at right now. Fixed and unguarded: its own price, no feed
    // needed. Otherwise the market price must be fresh, inside the guard band, and for floating prices
    // market * (10000 + margin) / 10000, held at or above an offer's floor / at or below a request's ceiling.
    struct EffectivePrice_input
    {
        uint64 price;
        sint64 marginBps;
        uint64 guardLow;
        uint64 guardHigh;
        uint8 priceMode;
        bit isRequest;
    };
    struct EffectivePrice_output
    {
        uint64 price;
        uint8 returnCode;
    };
    struct EffectivePrice_locals
    {
        uint64 market;
        uint64 p;
    };

    PRIVATE_FUNCTION_WITH_LOCALS(EffectivePrice)
    {
        output.returnCode = QPIPE_OK;
        output.price = input.price;
        if (input.priceMode == QPIPE_PRICE_FIXED && input.guardLow == 0 && input.guardHigh == 0)
        {
            return;
        }
        locals.market = state.get().marketPrice;
        if (locals.market == 0 || (uint64)qpi.tick() > (uint64)state.get().marketPriceTick + state.get().params.maxPriceAgeTicks)
        {
            output.returnCode = QPIPE_ERR_PRICE_STALE;
            return;
        }
        if ((input.guardLow > 0 && locals.market < input.guardLow) || (input.guardHigh > 0 && locals.market > input.guardHigh))
        {
            output.returnCode = QPIPE_ERR_PRICE_GUARD;
            return;
        }
        if (input.priceMode == QPIPE_PRICE_FLOATING)
        {
            locals.p = div(locals.market * (uint64)(10000 + input.marginBps), 10000ULL);
            if (!input.isRequest && input.price > 0 && locals.p < input.price)
            {
                locals.p = input.price;         // never sell below the floor
            }
            if (input.isRequest && input.price > 0 && locals.p > input.price)
            {
                locals.p = input.price;         // never pay above the ceiling
            }
            if (locals.p == 0 || locals.p > QPIPE_MAX_PRICE)
            {
                output.returnCode = QPIPE_ERR_PRICE_GUARD;
                return;
            }
            output.price = locals.p;
        }
    }

    // Pricing settings valid for a new offer or request (currency = the token mask's currency).
    struct CheckPricing_input
    {
        uint64 price;
        sint64 marginBps;
        uint64 guardLow;
        uint64 guardHigh;
        uint8 priceMode;
        uint8 currency;
    };
    struct CheckPricing_output
    {
        uint8 returnCode;
    };

    PRIVATE_FUNCTION(CheckPricing)
    {
        output.returnCode = QPIPE_OK;
        if (input.priceMode > QPIPE_PRICE_FLOATING || input.price > QPIPE_MAX_PRICE
            || input.guardLow > QPIPE_MAX_PRICE || input.guardHigh > QPIPE_MAX_PRICE
            || (input.guardLow > 0 && input.guardHigh > 0 && input.guardLow > input.guardHigh))
        {
            output.returnCode = QPIPE_ERR_INVALID_INPUT;
        }
        else if (input.priceMode == QPIPE_PRICE_FIXED && (input.price == 0 || input.marginBps != 0))
        {
            output.returnCode = QPIPE_ERR_INVALID_INPUT;
        }
        else if (input.priceMode == QPIPE_PRICE_FLOATING && (input.marginBps < -QPIPE_MAX_MARGIN_BPS || input.marginBps > QPIPE_MAX_MARGIN_BPS))
        {
            output.returnCode = QPIPE_ERR_INVALID_INPUT;
        }
        else if ((input.priceMode == QPIPE_PRICE_FLOATING || input.guardLow > 0 || input.guardHigh > 0)
            && input.currency != QPIPE_CURRENCY_USD)
        {
            output.returnCode = QPIPE_ERR_TOKEN;  // the feed is QUBIC/USDT: market features are for USD tokens only
        }
    }

    // A pipe target is valid if it names a QSwap pool, sets a minimum and delivers enough QU that
    // QSwap's flat fee stays small (assetName 0 = no pipe, always valid). With checkQuote, QSwap must
    // also quote at least minOut for the QU that delivery would swap, so a minimum the pool can't meet
    // is refused up front instead of falling back to QU after the buyer has paid.
    struct CheckSwapTarget_input
    {
        id assetIssuer;
        uint64 assetName;
        sint64 minOut;              // > 0 required for a pipe
        uint64 deliveredQu;
        bit checkQuote;
    };
    struct CheckSwapTarget_output
    {
        uint8 returnCode;
    };
    struct CheckSwapTarget_locals
    {
        QSWAP::GetPoolBasicState_input poolIn;
        QSWAP::GetPoolBasicState_output poolOut;
        QSWAP::Fees_input feesIn;
        QSWAP::Fees_output feesOut;
        QSWAP::QuoteExactQuInput_input quoteIn;
        QSWAP::QuoteExactQuInput_output quoteOut;
        sint64 swapQu;
    };

    PRIVATE_FUNCTION_WITH_LOCALS(CheckSwapTarget)
    {
        output.returnCode = QPIPE_OK;
        if (input.assetName == 0)
        {
            return;
        }
        if (input.minOut <= 0 || input.deliveredQu < QPIPE_MIN_PIPE_QU)
        {
            output.returnCode = QPIPE_ERR_SWAP;
            return;
        }
        locals.poolIn.assetIssuer = input.assetIssuer;
        locals.poolIn.assetName = input.assetName;
        CALL_OTHER_CONTRACT_FUNCTION_E(QSWAP, GetPoolBasicState, locals.poolIn, locals.poolOut, poolError);
        if (poolError != NoCallError || locals.poolOut.poolExists == 0
            || locals.poolOut.reservedQuAmount <= 0 || locals.poolOut.reservedAssetAmount <= 0)
        {
            output.returnCode = QPIPE_ERR_SWAP;
            return;
        }
        if (!input.checkQuote)
        {
            return;
        }
        // delivery swaps what is left after QSwap's transfer fee (kept to pass the asset on);
        // QSwap then takes its flat fee from that before pricing the swap
        CALL_OTHER_CONTRACT_FUNCTION_E(QSWAP, Fees, locals.feesIn, locals.feesOut, feesError);
        locals.swapQu = (sint64)input.deliveredQu - (sint64)locals.feesOut.transferFee - QPIPE_QSWAP_SWAP_FEE;
        if (feesError != NoCallError || locals.swapQu <= 0)
        {
            output.returnCode = QPIPE_ERR_SWAP;
            return;
        }
        locals.quoteIn.assetIssuer = input.assetIssuer;
        locals.quoteIn.assetName = input.assetName;
        locals.quoteIn.quAmountIn = locals.swapQu;
        CALL_OTHER_CONTRACT_FUNCTION_E(QSWAP, QuoteExactQuInput, locals.quoteIn, locals.quoteOut, quoteError);
        if (quoteError != NoCallError || locals.quoteOut.assetAmountOut < input.minOut)
        {
            output.returnCode = QPIPE_ERR_SWAP;
        }
    }

    // The EIP-3009 nonce a reservation's payment must carry. It is derived from the reservation itself,
    // so no payment made before the reservation existed can contain it, and only the owner of the
    // buyer's address can sign a transfer that uses it.
    struct AuthNonceData
    {
        uint64 domain;              // QPIPE_CONTRACT_ASSET_NAME
        uint64 reservationId;
        Array<uint8, 32> buyerAddr;
        Array<uint8, 32> sellerAddr;
        uint64 requiredMicro;
        uint64 chainId;
        uint32 tick;
        uint16 epoch;
        uint8 tokenIndex;
    };
    struct MakeAuthNonce_input
    {
        uint64 reservationId;
        Array<uint8, 32> buyerAddr;
        Array<uint8, 32> sellerAddr;
        uint64 requiredMicro;
        uint8 tokenIndex;
    };
    struct MakeAuthNonce_output
    {
        Array<uint8, 32> nonce;
    };
    struct MakeAuthNonce_locals
    {
        AuthNonceData data;
        id digest;
        uint64 word;
        uint64 i;
    };

    PRIVATE_FUNCTION_WITH_LOCALS(MakeAuthNonce)
    {
        setMemory(locals.data, 0);
        locals.data.domain = QPIPE_CONTRACT_ASSET_NAME;
        locals.data.reservationId = input.reservationId;
        locals.data.buyerAddr = input.buyerAddr;
        locals.data.sellerAddr = input.sellerAddr;
        locals.data.requiredMicro = input.requiredMicro;
        locals.data.chainId = state.get().tokens.get(input.tokenIndex).chainId;
        locals.data.tick = qpi.tick();
        locals.data.epoch = qpi.epoch();
        locals.data.tokenIndex = input.tokenIndex;
        locals.digest = qpi.K12(locals.data);
        // 32 bytes, big-endian within each of the four 64-bit words
        for (locals.i = 0; locals.i < 32; locals.i++)
        {
            if (locals.i < 8)
            {
                locals.word = locals.digest.u64._0;
            }
            else if (locals.i < 16)
            {
                locals.word = locals.digest.u64._1;
            }
            else if (locals.i < 24)
            {
                locals.word = locals.digest.u64._2;
            }
            else
            {
                locals.word = locals.digest.u64._3;
            }
            output.nonce.set(locals.i, (uint8)((locals.word >> (56 - 8 * mod(locals.i, 8ULL))) & 0xFF));
        }
    }

    // Keep the action fee from a refused (or fee-only) call: burn min(paid, actionFee) into the execution fee
    // reserve and return the rest. Refusals and cancels then cost a little QU, so nobody can drain the reserve
    // with free calls. Oracle-side refusals never come here: those are refunded in full.
    struct KeepActionFee_input
    {
        id who;
        sint64 paid;
    };
    struct KeepActionFee_output
    {
        sint64 kept;
    };
    PRIVATE_PROCEDURE(KeepActionFee)
    {
        output.kept = 0;
        if (input.paid <= 0)
        {
            return;
        }
        output.kept = (sint64)state.get().params.actionFee;
        if (output.kept > input.paid)
        {
            output.kept = input.paid;
        }
        if (output.kept > 0 && qpi.burn(output.kept) >= 0)
        {
            state.mut().totalBurned += output.kept;
            state.mut().totalActionFees += output.kept;
        }
        else
        {
            output.kept = 0;
        }
        if (input.paid > output.kept)
        {
            qpi.transfer(input.who, input.paid - output.kept);
        }
    }

    // Pay `amount` QU to `who`, burning up to `owed` of it first (the part of the action fee not paid up front).
    struct PayLessOwedFee_input
    {
        id who;
        sint64 amount;
        sint64 owed;
    };
    struct PayLessOwedFee_output
    {
        sint64 burned;
    };
    PRIVATE_PROCEDURE(PayLessOwedFee)
    {
        output.burned = input.owed;
        if (output.burned > input.amount)
        {
            output.burned = input.amount;
        }
        if (output.burned > 0 && qpi.burn(output.burned) >= 0)
        {
            state.mut().totalBurned += output.burned;
            state.mut().totalActionFees += output.burned;
        }
        else
        {
            output.burned = 0;
        }
        if (input.amount > output.burned)
        {
            qpi.transfer(input.who, input.amount - output.burned);
        }
    }

    // A full offer table can't be held hostage by many small offers: a new offer larger than the smallest idle
    // one (nothing reserved) replaces it, and that seller gets all their QU back. Same for requests, by bond.
    struct EvictSmallestOffer_input
    {
        uint64 newAmount;
    };
    struct EvictSmallestOffer_output
    {
        bit evicted;
    };
    struct EvictSmallestOffer_locals
    {
        sint64 idx;
        sint64 best;
        uint64 bestAmount;
        Offer offer;
        QPIPELogger log;
    };
    PRIVATE_PROCEDURE_WITH_LOCALS(EvictSmallestOffer)
    {
        output.evicted = false;
        locals.best = NULL_INDEX;
        locals.bestAmount = input.newAmount;
        locals.idx = state.get().offers.nextElementIndex(NULL_INDEX);
        while (locals.idx != NULL_INDEX)
        {
            locals.offer = state.get().offers.value(locals.idx);
            if (locals.offer.quReserved == 0 && locals.offer.quAvailable < locals.bestAmount)
            {
                locals.best = locals.idx;
                locals.bestAmount = locals.offer.quAvailable;
            }
            locals.idx = state.get().offers.nextElementIndex(locals.idx);
        }
        if (locals.best == NULL_INDEX)
        {
            return;
        }
        locals.offer = state.get().offers.value(locals.best);
        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QPIPE_LOG_OFFER_EVICTED;
        locals.log.refId = state.get().offers.key(locals.best);
        locals.log.actor = locals.offer.seller;
        locals.log.amount = (sint64)locals.offer.quAvailable;
        state.mut().offers.removeByIndex(locals.best);
        state.mut().offers.cleanupIfNeeded();
        state.mut().totalEvicted = state.get().totalEvicted + 1;
        if (locals.offer.quAvailable > 0)
        {
            qpi.transfer(locals.offer.seller, (sint64)locals.offer.quAvailable);
        }
        LOG_INFO(locals.log);
        output.evicted = true;
    }

    struct EvictSmallestRequest_input
    {
        uint64 newBond;
    };
    struct EvictSmallestRequest_output
    {
        bit evicted;
    };
    struct EvictSmallestRequest_locals
    {
        sint64 idx;
        sint64 best;
        uint64 bestBond;
        BuyRequest req;
        QPIPELogger log;
    };
    PRIVATE_PROCEDURE_WITH_LOCALS(EvictSmallestRequest)
    {
        output.evicted = false;
        locals.best = NULL_INDEX;
        locals.bestBond = input.newBond;
        locals.idx = state.get().requests.nextElementIndex(NULL_INDEX);
        while (locals.idx != NULL_INDEX)
        {
            locals.req = state.get().requests.value(locals.idx);
            if (locals.req.activeFills == 0 && locals.req.bondRemaining < locals.bestBond)
            {
                locals.best = locals.idx;
                locals.bestBond = locals.req.bondRemaining;
            }
            locals.idx = state.get().requests.nextElementIndex(locals.idx);
        }
        if (locals.best == NULL_INDEX)
        {
            return;
        }
        locals.req = state.get().requests.value(locals.best);
        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QPIPE_LOG_REQUEST_EVICTED;
        locals.log.refId = state.get().requests.key(locals.best);
        locals.log.actor = locals.req.buyer;
        locals.log.amount = (sint64)locals.req.bondRemaining;
        state.mut().requests.removeByIndex(locals.best);
        state.mut().requests.cleanupIfNeeded();
        state.mut().totalEvicted = state.get().totalEvicted + 1;
        if (locals.req.bondRemaining > 0)
        {
            qpi.transfer(locals.req.buyer, (sint64)locals.req.bondRemaining);
        }
        LOG_INFO(locals.log);
        output.evicted = true;
    }

    // ---------------------------------------------------------- procedures

    struct CreateOffer_locals
    {
        EvictSmallestOffer_input evictIn;
        EvictSmallestOffer_output evictOut;
        KeepActionFee_input keepIn;
        KeepActionFee_output keepOut;
        CheckAddress_input addrIn;
        CheckTokenMask_input maskIn;
        CheckTokenMask_output maskOut;
        CheckAddress_output addrOut;
        CheckPricing_input pricingIn;
        CheckPricing_output pricingOut;
        Offer offer;
        uint64 offerId;
        uint64 i;
        uint8 rc;
        QPIPELogger log;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(CreateOffer)
    {
        locals.rc = QPIPE_OK;
        locals.addrIn.word = input.sellerAddr;
        locals.addrIn.rail = input.rail;
        CALL(CheckAddress, locals.addrIn, locals.addrOut);
        if (!locals.addrOut.valid)
        {
            locals.rc = QPIPE_ERR_ADDRESS;
        }
        if (locals.rc == QPIPE_OK && (input.minFill < QPIPE_MIN_FILL_QU || input.minFill > input.maxFill
            || input.windowTicks < state.get().params.minWindowTicks || input.windowTicks > state.get().params.maxWindowTicks))
        {
            locals.rc = QPIPE_ERR_INVALID_INPUT;
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.maskIn.tokenMask = input.tokenMask;
            locals.maskIn.rail = input.rail;
            CALL(CheckTokenMask, locals.maskIn, locals.maskOut);
            if (!locals.maskOut.valid)
            {
                locals.rc = QPIPE_ERR_TOKEN;
            }
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.pricingIn.price = input.price;
            locals.pricingIn.marginBps = input.marginBps;
            locals.pricingIn.guardLow = input.guardLow;
            locals.pricingIn.guardHigh = input.guardHigh;
            locals.pricingIn.priceMode = input.priceMode;
            locals.pricingIn.currency = locals.maskOut.currency;
            CALL(CheckPricing, locals.pricingIn, locals.pricingOut);
            locals.rc = locals.pricingOut.returnCode;
        }
        if (locals.rc == QPIPE_OK && (qpi.invocationReward() < (sint64)input.minFill || (uint64)qpi.invocationReward() > state.get().params.maxOfferQu))
        {
            locals.rc = QPIPE_ERR_LIMITS;
        }
        // floating offers are checked against the minimum payment at each reservation instead
        if (locals.rc == QPIPE_OK && input.priceMode == QPIPE_PRICE_FIXED && baseMicroFor(input.minFill, input.price) < QPIPE_MIN_PAYMENT_MICRO)
        {
            locals.rc = QPIPE_ERR_LIMITS;
        }
        if (locals.rc == QPIPE_OK && state.get().offers.population() >= QPIPE_MAX_OFFERS)
        {
            locals.evictIn.newAmount = (uint64)qpi.invocationReward();
            CALL(EvictSmallestOffer, locals.evictIn, locals.evictOut);
            if (!locals.evictOut.evicted)
            {
                locals.rc = QPIPE_ERR_CAPACITY;
            }
        }
        if (locals.rc != QPIPE_OK)
        {
            locals.keepIn.who = qpi.invocator();
            locals.keepIn.paid = qpi.invocationReward();
            CALL(KeepActionFee, locals.keepIn, locals.keepOut);
            output.returnCode = locals.rc;
            return;
        }

        locals.offer.seller = qpi.invocator();
        locals.offer.sellerAddr = input.sellerAddr;
        locals.offer.price = input.price;
        locals.offer.minFill = input.minFill;
        locals.offer.maxFill = input.maxFill;
        locals.offer.quAvailable = (uint64)qpi.invocationReward();
        locals.offer.quReserved = 0;
        locals.offer.windowTicks = input.windowTicks;
        locals.offer.tokenMask = input.tokenMask;
        locals.offer.rail = input.rail;
        locals.offer.createdEpoch = qpi.epoch();
        locals.offer.open = 1;
        locals.offer.priceMode = input.priceMode;
        locals.offer.marginBps = input.marginBps;
        locals.offer.guardLow = input.guardLow;
        locals.offer.guardHigh = input.guardHigh;
        state.mut().nextOfferId = state.get().nextOfferId + 1;
        locals.offerId = state.get().nextOfferId;
        if (state.mut().offers.set(locals.offerId, locals.offer) == NULL_INDEX)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
            output.returnCode = QPIPE_ERR_CAPACITY;
            return;
        }

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QPIPE_LOG_OFFER_CREATED;
        locals.log.refId = locals.offerId;
        locals.log.actor = qpi.invocator();
        locals.log.amount = qpi.invocationReward();
        LOG_INFO(locals.log);
        output.offerId = locals.offerId;
        output.returnCode = QPIPE_OK;
    }

    struct CancelOffer_locals
    {
        KeepActionFee_input keepIn;
        KeepActionFee_output keepOut;
        PayLessOwedFee_input owedIn;
        PayLessOwedFee_output owedOut;
        Offer offer;
        QPIPELogger log;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(CancelOffer)
    {
        // the action fee is kept even when the cancel is refused; anything above it is returned. A cancel sent
        // with less pays the rest out of the QU it gets back.
        locals.keepIn.who = qpi.invocator();
        locals.keepIn.paid = qpi.invocationReward();
        CALL(KeepActionFee, locals.keepIn, locals.keepOut);
        locals.owedIn.owed = (sint64)state.get().params.actionFee - locals.keepOut.kept;
        if (!state.get().offers.get(input.offerId, locals.offer))
        {
            output.returnCode = QPIPE_ERR_NOT_FOUND;
            return;
        }
        if (locals.offer.seller != qpi.invocator())
        {
            output.returnCode = QPIPE_ERR_NOT_AUTHORIZED;
            return;
        }
        if (locals.offer.quAvailable > 0)
        {
            locals.owedIn.who = locals.offer.seller;
            locals.owedIn.amount = (sint64)locals.offer.quAvailable;
            CALL(PayLessOwedFee, locals.owedIn, locals.owedOut);
        }
        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QPIPE_LOG_OFFER_CANCELLED;
        locals.log.refId = input.offerId;
        locals.log.actor = qpi.invocator();
        locals.log.amount = (sint64)locals.offer.quAvailable;
        LOG_INFO(locals.log);

        locals.offer.quAvailable = 0;
        locals.offer.open = 0;
        if (locals.offer.quReserved == 0)
        {
            state.mut().offers.removeByKey(input.offerId);
            state.mut().offers.cleanupIfNeeded();
        }
        else
        {
            state.mut().offers.set(input.offerId, locals.offer);
        }
        output.returnCode = QPIPE_OK;
    }

    struct Reserve_locals
    {
        KeepActionFee_input keepIn;
        KeepActionFee_output keepOut;
        CheckAddress_input addrIn;
        CheckAddress_output addrOut;
        CheckToken_input tokIn;
        CheckToken_output tokOut;
        Offer offer;
        Reservation res;
        PairKeyData pairData;
        MakeAuthNonce_input nonceIn;
        MakeAuthNonce_output nonceOut;
        EffectivePrice_input priceIn;
        EffectivePrice_output priceOut;
        CheckSwapTarget_input pipeIn;
        CheckSwapTarget_output pipeOut;
        id pairKey;
        uint64 resId;
        uint64 bond;
        uint64 i;
        uint8 rc;
        bit same;
        QPIPELogger log;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(Reserve)
    {
        locals.rc = QPIPE_OK;
        if (!state.get().offers.get(input.offerId, locals.offer))
        {
            locals.rc = QPIPE_ERR_NOT_FOUND;
        }
        if (locals.rc == QPIPE_OK && (locals.offer.open == 0))
        {
            locals.rc = QPIPE_ERR_CLOSED;
        }
        if (locals.rc == QPIPE_OK && locals.offer.seller == qpi.invocator())
        {
            locals.rc = QPIPE_ERR_INVALID_INPUT;
        }
        // the last remainder may be smaller than minFill, but must still pay the minimum
        if (locals.rc == QPIPE_OK && (input.quAmount == 0 || input.quAmount > locals.offer.maxFill
            || input.quAmount > locals.offer.quAvailable || input.quAmount > state.get().params.maxTradeQu
            || (input.quAmount < locals.offer.minFill && input.quAmount != locals.offer.quAvailable)))
        {
            locals.rc = QPIPE_ERR_LIMITS;
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.priceIn.price = locals.offer.price;
            locals.priceIn.marginBps = locals.offer.marginBps;
            locals.priceIn.guardLow = locals.offer.guardLow;
            locals.priceIn.guardHigh = locals.offer.guardHigh;
            locals.priceIn.priceMode = locals.offer.priceMode;
            locals.priceIn.isRequest = false;
            CALL(EffectivePrice, locals.priceIn, locals.priceOut);
            locals.rc = locals.priceOut.returnCode;
        }
        if (locals.rc == QPIPE_OK && baseMicroFor(input.quAmount, locals.priceOut.price) < QPIPE_MIN_PAYMENT_MICRO)
        {
            locals.rc = QPIPE_ERR_LIMITS;
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.tokIn.tokenIndex = input.tokenIndex;
            locals.tokIn.tokenMask = locals.offer.tokenMask;
            locals.tokIn.rail = locals.offer.rail;
            CALL(CheckToken, locals.tokIn, locals.tokOut);
            if (!locals.tokOut.valid)
            {
                locals.rc = QPIPE_ERR_TOKEN;
            }
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.addrIn.word = input.buyerAddr;
            locals.addrIn.rail = locals.offer.rail;
            CALL(CheckAddress, locals.addrIn, locals.addrOut);
            locals.same = true;
            for (locals.i = 0; locals.i < 32; locals.i++)
            {
                if (input.buyerAddr.get(locals.i) != locals.offer.sellerAddr.get(locals.i))
                {
                    locals.same = false;
                }
            }
            if (!locals.addrOut.valid || locals.same)
            {
                locals.rc = QPIPE_ERR_ADDRESS;
            }
        }
        // a frontend fee is capped by the contract and needs someone to pay it to
        if (locals.rc == QPIPE_OK && (input.frontendFeeBps > QPIPE_MAX_FRONTEND_FEE_BPS
            || (input.frontendFeeBps > 0 && input.frontend == NULL_ID)))
        {
            locals.rc = QPIPE_ERR_INVALID_INPUT;
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.pairData.sellerAddr = locals.offer.sellerAddr;
            locals.pairData.buyerAddr = input.buyerAddr;
            locals.pairKey = qpi.K12(locals.pairData);
            if (state.get().activePairs.contains(locals.pairKey))
            {
                locals.rc = QPIPE_ERR_PAIR_BUSY;
            }
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.pipeIn.assetIssuer = input.swapAssetIssuer;
            locals.pipeIn.assetName = input.swapAssetName;
            locals.pipeIn.minOut = input.swapMinOut;
            locals.pipeIn.deliveredQu = input.quAmount - div(input.quAmount * state.get().params.takerFeeBps, 10000ULL)
                - div(input.quAmount * input.frontendFeeBps, 10000ULL);
            locals.pipeIn.checkQuote = true;
            CALL(CheckSwapTarget, locals.pipeIn, locals.pipeOut);
            locals.rc = locals.pipeOut.returnCode;
        }
        locals.bond = div(input.quAmount * state.get().params.bondBps, 10000ULL);
        if (locals.bond < state.get().params.minBond)
        {
            locals.bond = state.get().params.minBond;
        }
        if (locals.rc == QPIPE_OK && qpi.invocationReward() < (sint64)locals.bond)
        {
            locals.rc = QPIPE_ERR_FEE;
        }
        if (locals.rc == QPIPE_OK && state.get().reservations.population() >= QPIPE_MAX_RESERVATIONS)
        {
            locals.rc = QPIPE_ERR_CAPACITY;
        }
        if (locals.rc != QPIPE_OK)
        {
            locals.keepIn.who = qpi.invocator();
            locals.keepIn.paid = qpi.invocationReward();
            CALL(KeepActionFee, locals.keepIn, locals.keepOut);
            output.returnCode = locals.rc;
            return;
        }

        state.mut().nextReservationId = state.get().nextReservationId + 1;
        locals.resId = state.get().nextReservationId;
        setMemory(locals.res, 0);
        locals.res.buyer = qpi.invocator();
        locals.res.seller = locals.offer.seller;
        locals.res.buyerAddr = input.buyerAddr;
        locals.res.sellerAddr = locals.offer.sellerAddr;
        locals.res.sourceId = input.offerId;
        locals.res.sourceType = QPIPE_SRC_OFFER;
        locals.res.tradeQu = input.quAmount;
        locals.res.quLocked = input.quAmount;
        locals.res.fee = div(input.quAmount * state.get().params.takerFeeBps, 10000ULL);
        locals.res.frontend = input.frontend;
        locals.res.frontendFee = div(input.quAmount * input.frontendFeeBps, 10000ULL);
        locals.res.bond = locals.bond;
        locals.res.requiredMicro = requiredMicroFor(input.quAmount, locals.priceOut.price, locals.resId);
        locals.res.price = locals.priceOut.price;
        locals.res.pendingQueryId = NULL_INDEX;
        locals.res.authQueryId = NULL_INDEX;
        locals.nonceIn.reservationId = locals.resId;
        locals.nonceIn.buyerAddr = locals.res.buyerAddr;
        locals.nonceIn.sellerAddr = locals.res.sellerAddr;
        locals.nonceIn.requiredMicro = locals.res.requiredMicro;
        locals.nonceIn.tokenIndex = input.tokenIndex;
        CALL(MakeAuthNonce, locals.nonceIn, locals.nonceOut);
        locals.res.authNonce = locals.nonceOut.nonce;
        locals.res.deadlineTick = qpi.tick() + locals.offer.windowTicks;
        locals.res.graceDeadlineTick = locals.res.deadlineTick;
        locals.res.tokenIndex = input.tokenIndex;
        locals.res.rail = locals.offer.rail;
        locals.res.status = QPIPE_RES_RESERVED;
        if (input.swapAssetName != 0)
        {
            locals.res.swapAssetIssuer = input.swapAssetIssuer;
            locals.res.swapAssetName = input.swapAssetName;
            locals.res.swapMinOut = input.swapMinOut;
        }
        state.mut().reservations.set(locals.resId, locals.res);
        state.mut().activePairs.set(locals.pairKey, locals.resId);

        locals.offer.quAvailable = locals.offer.quAvailable - input.quAmount;
        locals.offer.quReserved = locals.offer.quReserved + input.quAmount;
        state.mut().offers.set(input.offerId, locals.offer);

        if (qpi.invocationReward() > (sint64)locals.bond)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward() - (sint64)locals.bond);
        }

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QPIPE_LOG_RESERVED;
        locals.log.refId = locals.resId;
        locals.log.actor = qpi.invocator();
        locals.log.amount = (sint64)input.quAmount;
        LOG_INFO(locals.log);
        output.reservationId = locals.resId;
        output.requiredMicro = locals.res.requiredMicro;
        output.deadlineTick = locals.res.deadlineTick;
        output.price = locals.priceOut.price;
        output.returnCode = QPIPE_OK;
    }

    struct CreateBuyRequest_locals
    {
        EvictSmallestRequest_input evictIn;
        EvictSmallestRequest_output evictOut;
        KeepActionFee_input keepIn;
        KeepActionFee_output keepOut;
        CheckAddress_input addrIn;
        CheckTokenMask_input maskIn;
        CheckTokenMask_output maskOut;
        CheckAddress_output addrOut;
        CheckPricing_input pricingIn;
        CheckPricing_output pricingOut;
        CheckSwapTarget_input pipeIn;
        CheckSwapTarget_output pipeOut;
        BuyRequest req;
        uint64 bond;
        uint64 reqId;
        uint8 rc;
        QPIPELogger log;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(CreateBuyRequest)
    {
        locals.rc = QPIPE_OK;
        locals.addrIn.word = input.buyerAddr;
        locals.addrIn.rail = input.rail;
        CALL(CheckAddress, locals.addrIn, locals.addrOut);
        if (!locals.addrOut.valid)
        {
            locals.rc = QPIPE_ERR_ADDRESS;
        }
        if (locals.rc == QPIPE_OK && (input.minFill < QPIPE_MIN_FILL_QU || input.minFill > input.maxFill || input.quWanted < input.minFill
            || input.windowTicks < state.get().params.minWindowTicks || input.windowTicks > state.get().params.maxWindowTicks))
        {
            locals.rc = QPIPE_ERR_INVALID_INPUT;
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.maskIn.tokenMask = input.tokenMask;
            locals.maskIn.rail = input.rail;
            CALL(CheckTokenMask, locals.maskIn, locals.maskOut);
            if (!locals.maskOut.valid)
            {
                locals.rc = QPIPE_ERR_TOKEN;
            }
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.pricingIn.price = input.price;
            locals.pricingIn.marginBps = input.marginBps;
            locals.pricingIn.guardLow = input.guardLow;
            locals.pricingIn.guardHigh = input.guardHigh;
            locals.pricingIn.priceMode = input.priceMode;
            locals.pricingIn.currency = locals.maskOut.currency;
            CALL(CheckPricing, locals.pricingIn, locals.pricingOut);
            locals.rc = locals.pricingOut.returnCode;
        }
        if (locals.rc == QPIPE_OK && (input.quWanted > state.get().params.maxOfferQu
            || (input.priceMode == QPIPE_PRICE_FIXED && baseMicroFor(input.minFill, input.price) < QPIPE_MIN_PAYMENT_MICRO)))
        {
            locals.rc = QPIPE_ERR_LIMITS;
        }
        // a pipe applies to every fill of at least QPIPE_MIN_PIPE_QU; smaller remainders arrive as QU
        if (locals.rc == QPIPE_OK && input.swapAssetName != 0 && input.swapMinPerMillion > QPIPE_MAX_SWAP_RATE)
        {
            locals.rc = QPIPE_ERR_SWAP;
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.pipeIn.assetIssuer = input.swapAssetIssuer;
            locals.pipeIn.assetName = input.swapAssetName;
            locals.pipeIn.minOut = (sint64)input.swapMinPerMillion;
            locals.pipeIn.deliveredQu = input.minFill;
            locals.pipeIn.checkQuote = false;   // prices move over a request's life: each fill is quoted instead
            CALL(CheckSwapTarget, locals.pipeIn, locals.pipeOut);
            locals.rc = locals.pipeOut.returnCode;
        }
        locals.bond = div(input.quWanted * state.get().params.bondBps, 10000ULL);
        if (locals.bond < state.get().params.minBond)
        {
            locals.bond = state.get().params.minBond;
        }
        if (locals.rc == QPIPE_OK && qpi.invocationReward() < (sint64)locals.bond)
        {
            locals.rc = QPIPE_ERR_FEE;
        }
        if (locals.rc == QPIPE_OK && state.get().requests.population() >= QPIPE_MAX_REQUESTS)
        {
            locals.evictIn.newBond = locals.bond;
            CALL(EvictSmallestRequest, locals.evictIn, locals.evictOut);
            if (!locals.evictOut.evicted)
            {
                locals.rc = QPIPE_ERR_CAPACITY;
            }
        }
        if (locals.rc != QPIPE_OK)
        {
            locals.keepIn.who = qpi.invocator();
            locals.keepIn.paid = qpi.invocationReward();
            CALL(KeepActionFee, locals.keepIn, locals.keepOut);
            output.returnCode = locals.rc;
            return;
        }

        locals.req.buyer = qpi.invocator();
        locals.req.buyerAddr = input.buyerAddr;
        locals.req.price = input.price;
        locals.req.minFill = input.minFill;
        locals.req.maxFill = input.maxFill;
        locals.req.quRemaining = input.quWanted;
        locals.req.bondRemaining = locals.bond;
        locals.req.bondBps = state.get().params.bondBps;
        locals.req.windowTicks = input.windowTicks;
        locals.req.activeFills = 0;
        locals.req.tokenMask = input.tokenMask;
        locals.req.rail = input.rail;
        locals.req.createdEpoch = qpi.epoch();
        locals.req.open = 1;
        locals.req.priceMode = input.priceMode;
        locals.req.marginBps = input.marginBps;
        locals.req.guardLow = input.guardLow;
        locals.req.guardHigh = input.guardHigh;
        if (input.swapAssetName != 0)
        {
            locals.req.swapAssetIssuer = input.swapAssetIssuer;
            locals.req.swapAssetName = input.swapAssetName;
            locals.req.swapMinPerMillion = input.swapMinPerMillion;
        }
        state.mut().nextRequestId = state.get().nextRequestId + 1;
        locals.reqId = state.get().nextRequestId;
        state.mut().requests.set(locals.reqId, locals.req);

        if (qpi.invocationReward() > (sint64)locals.bond)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward() - (sint64)locals.bond);
        }
        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QPIPE_LOG_REQUEST_CREATED;
        locals.log.refId = locals.reqId;
        locals.log.actor = qpi.invocator();
        locals.log.amount = (sint64)input.quWanted;
        LOG_INFO(locals.log);
        output.requestId = locals.reqId;
        output.bond = locals.bond;
        output.returnCode = QPIPE_OK;
    }

    struct CancelBuyRequest_locals
    {
        KeepActionFee_input keepIn;
        KeepActionFee_output keepOut;
        PayLessOwedFee_input owedIn;
        PayLessOwedFee_output owedOut;
        BuyRequest req;
        QPIPELogger log;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(CancelBuyRequest)
    {
        // the action fee is kept even when the cancel is refused; anything above it is returned. A cancel sent
        // with less pays the rest out of the QU it gets back.
        locals.keepIn.who = qpi.invocator();
        locals.keepIn.paid = qpi.invocationReward();
        CALL(KeepActionFee, locals.keepIn, locals.keepOut);
        locals.owedIn.owed = (sint64)state.get().params.actionFee - locals.keepOut.kept;
        if (!state.get().requests.get(input.requestId, locals.req))
        {
            output.returnCode = QPIPE_ERR_NOT_FOUND;
            return;
        }
        if (locals.req.buyer != qpi.invocator())
        {
            output.returnCode = QPIPE_ERR_NOT_AUTHORIZED;
            return;
        }
        if (locals.req.bondRemaining > 0)
        {
            locals.owedIn.who = locals.req.buyer;
            locals.owedIn.amount = (sint64)locals.req.bondRemaining;
            CALL(PayLessOwedFee, locals.owedIn, locals.owedOut);
        }
        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QPIPE_LOG_REQUEST_CANCELLED;
        locals.log.refId = input.requestId;
        locals.log.actor = qpi.invocator();
        locals.log.amount = (sint64)locals.req.bondRemaining;
        LOG_INFO(locals.log);

        locals.req.bondRemaining = 0;
        locals.req.quRemaining = 0;
        locals.req.open = 0;
        if (locals.req.activeFills == 0)
        {
            state.mut().requests.removeByKey(input.requestId);
            state.mut().requests.cleanupIfNeeded();
        }
        else
        {
            state.mut().requests.set(input.requestId, locals.req);
        }
        output.returnCode = QPIPE_OK;
    }

    struct FillBuyRequest_locals
    {
        uint64 frontendFee;
        KeepActionFee_input keepIn;
        KeepActionFee_output keepOut;
        CheckAddress_input addrIn;
        CheckAddress_output addrOut;
        CheckToken_input tokIn;
        CheckToken_output tokOut;
        BuyRequest req;
        Reservation res;
        PairKeyData pairData;
        MakeAuthNonce_input nonceIn;
        MakeAuthNonce_output nonceOut;
        EffectivePrice_input priceIn;
        EffectivePrice_output priceOut;
        CheckSwapTarget_input pipeIn;
        CheckSwapTarget_output pipeOut;
        id pairKey;
        uint64 resId;
        uint64 fee;
        uint64 bondShare;
        uint64 i;
        sint64 swapMinOut;
        uint8 rc;
        bit same;
        QPIPELogger log;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(FillBuyRequest)
    {
        locals.rc = QPIPE_OK;
        if (!state.get().requests.get(input.requestId, locals.req))
        {
            locals.rc = QPIPE_ERR_NOT_FOUND;
        }
        if (locals.rc == QPIPE_OK && (locals.req.open == 0 || locals.req.quRemaining == 0))
        {
            locals.rc = QPIPE_ERR_CLOSED;
        }
        if (locals.rc == QPIPE_OK && locals.req.buyer == qpi.invocator())
        {
            locals.rc = QPIPE_ERR_INVALID_INPUT;
        }
        // the last remainder may be smaller than minFill
        if (locals.rc == QPIPE_OK && (input.quAmount == 0 || input.quAmount > locals.req.quRemaining || input.quAmount > locals.req.maxFill
            || input.quAmount > state.get().params.maxTradeQu
            || (input.quAmount < locals.req.minFill && input.quAmount != locals.req.quRemaining)))
        {
            locals.rc = QPIPE_ERR_LIMITS;
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.priceIn.price = locals.req.price;
            locals.priceIn.marginBps = locals.req.marginBps;
            locals.priceIn.guardLow = locals.req.guardLow;
            locals.priceIn.guardHigh = locals.req.guardHigh;
            locals.priceIn.priceMode = locals.req.priceMode;
            locals.priceIn.isRequest = true;
            CALL(EffectivePrice, locals.priceIn, locals.priceOut);
            locals.rc = locals.priceOut.returnCode;
        }
        if (locals.rc == QPIPE_OK && baseMicroFor(input.quAmount, locals.priceOut.price) < QPIPE_MIN_PAYMENT_MICRO)
        {
            locals.rc = QPIPE_ERR_LIMITS;
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.tokIn.tokenIndex = input.tokenIndex;
            locals.tokIn.tokenMask = locals.req.tokenMask;
            locals.tokIn.rail = locals.req.rail;
            CALL(CheckToken, locals.tokIn, locals.tokOut);
            if (!locals.tokOut.valid)
            {
                locals.rc = QPIPE_ERR_TOKEN;
            }
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.addrIn.word = input.sellerAddr;
            locals.addrIn.rail = locals.req.rail;
            CALL(CheckAddress, locals.addrIn, locals.addrOut);
            locals.same = true;
            for (locals.i = 0; locals.i < 32; locals.i++)
            {
                if (input.sellerAddr.get(locals.i) != locals.req.buyerAddr.get(locals.i))
                {
                    locals.same = false;
                }
            }
            if (!locals.addrOut.valid || locals.same)
            {
                locals.rc = QPIPE_ERR_ADDRESS;
            }
        }
        if (locals.rc == QPIPE_OK && (input.frontendFeeBps > QPIPE_MAX_FRONTEND_FEE_BPS
            || (input.frontendFeeBps > 0 && input.frontend == NULL_ID)))
        {
            locals.rc = QPIPE_ERR_INVALID_INPUT;
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.pairData.sellerAddr = input.sellerAddr;
            locals.pairData.buyerAddr = locals.req.buyerAddr;
            locals.pairKey = qpi.K12(locals.pairData);
            if (state.get().activePairs.contains(locals.pairKey))
            {
                locals.rc = QPIPE_ERR_PAIR_BUSY;
            }
        }
        locals.fee = div(input.quAmount * state.get().params.takerFeeBps, 10000ULL);
        locals.frontendFee = div(input.quAmount * input.frontendFeeBps, 10000ULL);
        if (locals.rc == QPIPE_OK && qpi.invocationReward() < (sint64)(input.quAmount + locals.fee + locals.frontendFee))
        {
            locals.rc = QPIPE_ERR_FEE;
        }
        if (locals.rc == QPIPE_OK && state.get().reservations.population() >= QPIPE_MAX_RESERVATIONS)
        {
            locals.rc = QPIPE_ERR_CAPACITY;
        }
        // a piped fill: the buyer's minimum = quAmount * rate / 1M, split so it can't overflow (quAmount, rate <= 1e12),
        // and QSwap must be able to meet it now (the buyer receives the whole fill; the seller pays the fee)
        locals.swapMinOut = 0;
        if (locals.rc == QPIPE_OK && locals.req.swapAssetName != 0 && input.quAmount >= QPIPE_MIN_PIPE_QU)
        {
            locals.swapMinOut = (sint64)(div(input.quAmount, 1000000ULL) * locals.req.swapMinPerMillion
                + div(mod(input.quAmount, 1000000ULL) * locals.req.swapMinPerMillion, 1000000ULL));
            if (locals.swapMinOut <= 0)
            {
                locals.swapMinOut = 1;
            }
            locals.pipeIn.assetIssuer = locals.req.swapAssetIssuer;
            locals.pipeIn.assetName = locals.req.swapAssetName;
            locals.pipeIn.minOut = locals.swapMinOut;
            locals.pipeIn.deliveredQu = input.quAmount;
            locals.pipeIn.checkQuote = true;
            CALL(CheckSwapTarget, locals.pipeIn, locals.pipeOut);
            locals.rc = locals.pipeOut.returnCode;
        }
        if (locals.rc != QPIPE_OK)
        {
            locals.keepIn.who = qpi.invocator();
            locals.keepIn.paid = qpi.invocationReward();
            CALL(KeepActionFee, locals.keepIn, locals.keepOut);
            output.returnCode = locals.rc;
            return;
        }

        // the buyer's bond share for this fill
        if (input.quAmount == locals.req.quRemaining)
        {
            locals.bondShare = locals.req.bondRemaining;
        }
        else
        {
            locals.bondShare = div(input.quAmount * locals.req.bondBps, 10000ULL);
            if (locals.bondShare > locals.req.bondRemaining)
            {
                locals.bondShare = locals.req.bondRemaining;
            }
        }

        state.mut().nextReservationId = state.get().nextReservationId + 1;
        locals.resId = state.get().nextReservationId;
        setMemory(locals.res, 0);
        locals.res.buyer = locals.req.buyer;
        locals.res.seller = qpi.invocator();
        locals.res.buyerAddr = locals.req.buyerAddr;
        locals.res.sellerAddr = input.sellerAddr;
        locals.res.sourceId = input.requestId;
        locals.res.sourceType = QPIPE_SRC_REQUEST;
        locals.res.tradeQu = input.quAmount;
        locals.res.quLocked = input.quAmount + locals.fee + locals.frontendFee;   // the taker (seller) pays the fees on top
        locals.res.fee = locals.fee;
        locals.res.frontend = input.frontend;
        locals.res.frontendFee = locals.frontendFee;
        locals.res.bond = locals.bondShare;
        locals.res.requiredMicro = requiredMicroFor(input.quAmount, locals.priceOut.price, locals.resId);
        locals.res.price = locals.priceOut.price;
        locals.res.pendingQueryId = NULL_INDEX;
        locals.res.authQueryId = NULL_INDEX;
        locals.nonceIn.reservationId = locals.resId;
        locals.nonceIn.buyerAddr = locals.res.buyerAddr;
        locals.nonceIn.sellerAddr = locals.res.sellerAddr;
        locals.nonceIn.requiredMicro = locals.res.requiredMicro;
        locals.nonceIn.tokenIndex = input.tokenIndex;
        CALL(MakeAuthNonce, locals.nonceIn, locals.nonceOut);
        locals.res.authNonce = locals.nonceOut.nonce;
        locals.res.deadlineTick = qpi.tick() + locals.req.windowTicks;
        locals.res.graceDeadlineTick = locals.res.deadlineTick;
        locals.res.tokenIndex = input.tokenIndex;
        locals.res.rail = locals.req.rail;
        locals.res.status = QPIPE_RES_RESERVED;
        if (locals.swapMinOut > 0)
        {
            locals.res.swapAssetIssuer = locals.req.swapAssetIssuer;
            locals.res.swapAssetName = locals.req.swapAssetName;
            locals.res.swapMinOut = locals.swapMinOut;
        }
        state.mut().reservations.set(locals.resId, locals.res);
        state.mut().activePairs.set(locals.pairKey, locals.resId);

        locals.req.quRemaining = locals.req.quRemaining - input.quAmount;
        locals.req.bondRemaining = locals.req.bondRemaining - locals.bondShare;
        locals.req.activeFills = locals.req.activeFills + 1;
        state.mut().requests.set(input.requestId, locals.req);

        if (qpi.invocationReward() > (sint64)(input.quAmount + locals.fee + locals.frontendFee))
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward() - (sint64)(input.quAmount + locals.fee + locals.frontendFee));
        }
        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QPIPE_LOG_RESERVED;
        locals.log.refId = locals.resId;
        locals.log.actor = qpi.invocator();
        locals.log.amount = (sint64)input.quAmount;
        LOG_INFO(locals.log);
        output.reservationId = locals.resId;
        output.requiredMicro = locals.res.requiredMicro;
        output.deadlineTick = locals.res.deadlineTick;
        output.price = locals.priceOut.price;
        output.returnCode = QPIPE_OK;
    }

    struct SubmitPayment_locals
    {
        KeepActionFee_input keepIn;
        KeepActionFee_output keepOut;
        Reservation res;
        Token token;
        OI::EvmLogRead::OracleQuery evmQuery;
        OI::EvmLogRead::OracleQuery authQuery;
        PaymentKeyData keyData;
        id paymentKey;
        sint64 oracleFee;
        sint64 queryId;
        sint64 authQueryId;
        uint64 i;
        uint8 rc;
        bit lostQuery;
        QPIPELogger log;
    };

    // EVM proofs are two logs from one transaction: the token's AuthorizationUsed (index paymentIndex - 1)
    // and the Transfer it authorized (index paymentIndex). Both are queried at once; the reservation
    // settles only when both replies check out.
    PUBLIC_PROCEDURE_WITH_LOCALS(SubmitPayment)
    {
        locals.rc = QPIPE_OK;
        locals.lostQuery = false;
        if (!state.get().reservations.get(input.reservationId, locals.res))
        {
            locals.rc = QPIPE_ERR_NOT_FOUND;
        }
        if (locals.rc == QPIPE_OK && locals.res.buyer != qpi.invocator())
        {
            locals.rc = QPIPE_ERR_NOT_AUTHORIZED;
        }
        if (locals.rc == QPIPE_OK && locals.res.status == QPIPE_RES_VERIFYING)
        {
            // a query discarded at epoch end never notifies: treat as an oracle-side failure
            if ((locals.res.transferVerdict == QPIPE_VERDICT_PENDING
                    && qpi.getOracleQueryStatus(locals.res.pendingQueryId) == ORACLE_QUERY_STATUS_UNKNOWN)
                || (locals.res.authVerdict == QPIPE_VERDICT_PENDING
                    && qpi.getOracleQueryStatus(locals.res.authQueryId) == ORACLE_QUERY_STATUS_UNKNOWN))
            {
                locals.lostQuery = true;
            }
            else
            {
                locals.rc = QPIPE_ERR_WRONG_STATE;
            }
        }
        if (locals.rc == QPIPE_OK && !locals.lostQuery)
        {
            if (locals.res.buyerFailures >= state.get().params.maxBuyerFailures)
            {
                locals.rc = QPIPE_ERR_DEADLINE;
            }
            else if (locals.res.proofInTime == 0 && qpi.tick() > locals.res.deadlineTick)
            {
                locals.rc = QPIPE_ERR_DEADLINE;
            }
            else if (locals.res.proofInTime != 0 && qpi.tick() > locals.res.graceDeadlineTick)
            {
                locals.rc = QPIPE_ERR_DEADLINE;
            }
        }
        // ---- rail-specific: build the oracle queries and their fee. New rails add a branch here.
        if (locals.rc == QPIPE_OK)
        {
            locals.token = state.get().tokens.get(locals.res.tokenIndex);
            if (locals.res.rail == QPIPE_RAIL_EVM_LOG)
            {
                // EVM tx hash is 32 bytes: the rest of the reference must be zero so each payment has one key
                for (locals.i = 0; locals.i < QPIPE_PAYMENT_REF_SIZE; locals.i++)
                {
                    if (locals.i < 32)
                    {
                        locals.evmQuery.txHash.set(locals.i, input.paymentRef.get(locals.i));
                    }
                    else if (input.paymentRef.get(locals.i) != 0)
                    {
                        locals.rc = QPIPE_ERR_INVALID_INPUT;
                    }
                }
                // paymentIndex is the Transfer log. Its companion ties it to this reservation:
                //   EIP-3009 token: AuthorizationUsed right before it (so the Transfer can't be log 0);
                //   router token:   QPipeRouter's Paid right after it.
                locals.evmQuery.chainId = locals.token.chainId;
                locals.evmQuery.logIndex = input.paymentIndex;
                locals.authQuery = locals.evmQuery;
                if (locals.token.proof == QPIPE_PROOF_ROUTER)
                {
                    if (input.paymentIndex >= QPIPE_MAX_LOG_INDEX)
                    {
                        locals.rc = QPIPE_ERR_INVALID_INPUT;
                    }
                    locals.authQuery.logIndex = input.paymentIndex + 1;
                }
                else
                {
                    if (input.paymentIndex == 0)
                    {
                        locals.rc = QPIPE_ERR_INVALID_INPUT;
                    }
                    locals.authQuery.logIndex = input.paymentIndex - 1;
                }
                locals.oracleFee = OI::EvmLogRead::getQueryFee(locals.evmQuery) + OI::EvmLogRead::getQueryFee(locals.authQuery);
            }
            else
            {
                locals.rc = QPIPE_ERR_TOKEN;
            }
        }
        if (locals.rc == QPIPE_OK && qpi.invocationReward() < locals.oracleFee + (sint64)state.get().params.actionFee)
        {
            locals.rc = QPIPE_ERR_FEE;
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.keyData.paymentRef = input.paymentRef;
            locals.keyData.rail = locals.res.rail;
            locals.keyData.chainId = locals.token.chainId;
            locals.keyData.paymentIndex = input.paymentIndex;
            locals.paymentKey = qpi.K12(locals.keyData);
            if (state.get().usedPayments.contains(locals.paymentKey))
            {
                locals.rc = QPIPE_ERR_PAYMENT_USED;
            }
        }
        if (locals.rc != QPIPE_OK)
        {
            locals.keepIn.who = qpi.invocator();
            locals.keepIn.paid = qpi.invocationReward();
            CALL(KeepActionFee, locals.keepIn, locals.keepOut);
            output.queryId = NULL_INDEX;
            output.authQueryId = NULL_INDEX;
            output.returnCode = locals.rc;
            return;
        }

        if (locals.lostQuery)
        {
            state.mut().queryToReservation.removeByKey(locals.res.pendingQueryId);
            state.mut().queryToReservation.removeByKey(locals.res.authQueryId);
            if (locals.res.graceDeadlineTick < qpi.tick() + (uint32)state.get().params.graceTicks)
            {
                locals.res.graceDeadlineTick = qpi.tick() + (uint32)state.get().params.graceTicks;
            }
        }

        // ---- rail-specific: send the queries. New rails add a branch here.
        locals.queryId = NULL_INDEX;
        locals.authQueryId = NULL_INDEX;
        if (locals.res.rail == QPIPE_RAIL_EVM_LOG)
        {
            locals.authQueryId = QUERY_ORACLE(OI::EvmLogRead, locals.authQuery, NotifyEvmLog, QPIPE_ORACLE_TIMEOUT_MS);
            if (locals.authQueryId >= 0)
            {
                locals.queryId = QUERY_ORACLE(OI::EvmLogRead, locals.evmQuery, NotifyEvmLog, QPIPE_ORACLE_TIMEOUT_MS);
            }
        }
        if (locals.authQueryId < 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
            if (locals.lostQuery)
            {
                locals.res.status = QPIPE_RES_RESERVED;
                locals.res.pendingQueryId = NULL_INDEX;
                locals.res.authQueryId = NULL_INDEX;
                state.mut().reservations.set(input.reservationId, locals.res);
            }
            output.queryId = NULL_INDEX;
            output.authQueryId = NULL_INDEX;
            output.returnCode = QPIPE_ERR_ORACLE;
            return;
        }
        // queries sent: the action fee is burned like on every proof
        if (state.get().params.actionFee > 0 && qpi.burn((sint64)state.get().params.actionFee) >= 0)
        {
            state.mut().totalBurned += (sint64)state.get().params.actionFee;
            state.mut().totalActionFees += (sint64)state.get().params.actionFee;
        }

        if (locals.res.proofInTime == 0)
        {
            locals.res.proofInTime = 1;
            locals.res.graceDeadlineTick = locals.res.deadlineTick + (uint32)state.get().params.graceTicks;
        }
        locals.res.status = QPIPE_RES_VERIFYING;
        locals.res.paymentRef = input.paymentRef;
        locals.res.paymentIndex = input.paymentIndex;
        locals.res.pendingQueryId = locals.queryId;
        locals.res.authQueryId = locals.authQueryId;
        locals.res.authVerdict = QPIPE_VERDICT_PENDING;
        locals.res.transferVerdict = QPIPE_VERDICT_PENDING;
        state.mut().queryToReservation.set(locals.authQueryId, input.reservationId);
        if (locals.queryId >= 0)
        {
            state.mut().queryToReservation.set(locals.queryId, input.reservationId);
        }
        else
        {
            // the second query could not be sent: resolve as an oracle-side failure when the first answers
            locals.res.transferVerdict = QPIPE_VERDICT_ORACLE_FAIL;
            if (qpi.invocationReward() > OI::EvmLogRead::getQueryFee(locals.authQuery) + (sint64)state.get().params.actionFee)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward() - OI::EvmLogRead::getQueryFee(locals.authQuery)
                    - (sint64)state.get().params.actionFee);
            }
        }
        state.mut().reservations.set(input.reservationId, locals.res);

        if (locals.queryId >= 0 && qpi.invocationReward() > locals.oracleFee + (sint64)state.get().params.actionFee)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward() - locals.oracleFee - (sint64)state.get().params.actionFee);
        }
        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QPIPE_LOG_PROOF_SUBMITTED;
        locals.log.refId = input.reservationId;
        locals.log.actor = qpi.invocator();
        locals.log.amount = locals.queryId;
        LOG_INFO(locals.log);
        output.queryId = locals.queryId;
        output.authQueryId = locals.authQueryId;
        output.returnCode = QPIPE_OK;
    }

    // Close a reservation without settlement: QU back to its source, bond to the seller (minus keeper share).
    struct CloseUnpaid_input
    {
        uint64 reservationId;
        id keeper;
    };
    struct CloseUnpaid_output
    {
        uint8 returnCode;
    };
    struct CloseUnpaid_locals
    {
        Reservation res;
        Offer offer;
        BuyRequest req;
        PairKeyData pairData;
        uint64 keeperShare;
        uint64 burnShare;
        QPIPELogger log;
    };

    PRIVATE_PROCEDURE_WITH_LOCALS(CloseUnpaid)
    {
        if (!state.get().reservations.get(input.reservationId, locals.res))
        {
            output.returnCode = QPIPE_ERR_NOT_FOUND;
            return;
        }
        if (locals.res.sourceType == QPIPE_SRC_OFFER)
        {
            if (state.get().offers.get(locals.res.sourceId, locals.offer))
            {
                locals.offer.quReserved = locals.offer.quReserved - locals.res.quLocked;
                if (locals.offer.open != 0)
                {
                    locals.offer.quAvailable = locals.offer.quAvailable + locals.res.quLocked;
                    state.mut().offers.set(locals.res.sourceId, locals.offer);
                }
                else
                {
                    qpi.transfer(locals.res.seller, (sint64)locals.res.quLocked);
                    if (locals.offer.quReserved == 0)
                    {
                        state.mut().offers.removeByKey(locals.res.sourceId);
                    }
                    else
                    {
                        state.mut().offers.set(locals.res.sourceId, locals.offer);
                    }
                }
            }
            else
            {
                qpi.transfer(locals.res.seller, (sint64)locals.res.quLocked);
            }
        }
        else
        {
            qpi.transfer(locals.res.seller, (sint64)locals.res.quLocked);
            if (state.get().requests.get(locals.res.sourceId, locals.req))
            {
                locals.req.activeFills = locals.req.activeFills - 1;
                // closed, or nothing left to fill: return any bond left and free the slot
                if ((locals.req.open == 0 || locals.req.quRemaining == 0) && locals.req.activeFills == 0)
                {
                    if (locals.req.bondRemaining > 0)
                    {
                        qpi.transfer(locals.req.buyer, (sint64)locals.req.bondRemaining);
                    }
                    state.mut().requests.removeByKey(locals.res.sourceId);
                    state.mut().requests.cleanupIfNeeded();
                }
                else
                {
                    state.mut().requests.set(locals.res.sourceId, locals.req);
                }
            }
        }

        locals.keeperShare = div(locals.res.bond * state.get().params.keeperPercent, 100ULL);
        if (input.keeper == NULL_ID || input.keeper == locals.res.seller)
        {
            locals.keeperShare = 0;
        }
        if (locals.keeperShare > 0)
        {
            qpi.transfer(input.keeper, (sint64)locals.keeperShare);
        }
        // part of the bond is burned, so reserving your own offer (or filling your own request) to occupy
        // reservation slots costs QU even when you are also the seller collecting the rest
        locals.burnShare = div(locals.res.bond * state.get().params.bondBurnPercent, 100ULL);
        if (locals.burnShare > 0 && qpi.burn((sint64)locals.burnShare) >= 0)
        {
            state.mut().totalBurned += (sint64)locals.burnShare;
            state.mut().totalBondsBurned += (sint64)locals.burnShare;
        }
        else
        {
            locals.burnShare = 0;
        }
        if (locals.res.bond > locals.keeperShare + locals.burnShare)
        {
            qpi.transfer(locals.res.seller, (sint64)(locals.res.bond - locals.keeperShare - locals.burnShare));
        }

        locals.pairData.sellerAddr = locals.res.sellerAddr;
        locals.pairData.buyerAddr = locals.res.buyerAddr;
        state.mut().activePairs.removeByKey(qpi.K12(locals.pairData));
        state.mut().reservations.removeByKey(input.reservationId);
        state.mut().reservations.cleanupIfNeeded();
        state.mut().activePairs.cleanupIfNeeded();

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QPIPE_LOG_EXPIRED;
        locals.log.refId = input.reservationId;
        locals.log.actor = input.keeper;
        locals.log.amount = (sint64)locals.res.bond;
        LOG_INFO(locals.log);
        output.returnCode = QPIPE_OK;
    }

    struct ExpireReservation_locals
    {
        KeepActionFee_input keepIn;
        KeepActionFee_output keepOut;
        Reservation res;
        CloseUnpaid_input closeIn;
        CloseUnpaid_output closeOut;
        uint32 effectiveDeadline;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(ExpireReservation)
    {
        // anything sent beyond the action fee is returned (keepers normally send nothing)
        locals.keepIn.who = qpi.invocator();
        locals.keepIn.paid = qpi.invocationReward();
        CALL(KeepActionFee, locals.keepIn, locals.keepOut);
        if (!state.get().reservations.get(input.reservationId, locals.res))
        {
            output.returnCode = QPIPE_ERR_NOT_FOUND;
            return;
        }
        if (locals.res.status == QPIPE_RES_VERIFYING)
        {
            // never expire while the oracle owes an answer; a lost query reopens the reservation
            if ((locals.res.transferVerdict == QPIPE_VERDICT_PENDING
                    && qpi.getOracleQueryStatus(locals.res.pendingQueryId) == ORACLE_QUERY_STATUS_UNKNOWN)
                || (locals.res.authVerdict == QPIPE_VERDICT_PENDING
                    && qpi.getOracleQueryStatus(locals.res.authQueryId) == ORACLE_QUERY_STATUS_UNKNOWN))
            {
                state.mut().queryToReservation.removeByKey(locals.res.pendingQueryId);
                state.mut().queryToReservation.removeByKey(locals.res.authQueryId);
                locals.res.status = QPIPE_RES_RESERVED;
                locals.res.pendingQueryId = NULL_INDEX;
                locals.res.authQueryId = NULL_INDEX;
                locals.res.transferVerdict = QPIPE_VERDICT_PENDING;
                locals.res.authVerdict = QPIPE_VERDICT_PENDING;
                if (locals.res.graceDeadlineTick < qpi.tick() + (uint32)state.get().params.graceTicks)
                {
                    locals.res.graceDeadlineTick = qpi.tick() + (uint32)state.get().params.graceTicks;
                }
                state.mut().reservations.set(input.reservationId, locals.res);
                output.returnCode = QPIPE_INFO_REVERTED;
                return;
            }
            output.returnCode = QPIPE_ERR_NOT_EXPIRED;
            return;
        }
        if (locals.res.proofInTime != 0)
        {
            locals.effectiveDeadline = locals.res.graceDeadlineTick;
        }
        else
        {
            locals.effectiveDeadline = locals.res.deadlineTick;
        }
        if (qpi.tick() <= locals.effectiveDeadline && locals.res.buyerFailures < state.get().params.maxBuyerFailures)
        {
            output.returnCode = QPIPE_ERR_NOT_EXPIRED;
            return;
        }
        locals.closeIn.reservationId = input.reservationId;
        locals.closeIn.keeper = qpi.invocator();
        CALL(CloseUnpaid, locals.closeIn, locals.closeOut);
        output.returnCode = locals.closeOut.returnCode;
    }

    // ---------------------------------------------------- payment verdicts
    //
    // Shared by every rail. A rail's oracle notification decodes and checks its
    // reply, then calls ResolvePayment with the verdict. ResolvePayment owns all
    // escrow effects: oracle failures (grace, not counted), buyer failures
    // (counted), replay protection and settlement.

    // QU held by this contract (incoming - outgoing), used to see exactly what a QSwap call spent.
    struct SelfBalance_input
    {
    };
    struct SelfBalance_output
    {
        sint64 balance;
    };
    struct SelfBalance_locals
    {
        Entity entity;
    };

    PRIVATE_FUNCTION_WITH_LOCALS(SelfBalance)
    {
        output.balance = 0;
        if (qpi.getEntity(SELF, locals.entity))
        {
            output.balance = locals.entity.incomingAmount - locals.entity.outgoingAmount;
        }
    }

    // Pays a settled buyer. Without a pipe target: the QU. With one: the QU goes into QSwap and the
    // asset bought is passed to the buyer in the same step; anything QSwap doesn't spend, and all of it
    // if the swap isn't possible, goes to the buyer as QU. The buyer always gets the asset or the QU.
    struct DeliverToBuyer_input
    {
        id buyer;
        uint64 amount;              // QU owed to the buyer
        id assetIssuer;
        uint64 assetName;           // 0 = deliver QU
        sint64 minOut;
        uint64 reservationId;
    };
    struct DeliverToBuyer_output
    {
        sint64 assetOut;            // asset units the buyer received (0 = QU delivered)
    };
    struct DeliverToBuyer_locals
    {
        QSWAP::Fees_input feesIn;
        QSWAP::Fees_output feesOut;
        QSWAP::SwapExactQuForAsset_input swapIn;
        QSWAP::SwapExactQuForAsset_output swapOut;
        QSWAP::TransferShareOwnershipAndPossession_input moveIn;
        QSWAP::TransferShareOwnershipAndPossession_output moveOut;
        SelfBalance_input balIn;
        SelfBalance_output balOut;
        StrandedAsset stranded;
        sint64 before;
        sint64 spent;
        sint64 leftover;
        sint64 transferFee;
        bit possible;
        QPIPELogger log;
    };

    PRIVATE_PROCEDURE_WITH_LOCALS(DeliverToBuyer)
    {
        output.assetOut = 0;
        locals.leftover = (sint64)input.amount;
        locals.log._contractIndex = SELF_INDEX;
        locals.log.refId = input.reservationId;
        locals.log.actor = input.buyer;

        // no room left to record an asset that is bought but can't be passed on: deliver QU instead, so nothing
        // can ever be lost in the contract
        locals.possible = input.assetName != 0 && qpi.queryFeeReserve(QSWAP_CONTRACT_INDEX) > 0
            && state.get().stranded.population() < QPIPE_MAX_STRANDED;
        if (locals.possible)
        {
            CALL_OTHER_CONTRACT_FUNCTION_E(QSWAP, Fees, locals.feesIn, locals.feesOut, feesError);
            locals.transferFee = (sint64)locals.feesOut.transferFee;
            locals.possible = feesError == NoCallError
                && locals.leftover > locals.transferFee + QPIPE_QSWAP_SWAP_FEE;
        }

        if (locals.possible)
        {
            // keep QSwap's transfer fee back for passing the asset on; swap the rest
            locals.swapIn.assetIssuer = input.assetIssuer;
            locals.swapIn.assetName = input.assetName;
            locals.swapIn.assetAmountOutMin = input.minOut;
            CALL(SelfBalance, locals.balIn, locals.balOut);
            locals.before = locals.balOut.balance;
            state.mut().pipeInProgress = 1;
            INVOKE_OTHER_CONTRACT_PROCEDURE_E(QSWAP, SwapExactQuForAsset, locals.swapIn, locals.swapOut,
                locals.leftover - locals.transferFee, swapError);
            state.mut().pipeInProgress = 0;
            CALL(SelfBalance, locals.balIn, locals.balOut);
            locals.spent = locals.before - locals.balOut.balance;
            if (locals.spent > 0)
            {
                locals.leftover -= locals.spent;
            }

            if (swapError == NoCallError && locals.swapOut.assetAmountOut > 0)
            {
                // the asset is now owned by QPipe and managed by QSwap: pass it on through QSwap
                locals.moveIn.assetIssuer = input.assetIssuer;
                locals.moveIn.assetName = input.assetName;
                locals.moveIn.newOwnerAndPossessor = input.buyer;
                locals.moveIn.amount = locals.swapOut.assetAmountOut;
                CALL(SelfBalance, locals.balIn, locals.balOut);
                locals.before = locals.balOut.balance;
                state.mut().pipeInProgress = 1;
                INVOKE_OTHER_CONTRACT_PROCEDURE_E(QSWAP, TransferShareOwnershipAndPossession, locals.moveIn, locals.moveOut,
                    locals.transferFee, moveError);
                state.mut().pipeInProgress = 0;
                CALL(SelfBalance, locals.balIn, locals.balOut);
                locals.spent = locals.before - locals.balOut.balance;
                if (locals.spent > 0)
                {
                    locals.leftover -= locals.spent;
                }

                if (moveError == NoCallError && locals.moveOut.transferredAmount == locals.swapOut.assetAmountOut)
                {
                    output.assetOut = locals.swapOut.assetAmountOut;
                    state.mut().totalPiped = state.get().totalPiped + 1;
                    locals.log._type = QPIPE_LOG_PIPED;
                    locals.log.amount = output.assetOut;
                    LOG_INFO(locals.log);
                }
                else
                {
                    // bought but not passed on: record it for the buyer; anyone can retry
                    locals.stranded.owner = input.buyer;
                    locals.stranded.assetIssuer = input.assetIssuer;
                    locals.stranded.assetName = input.assetName;
                    locals.stranded.amount = locals.swapOut.assetAmountOut;
                    state.mut().nextStrandedId = state.get().nextStrandedId + 1;
                    state.mut().stranded.set(state.get().nextStrandedId, locals.stranded);
                    locals.log._type = QPIPE_LOG_PIPE_STRANDED;
                    locals.log.refId = state.get().nextStrandedId;
                    locals.log.amount = locals.stranded.amount;
                    LOG_INFO(locals.log);
                }
            }
        }

        // whatever QU is left (all of it without a pipe or if the swap failed) goes to the buyer
        if (locals.leftover > 0)
        {
            qpi.transfer(input.buyer, locals.leftover);
        }
        if (input.assetName != 0 && output.assetOut == 0 && locals.log._type != QPIPE_LOG_PIPE_STRANDED)
        {
            locals.log._type = QPIPE_LOG_PIPE_FALLBACK;
            locals.log.amount = locals.leftover;
            LOG_INFO(locals.log);
        }
    }

    struct ResolvePayment_input
    {
        uint64 reservationId;
        sint64 detail;              // logged with the verdict (oracle status or rail result code)
        bit oracleAnswered;         // false: an oracle-side failure, never counted against the buyer
        bit paymentMatches;         // rail checks passed (ignored unless oracleAnswered)
        bit sellerConfirmed;        // the seller confirmed receipt: settle now, no proof, nothing marked used
    };
    struct ResolvePayment_output
    {
        bit settled;
    };
    struct ResolvePayment_locals
    {
        Reservation res;
        Token token;
        Offer offer;
        BuyRequest req;
        PairKeyData pairData;
        PaymentKeyData keyData;
        DeliverToBuyer_input deliverIn;
        DeliverToBuyer_output deliverOut;
        TradeRecord tradeRec;
        id paymentKey;
        uint64 resId;
        bit match;
        QPIPELogger log;
    };

    PRIVATE_PROCEDURE_WITH_LOCALS(ResolvePayment)
    {
        output.settled = false;
        locals.resId = input.reservationId;
        if (!state.get().reservations.get(locals.resId, locals.res)
            || (locals.res.status != QPIPE_RES_VERIFYING && !(input.sellerConfirmed && locals.res.status == QPIPE_RES_RESERVED)))
        {
            return;
        }
        if (input.sellerConfirmed && locals.res.status == QPIPE_RES_VERIFYING)
        {
            // a proof was still being checked: its replies, when they come, find nothing to do
            state.mut().queryToReservation.removeByKey(locals.res.pendingQueryId);
            state.mut().queryToReservation.removeByKey(locals.res.authQueryId);
            state.mut().queryToReservation.cleanupIfNeeded();
        }
        locals.res.status = QPIPE_RES_RESERVED;
        locals.res.pendingQueryId = NULL_INDEX;
        locals.res.authQueryId = NULL_INDEX;
        locals.res.transferVerdict = QPIPE_VERDICT_PENDING;
        locals.res.authVerdict = QPIPE_VERDICT_PENDING;

        locals.log._contractIndex = SELF_INDEX;
        locals.log.refId = locals.resId;
        locals.log.actor = locals.res.buyer;

        // ---- oracle-side failure: never counted against the buyer
        if (!input.oracleAnswered && !input.sellerConfirmed)
        {
            if (locals.res.graceDeadlineTick < qpi.tick() + (uint32)state.get().params.graceTicks)
            {
                locals.res.graceDeadlineTick = qpi.tick() + (uint32)state.get().params.graceTicks;
            }
            state.mut().reservations.set(locals.resId, locals.res);
            locals.log._type = QPIPE_LOG_ORACLE_FAILURE;
            locals.log.amount = input.detail;
            LOG_INFO(locals.log);
            return;
        }

        // ---- replay protection (every rail)
        locals.match = input.paymentMatches;
        locals.token = state.get().tokens.get(locals.res.tokenIndex);
        if (locals.match && !input.sellerConfirmed)
        {
            locals.keyData.paymentRef = locals.res.paymentRef;
            locals.keyData.rail = locals.res.rail;
            locals.keyData.chainId = locals.token.chainId;
            locals.keyData.paymentIndex = locals.res.paymentIndex;
            locals.paymentKey = qpi.K12(locals.keyData);
            // A full table must never turn a valid payment into a buyer failure: the proof is already bound to
            // this reservation alone by its authNonce, so the record is a second line of defence, not the first.
            if (state.get().usedPayments.contains(locals.paymentKey))
            {
                locals.match = false;
            }
            else
            {
                state.mut().usedPayments.set(locals.paymentKey, qpi.epoch());
            }
        }

        // ---- buyer-side failure: counted
        if (!locals.match)
        {
            locals.res.buyerFailures = locals.res.buyerFailures + 1;
            state.mut().reservations.set(locals.resId, locals.res);
            locals.log._type = QPIPE_LOG_BUYER_FAILURE;
            locals.log.amount = input.detail;
            LOG_INFO(locals.log);
            return;
        }

        // ---- settle (the buyer's QU, or the asset it buys, is delivered last, once all state is final)
        if (locals.res.bond > 0)
        {
            qpi.transfer(locals.res.buyer, (sint64)locals.res.bond);
        }
        state.mut().pendingFees += (sint64)locals.res.fee;
        state.mut().totalFees += (sint64)locals.res.fee;
        if (locals.res.frontendFee > 0)
        {
            qpi.transfer(locals.res.frontend, (sint64)locals.res.frontendFee);
            state.mut().totalFrontendFees += (sint64)locals.res.frontendFee;
        }
        state.mut().totalTrades = state.get().totalTrades + 1;
        state.mut().totalVolumeQu = state.get().totalVolumeQu + locals.res.tradeQu;
        locals.tradeRec.price = locals.res.price;
        locals.tradeRec.qu = locals.res.tradeQu;
        locals.tradeRec.tick = qpi.tick();
        locals.tradeRec.tokenIndex = locals.res.tokenIndex;
        locals.tradeRec.sourceType = locals.res.sourceType;
        state.mut().tradeHistory.set(mod(state.get().tradeHistoryCount, QPIPE_TRADE_HISTORY), locals.tradeRec);
        state.mut().tradeHistoryCount = state.get().tradeHistoryCount + 1;

        if (locals.res.sourceType == QPIPE_SRC_OFFER)
        {
            if (state.get().offers.get(locals.res.sourceId, locals.offer))
            {
                locals.offer.quReserved = locals.offer.quReserved - locals.res.quLocked;
                // closed, or sold out: nothing left to sell or wait for, so free the slot
                if ((locals.offer.open == 0 || locals.offer.quAvailable == 0) && locals.offer.quReserved == 0)
                {
                    state.mut().offers.removeByKey(locals.res.sourceId);
                    state.mut().offers.cleanupIfNeeded();
                }
                else
                {
                    state.mut().offers.set(locals.res.sourceId, locals.offer);
                }
            }
        }
        else if (state.get().requests.get(locals.res.sourceId, locals.req))
        {
            locals.req.activeFills = locals.req.activeFills - 1;
            if ((locals.req.open == 0 || locals.req.quRemaining == 0) && locals.req.activeFills == 0)
            {
                if (locals.req.bondRemaining > 0)
                {
                    qpi.transfer(locals.req.buyer, (sint64)locals.req.bondRemaining);
                }
                state.mut().requests.removeByKey(locals.res.sourceId);
            }
            else
            {
                state.mut().requests.set(locals.res.sourceId, locals.req);
            }
        }

        locals.pairData.sellerAddr = locals.res.sellerAddr;
        locals.pairData.buyerAddr = locals.res.buyerAddr;
        state.mut().activePairs.removeByKey(qpi.K12(locals.pairData));
        state.mut().reservations.removeByKey(locals.resId);
        state.mut().reservations.cleanupIfNeeded();
        state.mut().activePairs.cleanupIfNeeded();

        if (input.sellerConfirmed)
        {
            locals.log._type = QPIPE_LOG_SELLER_CONFIRMED;
            locals.log.actor = locals.res.seller;
            locals.log.amount = (sint64)locals.res.requiredMicro;
            LOG_INFO(locals.log);
            locals.log.actor = locals.res.buyer;
        }
        locals.log._type = QPIPE_LOG_SETTLED;
        locals.log.amount = (sint64)(locals.res.quLocked - locals.res.fee - locals.res.frontendFee);
        LOG_INFO(locals.log);

        locals.deliverIn.buyer = locals.res.buyer;
        locals.deliverIn.amount = locals.res.quLocked - locals.res.fee - locals.res.frontendFee;
        locals.deliverIn.assetIssuer = locals.res.swapAssetIssuer;
        locals.deliverIn.assetName = locals.res.swapAssetName;
        locals.deliverIn.minOut = locals.res.swapMinOut;
        locals.deliverIn.reservationId = locals.resId;
        CALL(DeliverToBuyer, locals.deliverIn, locals.deliverOut);
        output.settled = true;
    }

    // ---------------------------------------------------- rail: EVM log
    //
    // A 32-byte big-endian token amount at `decimals` -> 6-decimal "micro" units: exact (no remainder) and
    // within 64 bits, else not ok.
    struct AmountToMicro_input
    {
        Array<uint8, 32> amount;
        uint8 decimals;
    };
    struct AmountToMicro_output
    {
        uint64 value;
        bit ok;
    };
    struct AmountToMicro_locals
    {
        Array<uint8, 32> amount;
        uint64 i;
        uint64 rem;
        uint64 cur;
        uint64 scale;
    };

    PRIVATE_FUNCTION_WITH_LOCALS(AmountToMicro)
    {
        output.ok = true;
        output.value = 0;
        locals.amount = input.amount;
        for (locals.scale = 6; output.ok && locals.scale < input.decimals; locals.scale++)
        {
            locals.rem = 0;
            for (locals.i = 0; locals.i < 32; locals.i++)
            {
                locals.cur = locals.rem * 256 + locals.amount.get(locals.i);
                locals.amount.set(locals.i, (uint8)div(locals.cur, 10ULL));
                locals.rem = mod(locals.cur, 10ULL);
            }
            if (locals.rem != 0)
            {
                output.ok = false;
            }
        }
        for (locals.i = 0; output.ok && locals.i < 32; locals.i++)
        {
            if (locals.i < 24)
            {
                if (locals.amount.get(locals.i) != 0)
                {
                    output.ok = false;
                }
            }
            else
            {
                output.value = (output.value << 8) | locals.amount.get(locals.i);
            }
        }
        if (!output.ok)
        {
            output.value = 0;
        }
    }

    // ERC-20 Transfer check on an EvmLogRead reply.

    struct CheckEvmTransfer_input
    {
        OI::EvmLogRead::OracleReply reply;
        Reservation res;
        Token token;
    };
    struct CheckEvmTransfer_output
    {
        bit match;
    };
    struct CheckEvmTransfer_locals
    {
        AmountToMicro_input amountIn;
        AmountToMicro_output amountOut;
        uint64 i;
        uint64 k;
        uint64 word;
        uint64 expected;
    };

    PRIVATE_FUNCTION_WITH_LOCALS(CheckEvmTransfer)
    {
        output.match = (input.reply.code == OI::EvmLogRead::RESULT_SUCCESS) && (input.reply.topicCount == 3) && (input.reply.dataLen == 32);
        for (locals.i = 0; output.match && locals.i < 32; locals.i++)
        {
            if (input.reply.address.get(locals.i) != input.token.address.get(locals.i)
                || input.reply.topics.get(32 + locals.i) != input.res.buyerAddr.get(locals.i)
                || input.reply.topics.get(64 + locals.i) != input.res.sellerAddr.get(locals.i))
            {
                output.match = false;
            }
        }
        // topic 0 must be Transfer(address,address,uint256)
        for (locals.k = 0; output.match && locals.k < 4; locals.k++)
        {
            locals.word = 0;
            for (locals.i = 0; locals.i < 8; locals.i++)
            {
                locals.word = (locals.word << 8) | input.reply.topics.get(locals.k * 8 + locals.i);
            }
            if (locals.k == 0)
            {
                locals.expected = QPIPE_TRANSFER_TOPIC_0;
            }
            else if (locals.k == 1)
            {
                locals.expected = QPIPE_TRANSFER_TOPIC_1;
            }
            else if (locals.k == 2)
            {
                locals.expected = QPIPE_TRANSFER_TOPIC_2;
            }
            else
            {
                locals.expected = QPIPE_TRANSFER_TOPIC_3;
            }
            if (locals.word != locals.expected)
            {
                output.match = false;
            }
        }
        // amount: scale down to 6 decimals exactly (no remainder), then it must fit 64 bits and equal the requirement
        if (output.match)
        {
            for (locals.i = 0; locals.i < 32; locals.i++)
            {
                locals.amountIn.amount.set(locals.i, input.reply.data.get(locals.i));
            }
            locals.amountIn.decimals = input.token.decimals;
            CALL(AmountToMicro, locals.amountIn, locals.amountOut);
            if (!locals.amountOut.ok || locals.amountOut.value != input.res.requiredMicro)
            {
                output.match = false;
            }
        }
    }

    // EIP-3009 AuthorizationUsed(authorizer, nonce) check: emitted by the token contract, signed by the
    // buyer's address, carrying this reservation's nonce. Together with the Transfer right after it,
    // this proves the payment was made by the buyer, for this reservation, after it was created.
    struct CheckEvmAuth_input
    {
        OI::EvmLogRead::OracleReply reply;
        Reservation res;
        Token token;
    };
    struct CheckEvmAuth_output
    {
        bit match;
    };
    struct CheckEvmAuth_locals
    {
        uint64 i;
        uint64 k;
        uint64 word;
        uint64 expected;
    };

    PRIVATE_FUNCTION_WITH_LOCALS(CheckEvmAuth)
    {
        output.match = (input.reply.code == OI::EvmLogRead::RESULT_SUCCESS) && (input.reply.topicCount == 3) && (input.reply.dataLen == 0);
        for (locals.i = 0; output.match && locals.i < 32; locals.i++)
        {
            if (input.reply.address.get(locals.i) != input.token.address.get(locals.i)
                || input.reply.topics.get(32 + locals.i) != input.res.buyerAddr.get(locals.i)
                || input.reply.topics.get(64 + locals.i) != input.res.authNonce.get(locals.i))
            {
                output.match = false;
            }
        }
        // topic 0 must be AuthorizationUsed(address,bytes32)
        for (locals.k = 0; output.match && locals.k < 4; locals.k++)
        {
            locals.word = 0;
            for (locals.i = 0; locals.i < 8; locals.i++)
            {
                locals.word = (locals.word << 8) | input.reply.topics.get(locals.k * 8 + locals.i);
            }
            if (locals.k == 0)
            {
                locals.expected = QPIPE_AUTH_TOPIC_0;
            }
            else if (locals.k == 1)
            {
                locals.expected = QPIPE_AUTH_TOPIC_1;
            }
            else if (locals.k == 2)
            {
                locals.expected = QPIPE_AUTH_TOPIC_2;
            }
            else
            {
                locals.expected = QPIPE_AUTH_TOPIC_3;
            }
            if (locals.word != locals.expected)
            {
                output.match = false;
            }
        }
    }

    // QPipeRouter Paid(orderRef, payer, token, seller, amount) check: emitted by this token's whitelisted router,
    // carrying this reservation's authNonce as orderRef, paid by the buyer address, in this token, to the seller
    // address, for the exact amount. The router emits it right after the token's Transfer of the same payment.
    struct CheckRouterPaid_input
    {
        OI::EvmLogRead::OracleReply reply;
        Reservation res;
        Token token;
    };
    struct CheckRouterPaid_output
    {
        bit match;
    };
    struct CheckRouterPaid_locals
    {
        AmountToMicro_input amountIn;
        AmountToMicro_output amountOut;
        uint64 i;
        uint64 k;
        uint64 word;
        uint64 expected;
    };

    PRIVATE_FUNCTION_WITH_LOCALS(CheckRouterPaid)
    {
        output.match = (input.reply.code == OI::EvmLogRead::RESULT_SUCCESS) && (input.reply.topicCount == 4) && (input.reply.dataLen == 64)
            && input.token.proof == QPIPE_PROOF_ROUTER;
        for (locals.i = 0; output.match && locals.i < 32; locals.i++)
        {
            if (input.reply.address.get(locals.i) != input.token.router.get(locals.i)
                || input.reply.topics.get(32 + locals.i) != input.res.authNonce.get(locals.i)
                || input.reply.topics.get(64 + locals.i) != input.res.buyerAddr.get(locals.i)
                || input.reply.topics.get(96 + locals.i) != input.token.address.get(locals.i)
                || input.reply.data.get(locals.i) != input.res.sellerAddr.get(locals.i))
            {
                output.match = false;
            }
        }
        // topic 0 must be Paid(bytes32,address,address,address,uint256)
        for (locals.k = 0; output.match && locals.k < 4; locals.k++)
        {
            locals.word = 0;
            for (locals.i = 0; locals.i < 8; locals.i++)
            {
                locals.word = (locals.word << 8) | input.reply.topics.get(locals.k * 8 + locals.i);
            }
            if (locals.k == 0)
            {
                locals.expected = QPIPE_PAID_TOPIC_0;
            }
            else if (locals.k == 1)
            {
                locals.expected = QPIPE_PAID_TOPIC_1;
            }
            else if (locals.k == 2)
            {
                locals.expected = QPIPE_PAID_TOPIC_2;
            }
            else
            {
                locals.expected = QPIPE_PAID_TOPIC_3;
            }
            if (locals.word != locals.expected)
            {
                output.match = false;
            }
        }
        // amount (second data word): the amount the router was asked to move, exactly the requirement
        if (output.match)
        {
            for (locals.i = 0; locals.i < 32; locals.i++)
            {
                locals.amountIn.amount.set(locals.i, input.reply.data.get(32 + locals.i));
            }
            locals.amountIn.decimals = input.token.decimals;
            CALL(AmountToMicro, locals.amountIn, locals.amountOut);
            if (!locals.amountOut.ok || locals.amountOut.value != input.res.requiredMicro)
            {
                output.match = false;
            }
        }
    }

    struct NotifyEvmLog_locals
    {
        CheckEvmTransfer_input checkIn;
        CheckEvmTransfer_output checkOut;
        CheckEvmAuth_input authIn;
        CheckEvmAuth_output authOut;
        CheckRouterPaid_input paidIn;
        CheckRouterPaid_output paidOut;
        Token token;
        ResolvePayment_input resolveIn;
        ResolvePayment_output resolveOut;
        Reservation res;
        uint64 resId;
        uint8 verdict;
        bit isAuth;
    };

    PRIVATE_PROCEDURE_WITH_LOCALS(NotifyEvmLog)
    {
        if (!state.get().queryToReservation.get(input.queryId, locals.resId))
        {
            return;
        }
        state.mut().queryToReservation.removeByKey(input.queryId);
        if (!state.get().reservations.get(locals.resId, locals.res) || locals.res.status != QPIPE_RES_VERIFYING
            || locals.res.rail != QPIPE_RAIL_EVM_LOG)
        {
            return;
        }
        if (input.queryId == locals.res.authQueryId && locals.res.authVerdict == QPIPE_VERDICT_PENDING)
        {
            locals.isAuth = true;
        }
        else if (input.queryId == locals.res.pendingQueryId && locals.res.transferVerdict == QPIPE_VERDICT_PENDING)
        {
            locals.isAuth = false;
        }
        else
        {
            return;
        }

        locals.verdict = QPIPE_VERDICT_ORACLE_FAIL;
        if (input.status == ORACLE_QUERY_STATUS_SUCCESS)
        {
            locals.verdict = QPIPE_VERDICT_BAD;
            locals.token = state.get().tokens.get(locals.res.tokenIndex);
            if (locals.isAuth && locals.token.proof == QPIPE_PROOF_ROUTER)
            {
                locals.paidIn.reply = input.reply;
                locals.paidIn.res = locals.res;
                locals.paidIn.token = locals.token;
                CALL(CheckRouterPaid, locals.paidIn, locals.paidOut);
                if (locals.paidOut.match)
                {
                    locals.verdict = QPIPE_VERDICT_OK;
                }
            }
            else if (locals.isAuth)
            {
                locals.authIn.reply = input.reply;
                locals.authIn.res = locals.res;
                locals.authIn.token = locals.token;
                CALL(CheckEvmAuth, locals.authIn, locals.authOut);
                if (locals.authOut.match)
                {
                    locals.verdict = QPIPE_VERDICT_OK;
                }
            }
            else
            {
                locals.checkIn.reply = input.reply;
                locals.checkIn.res = locals.res;
                locals.checkIn.token = locals.token;
                CALL(CheckEvmTransfer, locals.checkIn, locals.checkOut);
                if (locals.checkOut.match)
                {
                    locals.verdict = QPIPE_VERDICT_OK;
                }
            }
        }
        if (locals.isAuth)
        {
            locals.res.authVerdict = locals.verdict;
        }
        else
        {
            locals.res.transferVerdict = locals.verdict;
        }
        state.mut().reservations.set(locals.resId, locals.res);

        // wait for the other half
        if (locals.res.authVerdict == QPIPE_VERDICT_PENDING || locals.res.transferVerdict == QPIPE_VERDICT_PENDING)
        {
            return;
        }
        locals.resolveIn.reservationId = locals.resId;
        // an oracle-side failure on either half is never counted against the buyer
        locals.resolveIn.oracleAnswered = locals.res.authVerdict != QPIPE_VERDICT_ORACLE_FAIL
            && locals.res.transferVerdict != QPIPE_VERDICT_ORACLE_FAIL;
        locals.resolveIn.paymentMatches = locals.res.authVerdict == QPIPE_VERDICT_OK
            && locals.res.transferVerdict == QPIPE_VERDICT_OK;
        locals.resolveIn.sellerConfirmed = false;
        if (input.status != ORACLE_QUERY_STATUS_SUCCESS)
        {
            locals.resolveIn.detail = input.status;
        }
        else
        {
            locals.resolveIn.detail = (sint64)input.reply.code;
        }
        CALL(ResolvePayment, locals.resolveIn, locals.resolveOut);
    }

    // The seller confirms the payment arrived, without an oracle proof. For a buyer who paid outside the
    // app (a plain transfer, a wrong log index) or during an oracle outage. Only the seller can lose by
    // confirming, so nothing else is checked: the reservation settles exactly as if the proof had passed.
    // Works while the reservation exists (reserved or being verified), also after its deadline.
public:
    // ConfirmPayment's input and output types must be public for wallets, tools and core tests
    struct ConfirmPayment_input
    {
        uint64 reservationId;
    };
    struct ConfirmPayment_output
    {
        uint8 returnCode;
    };
    struct ConfirmPayment_locals
    {
        KeepActionFee_input keepIn;
        KeepActionFee_output keepOut;
        Reservation res;
        ResolvePayment_input resolveIn;
        ResolvePayment_output resolveOut;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(ConfirmPayment)
    {
        // anything sent beyond the action fee is returned (keepers normally send nothing)
        locals.keepIn.who = qpi.invocator();
        locals.keepIn.paid = qpi.invocationReward();
        CALL(KeepActionFee, locals.keepIn, locals.keepOut);
        if (!state.get().reservations.get(input.reservationId, locals.res))
        {
            output.returnCode = QPIPE_ERR_NOT_FOUND;
            return;
        }
        if (locals.res.seller != qpi.invocator())
        {
            output.returnCode = QPIPE_ERR_NOT_AUTHORIZED;
            return;
        }
        locals.resolveIn.reservationId = input.reservationId;
        locals.resolveIn.oracleAnswered = true;
        locals.resolveIn.paymentMatches = true;
        locals.resolveIn.sellerConfirmed = true;
        locals.resolveIn.detail = 0;
        CALL(ResolvePayment, locals.resolveIn, locals.resolveOut);
        output.returnCode = locals.resolveOut.settled ? QPIPE_OK : QPIPE_ERR_WRONG_STATE;
    }

    // -------------------------------------------------------- governance
    //
    // No admin exists. Settings change only through QPIPE shareholder votes.

    // Full validity of a parameter set: every bound and cross-field rule.
    struct CheckParams_input
    {
        Params params;
    };
    struct CheckParams_output
    {
        bit valid;
    };

    PRIVATE_FUNCTION(CheckParams)
    {
        output.valid = input.params.takerFeeBps <= QPIPE_MAX_TAKER_FEE_BPS
            && input.params.bondBps <= QPIPE_MAX_BOND_BPS
            && input.params.minBond <= QPIPE_MIN_FILL_QU
            && input.params.burnPercent <= 100
            && input.params.keeperPercent <= QPIPE_MAX_KEEPER_PERCENT
            && input.params.maxTradeQu >= QPIPE_MIN_FILL_QU && input.params.maxTradeQu <= QPIPE_MAX_TRADE_QU
            && input.params.maxOfferQu >= input.params.maxTradeQu && input.params.maxOfferQu <= QPIPE_MAX_OFFER_QU
            && input.params.graceTicks >= QPIPE_MIN_GRACE_TICKS && input.params.graceTicks <= QPIPE_MAX_GRACE_TICKS
            && input.params.maxBuyerFailures >= 1 && input.params.maxBuyerFailures <= QPIPE_MAX_BUYER_FAILURES_CAP
            && input.params.minWindowTicks >= QPIPE_MIN_WINDOW_TICKS
            && input.params.minWindowTicks <= input.params.maxWindowTicks
            && input.params.maxWindowTicks <= QPIPE_MAX_WINDOW_TICKS
            && input.params.candidateFee >= QPIPE_MIN_CANDIDATE_FEE && input.params.candidateFee <= QPIPE_MAX_CANDIDATE_FEE
            && input.params.maxPriceAgeTicks >= QPIPE_MIN_PRICE_AGE_TICKS && input.params.maxPriceAgeTicks <= QPIPE_MAX_PRICE_AGE_TICKS
            && input.params.priceSource < QPIPE_PRICE_SOURCE_COUNT
            && input.params.actionFee <= QPIPE_MAX_ACTION_FEE
            && input.params.reserveTarget <= QPIPE_MAX_RESERVE_TARGET
            && input.params.bondBurnPercent >= QPIPE_MIN_BOND_BURN_PERCENT && input.params.bondBurnPercent <= QPIPE_MAX_BOND_BURN_PERCENT
            && input.params.keeperPercent + input.params.bondBurnPercent <= 100;
    }

    // ------------------------------------------------------- market price
    // Subscribes to QUBIC/USDT from the governance-chosen source, one update a minute. Subscriptions last
    // one epoch (the node drops them at the epoch change; BEGIN_EPOCH clears the id), so anyone renews it
    // by calling this once per epoch. The caller pays the subscription fee; a call with no QU attached is
    // paid from the fee pool when it can cover it. The query is fixed here, so callers can't redirect it.
    struct SubscribePriceFeed_locals
    {
        KeepActionFee_input keepIn;
        KeepActionFee_output keepOut;
        OI::Price::OracleQuery query;
        sint64 fee;
        sint64 subscriptionId;
        bit fromPool;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(SubscribePriceFeed)
    {
        if (state.get().priceSubscriptionId >= 0)
        {
            // already subscribed: nothing to do; the action fee is kept
            locals.keepIn.who = qpi.invocator();
            locals.keepIn.paid = qpi.invocationReward();
            CALL(KeepActionFee, locals.keepIn, locals.keepOut);
            output.subscriptionId = state.get().priceSubscriptionId;
            output.returnCode = QPIPE_ERR_WRONG_STATE;
            return;
        }
        setMemory(locals.query, 0);
        if (state.get().params.priceSource == QPIPE_PRICE_SOURCE_GATE)
        {
            locals.query.oracle = OI::Price::getGateOracleId();
        }
        else if (state.get().params.priceSource == QPIPE_PRICE_SOURCE_GATE_MEXC)
        {
            locals.query.oracle = OI::Price::getGateMexcOracleId();
        }
        else if (state.get().params.priceSource == QPIPE_PRICE_SOURCE_BINANCE_MEXC)
        {
            locals.query.oracle = OI::Price::getBinanceMexcOracleId();
        }
        else
        {
            locals.query.oracle = OI::Price::getMexcOracleId();
        }
        locals.query.currency1 = id(QPIPE_ID_QUBIC, 0, 0, 0);
        locals.query.currency2 = id(QPIPE_ID_USDT, 0, 0, 0);
        locals.query.timestamp = qpi.now();
        locals.fee = OI::Price::getSubscriptionFee(locals.query, QPIPE_PRICE_FEED_PERIOD_MS);
        locals.fromPool = false;
        if (qpi.invocationReward() >= locals.fee)
        {
            if (qpi.invocationReward() > locals.fee)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward() - locals.fee);
            }
        }
        else if (qpi.invocationReward() == 0 && state.get().pendingFees >= locals.fee)
        {
            locals.fromPool = true;
            state.mut().pendingFees = state.get().pendingFees - locals.fee;
        }
        else
        {
            if (qpi.invocationReward() > 0)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
            }
            output.subscriptionId = -1;
            output.returnCode = QPIPE_ERR_FEE;
            return;
        }
        locals.subscriptionId = SUBSCRIBE_ORACLE(OI::Price, locals.query, NotifyPriceFeed, QPIPE_PRICE_FEED_PERIOD_MS, 1);
        if (locals.subscriptionId < 0)
        {
            // the fee is back in this contract's balance either way: return it to whoever paid it
            if (locals.fromPool)
            {
                state.mut().pendingFees = state.get().pendingFees + locals.fee;
            }
            else
            {
                qpi.transfer(qpi.invocator(), locals.fee);
            }
            output.subscriptionId = -1;
            output.returnCode = QPIPE_ERR_ORACLE;
            return;
        }
        state.mut().priceSubscriptionId = locals.subscriptionId;
        output.subscriptionId = locals.subscriptionId;
        output.returnCode = QPIPE_OK;
    }

    // Each subscription update: only a successful, sane reply from the current subscription replaces the
    // stored price; anything else keeps the last good price, which then simply ages out.
    struct NotifyPriceFeed_locals
    {
        PriceFromReply_input conv;
        PriceFromReply_output convOut;
        PricePoint point;
    };

    PRIVATE_PROCEDURE_WITH_LOCALS(NotifyPriceFeed)
    {
        if (input.status != ORACLE_QUERY_STATUS_SUCCESS || (sint64)input.subscriptionId != state.get().priceSubscriptionId)
        {
            return;
        }
        locals.conv.numerator = input.reply.numerator;
        locals.conv.denominator = input.reply.denominator;
        CALL(PriceFromReply, locals.conv, locals.convOut);
        if (!locals.convOut.valid)
        {
            return;
        }
        state.mut().marketPrice = locals.convOut.price;
        state.mut().marketPriceTick = qpi.tick();
        if (state.get().priceHistoryCount == 0 || qpi.tick() >= state.get().lastHistoryTick + QPIPE_PRICE_HISTORY_EVERY_TICKS)
        {
            locals.point.price = locals.convOut.price;
            locals.point.tick = qpi.tick();
            state.mut().priceHistory.set(mod(state.get().priceHistoryCount, QPIPE_PRICE_HISTORY), locals.point);
            state.mut().priceHistoryCount = state.get().priceHistoryCount + 1;
            state.mut().lastHistoryTick = qpi.tick();
        }
    }

    // Same token already whitelisted, or waiting as a live candidate?
    struct IsKnownToken_input
    {
        Token token;
        bit includeCandidates;
    };
    struct IsKnownToken_output
    {
        bit known;
    };
    struct IsKnownToken_locals
    {
        Token other;
        TokenCandidate cand;
        uint64 i;
        uint64 k;
        bit same;
    };

    PRIVATE_FUNCTION_WITH_LOCALS(IsKnownToken)
    {
        output.known = false;
        for (locals.i = 0; !output.known && locals.i < state.get().tokenCount; locals.i++)
        {
            locals.other = state.get().tokens.get(locals.i);
            locals.same = locals.other.rail == input.token.rail && locals.other.chainId == input.token.chainId;
            for (locals.k = 0; locals.same && locals.k < 32; locals.k++)
            {
                locals.same = locals.other.address.get(locals.k) == input.token.address.get(locals.k);
            }
            output.known = locals.same;
        }
        for (locals.i = 0; input.includeCandidates && !output.known && locals.i < QPIPE_MAX_CANDIDATES; locals.i++)
        {
            locals.cand = state.get().candidates.get(locals.i);
            if (locals.cand.used != 0 && (uint64)locals.cand.registeredEpoch + QPIPE_CANDIDATE_KEEP_EPOCHS >= (uint64)qpi.epoch())
            {
                locals.same = locals.cand.token.rail == input.token.rail && locals.cand.token.chainId == input.token.chainId;
                for (locals.k = 0; locals.same && locals.k < 32; locals.k++)
                {
                    locals.same = locals.cand.token.address.get(locals.k) == input.token.address.get(locals.k);
                }
                output.known = locals.same;
            }
        }
    }

    // Anyone can register a token as a candidate. It is validated now and can
    // never be edited, so shareholders vote on exactly this token.
    struct RegisterTokenCandidate_locals
    {
        KeepActionFee_input keepIn;
        KeepActionFee_output keepOut;
        CheckAddress_input addrIn;
        CheckAddress_output addrOut;
        CheckAddress_input routerIn;
        CheckAddress_output routerOut;
        bit routerOk;
        bit sameAsToken;
        IsKnownToken_input knownIn;
        IsKnownToken_output knownOut;
        TokenCandidate cand;
        uint64 i;
        sint64 slot;
        bit chainOk;
        uint8 rc;
        QPIPELogger log;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(RegisterTokenCandidate)
    {
        locals.rc = QPIPE_OK;
        locals.slot = NULL_INDEX;
        if (qpi.invocationReward() < (sint64)state.get().params.candidateFee)
        {
            locals.rc = QPIPE_ERR_FEE;
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.addrIn.word = input.address;
            locals.addrIn.rail = input.rail;
            CALL(CheckAddress, locals.addrIn, locals.addrOut);
            locals.chainOk = false;
            if (input.rail == QPIPE_RAIL_EVM_LOG)
            {
                locals.chainOk = OI::EvmLogRead::isSupportedChain(input.chainId)
                    && input.chainId != QPIPE_TESTNET_SEPOLIA && input.chainId != QPIPE_TESTNET_HOLESKY
                    && input.chainId != QPIPE_TESTNET_HOODI && input.chainId != QPIPE_TESTNET_BASE_SEPOLIA
                    && input.chainId != QPIPE_TESTNET_ARBITRUM_SEPOLIA && input.chainId != QPIPE_TESTNET_OP_SEPOLIA
                    && input.chainId != QPIPE_TESTNET_POLYGON_AMOY && input.chainId != QPIPE_TESTNET_AVALANCHE_FUJI
                    && input.chainId != QPIPE_TESTNET_BSC;
            }
            // proof: a router token names a valid router address that isn't the token itself; an EIP-3009 token names none
            locals.routerOk = false;
            if (input.proof == QPIPE_PROOF_ROUTER)
            {
                locals.routerIn.word = input.router;
                locals.routerIn.rail = input.rail;
                CALL(CheckAddress, locals.routerIn, locals.routerOut);
                locals.sameAsToken = true;
                for (locals.i = 0; locals.i < 32; locals.i++)
                {
                    if (input.router.get(locals.i) != input.address.get(locals.i))
                    {
                        locals.sameAsToken = false;
                    }
                }
                locals.routerOk = locals.routerOut.valid && !locals.sameAsToken;
            }
            else if (input.proof == QPIPE_PROOF_EIP3009)
            {
                locals.routerOk = true;
                for (locals.i = 0; locals.i < 32; locals.i++)
                {
                    if (input.router.get(locals.i) != 0)
                    {
                        locals.routerOk = false;
                    }
                }
            }
            if (!locals.addrOut.valid || !locals.chainOk || input.decimals < 6 || input.decimals > 18 || input.currency >= QPIPE_CURRENCY_COUNT
                || !locals.routerOk)
            {
                locals.rc = QPIPE_ERR_INVALID_INPUT;
            }
        }
        if (locals.rc == QPIPE_OK)
        {
            locals.knownIn.token.address = input.address;
            locals.knownIn.token.router = input.router;
            locals.knownIn.token.proof = input.proof;
            locals.knownIn.token.chainId = input.chainId;
            locals.knownIn.token.decimals = input.decimals;
            locals.knownIn.token.rail = input.rail;
            locals.knownIn.token.currency = input.currency;
            locals.knownIn.token.enabled = 0;
            locals.knownIn.includeCandidates = true;
            CALL(IsKnownToken, locals.knownIn, locals.knownOut);
            if (locals.knownOut.known)
            {
                locals.rc = QPIPE_ERR_TOKEN;
            }
        }
        if (locals.rc == QPIPE_OK)
        {
            for (locals.i = 0; locals.slot == NULL_INDEX && locals.i < QPIPE_MAX_CANDIDATES; locals.i++)
            {
                locals.cand = state.get().candidates.get(locals.i);
                if (locals.cand.used == 0 || (uint64)locals.cand.registeredEpoch + QPIPE_CANDIDATE_KEEP_EPOCHS < (uint64)qpi.epoch())
                {
                    locals.slot = (sint64)locals.i;
                }
            }
            if (locals.slot == NULL_INDEX)
            {
                locals.rc = QPIPE_ERR_CAPACITY;
            }
        }
        if (locals.rc != QPIPE_OK)
        {
            locals.keepIn.who = qpi.invocator();
            locals.keepIn.paid = qpi.invocationReward();
            CALL(KeepActionFee, locals.keepIn, locals.keepOut);
            output.returnCode = locals.rc;
            return;
        }
        state.mut().nextCandidateId = state.get().nextCandidateId + 1;
        locals.cand.token = locals.knownIn.token;
        locals.cand.registrant = qpi.invocator();
        locals.cand.candidateId = state.get().nextCandidateId;
        locals.cand.registeredEpoch = qpi.epoch();
        locals.cand.used = 1;
        state.mut().candidates.set((uint64)locals.slot, locals.cand);
        qpi.burn((sint64)state.get().params.candidateFee);
        if (qpi.invocationReward() > (sint64)state.get().params.candidateFee)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward() - (sint64)state.get().params.candidateFee);
        }
        output.candidateId = locals.cand.candidateId;
        output.returnCode = QPIPE_OK;
        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QPIPE_LOG_CANDIDATE_REGISTERED;
        locals.log.refId = locals.cand.candidateId;
        locals.log.actor = qpi.invocator();
        locals.log.amount = (sint64)input.chainId;
        LOG_INFO(locals.log);
    }

    // Apply one accepted shareholder proposal. Anything outside the bounds is ignored.
    struct ApplyGovernanceChange_input
    {
        uint64 variable;
        sint64 value;
    };
    struct ApplyGovernanceChange_output
    {
        bit applied;
    };
    struct ApplyGovernanceChange_locals
    {
        CheckParams_input check;
        CheckParams_output checkOut;
        IsKnownToken_input knownIn;
        IsKnownToken_output knownOut;
        TokenCandidate cand;
        Token token;
        uint64 v;
        uint64 i;
        sint64 slot;
        bit isParam;
        QPIPELogger log;
    };

    PRIVATE_PROCEDURE_WITH_LOCALS(ApplyGovernanceChange)
    {
        output.applied = false;
        if (input.value < 0)
        {
            return;
        }
        locals.v = (uint64)input.value;
        locals.check.params = state.get().params;
        locals.isParam = true;
        switch (input.variable)
        {
        case QPIPE_GOV_TAKER_FEE_BPS:
            locals.check.params.takerFeeBps = locals.v;
            break;
        case QPIPE_GOV_BOND_BPS:
            locals.check.params.bondBps = locals.v;
            break;
        case QPIPE_GOV_MIN_BOND:
            locals.check.params.minBond = locals.v;
            break;
        case QPIPE_GOV_BURN_PERCENT:
            locals.check.params.burnPercent = locals.v;
            break;
        case QPIPE_GOV_KEEPER_PERCENT:
            locals.check.params.keeperPercent = locals.v;
            break;
        case QPIPE_GOV_MAX_TRADE_QU:
            locals.check.params.maxTradeQu = locals.v;
            break;
        case QPIPE_GOV_MAX_OFFER_QU:
            locals.check.params.maxOfferQu = locals.v;
            break;
        case QPIPE_GOV_GRACE_TICKS:
            locals.check.params.graceTicks = locals.v;
            break;
        case QPIPE_GOV_MAX_BUYER_FAILURES:
            locals.check.params.maxBuyerFailures = locals.v;
            break;
        case QPIPE_GOV_MIN_WINDOW_TICKS:
            locals.check.params.minWindowTicks = locals.v;
            break;
        case QPIPE_GOV_MAX_WINDOW_TICKS:
            locals.check.params.maxWindowTicks = locals.v;
            break;
        case QPIPE_GOV_CANDIDATE_FEE:
            locals.check.params.candidateFee = locals.v;
            break;
        case QPIPE_GOV_MAX_PRICE_AGE_TICKS:
            locals.check.params.maxPriceAgeTicks = locals.v;
            break;
        case QPIPE_GOV_PRICE_SOURCE:
            locals.check.params.priceSource = locals.v;
            break;
        case QPIPE_GOV_ACTION_FEE:
            locals.check.params.actionFee = locals.v;
            break;
        case QPIPE_GOV_RESERVE_TARGET:
            locals.check.params.reserveTarget = locals.v;
            break;
        case QPIPE_GOV_BOND_BURN_PERCENT:
            locals.check.params.bondBurnPercent = locals.v;
            break;
        default:
            locals.isParam = false;
            break;
        }

        if (locals.isParam)
        {
            CALL(CheckParams, locals.check, locals.checkOut);
            if (locals.checkOut.valid)
            {
                state.mut().params = locals.check.params;
                output.applied = true;
            }
        }
        else if (input.variable == QPIPE_GOV_PROPOSAL_FEE)
        {
            if (input.value <= QPIPE_MAX_PROPOSAL_FEE)
            {
                state.mut().proposalFee = input.value;
                output.applied = true;
            }
        }
        else if (input.variable == QPIPE_GOV_ENABLE_TOKEN || input.variable == QPIPE_GOV_DISABLE_TOKEN)
        {
            // disabling blocks new trades only; open reservations still settle against the stored token
            if (locals.v < state.get().tokenCount)
            {
                locals.token = state.get().tokens.get(locals.v);
                locals.token.enabled = (input.variable == QPIPE_GOV_ENABLE_TOKEN) ? 1 : 0;
                state.mut().tokens.set(locals.v, locals.token);
                output.applied = true;
            }
        }
        else if (input.variable == QPIPE_GOV_ACTIVATE_CANDIDATE)
        {
            locals.slot = NULL_INDEX;
            for (locals.i = 0; locals.slot == NULL_INDEX && locals.i < QPIPE_MAX_CANDIDATES; locals.i++)
            {
                locals.cand = state.get().candidates.get(locals.i);
                if (locals.cand.used != 0 && locals.cand.candidateId == locals.v
                    && (uint64)locals.cand.registeredEpoch + QPIPE_CANDIDATE_KEEP_EPOCHS >= (uint64)qpi.epoch())
                {
                    locals.slot = (sint64)locals.i;
                }
            }
            if (locals.slot != NULL_INDEX && state.get().tokenCount < QPIPE_MAX_TOKENS)
            {
                locals.knownIn.token = locals.cand.token;
                locals.knownIn.includeCandidates = false;
                CALL(IsKnownToken, locals.knownIn, locals.knownOut);
                if (!locals.knownOut.known)
                {
                    locals.token = locals.cand.token;
                    locals.token.enabled = 1;
                    state.mut().tokens.set(state.get().tokenCount, locals.token);
                    state.mut().tokenCount = state.get().tokenCount + 1;
                    output.applied = true;
                }
                locals.cand.used = 0;
                state.mut().candidates.set((uint64)locals.slot, locals.cand);
            }
        }

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = output.applied ? QPIPE_LOG_GOVERNANCE_APPLIED : QPIPE_LOG_GOVERNANCE_REJECTED;
        locals.log.refId = input.variable;
        locals.log.actor = NULL_ID;
        locals.log.amount = input.value;
        LOG_INFO(locals.log);
    }

    // END_EPOCH: apply every yes/no variable proposal of this epoch that was accepted.
    struct FinalizeGovernance_input
    {
    };
    struct FinalizeGovernance_output
    {
    };
    struct FinalizeGovernance_locals
    {
        ProposalDataT proposal;
        ProposalSummarizedVotingDataV1 results;
        ApplyGovernanceChange_input change;
        ApplyGovernanceChange_output changeOut;
        sint32 idx;
    };

    PRIVATE_PROCEDURE_WITH_LOCALS(FinalizeGovernance)
    {
        locals.idx = qpi(state.get().proposals).nextProposalIndex(-1, qpi.epoch());
        while (locals.idx >= 0)
        {
            if (qpi(state.get().proposals).getProposal(locals.idx, locals.proposal)
                && locals.proposal.type == ProposalTypes::VariableYesNo
                && qpi(state.get().proposals).getVotingSummary(locals.idx, locals.results)
                && locals.results.getAcceptedOption() == 1)
            {
                locals.change.variable = locals.proposal.data.variableOptions.variable;
                locals.change.value = locals.proposal.data.variableOptions.value;
                CALL(ApplyGovernanceChange, locals.change, locals.changeOut);
            }
            locals.idx = qpi(state.get().proposals).nextProposalIndex(locals.idx, qpi.epoch());
        }
    }

    // Standard shareholder proposal interface (compatible with qubic-cli):
    // VariableYesNo proposals, variable < QPIPE_GOV_VARIABLE_COUNT, value >= 0, fee burned.
public:
    IMPLEMENT_DEFAULT_SHAREHOLDER_PROPOSAL_VOTING(QPIPE_GOV_VARIABLE_COUNT, state.get().proposalFee)

protected:

    // Launch whitelist entry, written as three big-endian words (no string literals in contracts).
    struct AddLaunchToken_input
    {
        uint64 hi;                  // address bytes 0..3
        uint64 mid;                 // address bytes 4..11
        uint64 lo;                  // address bytes 12..19
        uint64 chainId;
        uint8 decimals;
        uint8 currency;
    };
    struct AddLaunchToken_output
    {
    };
    struct AddLaunchToken_locals
    {
        Token token;
        uint64 i;
    };

    PRIVATE_PROCEDURE_WITH_LOCALS(AddLaunchToken)
    {
        if (state.get().tokenCount >= QPIPE_MAX_TOKENS)
        {
            return;
        }
        for (locals.i = 0; locals.i < 12; locals.i++)
        {
            locals.token.address.set(locals.i, 0);
        }
        for (locals.i = 0; locals.i < 4; locals.i++)
        {
            locals.token.address.set(12 + locals.i, (uint8)(input.hi >> (8 * (3 - locals.i))));
        }
        for (locals.i = 0; locals.i < 8; locals.i++)
        {
            locals.token.address.set(16 + locals.i, (uint8)(input.mid >> (8 * (7 - locals.i))));
            locals.token.address.set(24 + locals.i, (uint8)(input.lo >> (8 * (7 - locals.i))));
        }
        locals.token.chainId = input.chainId;
        locals.token.decimals = input.decimals;
        locals.token.currency = input.currency;
        locals.token.enabled = 1;
        locals.token.rail = QPIPE_RAIL_EVM_LOG;
        locals.token.proof = QPIPE_PROOF_EIP3009;     // launch tokens are Circle's EIP-3009 tokens
        for (locals.i = 0; locals.i < 32; locals.i++)
        {
            locals.token.router.set(locals.i, 0);
        }
        state.mut().tokens.set(state.get().tokenCount, locals.token);
        state.mut().tokenCount = state.get().tokenCount + 1;
    }

    // ----------------------------------------------------------- functions

    PUBLIC_FUNCTION(GetOffer)
    {
        output.found = state.get().offers.get(input.offerId, output.offer);
    }

    PUBLIC_FUNCTION(GetBuyRequest)
    {
        output.found = state.get().requests.get(input.requestId, output.request);
    }

    PUBLIC_FUNCTION(GetReservation)
    {
        output.currentTick = qpi.tick();
        output.found = state.get().reservations.get(input.reservationId, output.reservation);
        if (output.found)
        {
            output.token = state.get().tokens.get(output.reservation.tokenIndex);
            output.expirable = output.reservation.status == QPIPE_RES_RESERVED
                && (output.reservation.buyerFailures >= state.get().params.maxBuyerFailures
                    || (output.reservation.proofInTime == 0 && qpi.tick() > output.reservation.deadlineTick)
                    || (output.reservation.proofInTime != 0 && qpi.tick() > output.reservation.graceDeadlineTick));
        }
    }

    PUBLIC_FUNCTION(GetTokens)
    {
        output.tokens = state.get().tokens;
        output.tokenCount = state.get().tokenCount;
    }

    PUBLIC_FUNCTION(GetInfo)
    {
        output.params = state.get().params;
        output.proposalFee = state.get().proposalFee;
        output.nextCandidateId = state.get().nextCandidateId;
        output.offerCount = state.get().offers.population();
        output.requestCount = state.get().requests.population();
        output.reservationCount = state.get().reservations.population();
        output.usedPaymentCount = state.get().usedPayments.population();
        output.totalTrades = state.get().totalTrades;
        output.totalVolumeQu = state.get().totalVolumeQu;
        output.pendingFees = state.get().pendingFees;
        output.totalFees = state.get().totalFees;
        output.totalBurned = state.get().totalBurned;
        output.totalDividends = state.get().totalDividends;
        output.feeReserve = qpi.queryFeeReserve(SELF_INDEX);
        output.totalActionFees = state.get().totalActionFees;
        output.totalFrontendFees = state.get().totalFrontendFees;
        output.totalBondsBurned = state.get().totalBondsBurned;
        output.totalEvicted = state.get().totalEvicted;
    }

    // Retry passing on an asset QSwap bought for a buyer (only if the first attempt failed). Anyone can
    // call it and pays QSwap's transfer fee; unspent QU is returned to the caller.
    struct RetryPipeDelivery_locals
    {
        KeepActionFee_input keepIn;
        KeepActionFee_output keepOut;
        QSWAP::TransferShareOwnershipAndPossession_input moveIn;
        QSWAP::TransferShareOwnershipAndPossession_output moveOut;
        SelfBalance_input balIn;
        SelfBalance_output balOut;
        StrandedAsset stranded;
        sint64 before;
        sint64 spent;
        QPIPELogger log;
    };

    PUBLIC_PROCEDURE_WITH_LOCALS(RetryPipeDelivery)
    {
        output.delivered = 0;
        if (!state.get().stranded.get(input.strandedId, locals.stranded))
        {
            locals.keepIn.who = qpi.invocator();
            locals.keepIn.paid = qpi.invocationReward();
            CALL(KeepActionFee, locals.keepIn, locals.keepOut);
            output.returnCode = QPIPE_ERR_NOT_FOUND;
            return;
        }
        locals.moveIn.assetIssuer = locals.stranded.assetIssuer;
        locals.moveIn.assetName = locals.stranded.assetName;
        locals.moveIn.newOwnerAndPossessor = locals.stranded.owner;
        locals.moveIn.amount = locals.stranded.amount;
        CALL(SelfBalance, locals.balIn, locals.balOut);
        locals.before = locals.balOut.balance;
        state.mut().pipeInProgress = 1;
        INVOKE_OTHER_CONTRACT_PROCEDURE_E(QSWAP, TransferShareOwnershipAndPossession, locals.moveIn, locals.moveOut,
            qpi.invocationReward(), moveError);
        state.mut().pipeInProgress = 0;
        CALL(SelfBalance, locals.balIn, locals.balOut);
        locals.spent = locals.before - locals.balOut.balance;
        if (locals.spent < 0)
        {
            locals.spent = 0;
        }
        if (qpi.invocationReward() > locals.spent)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward() - locals.spent);
        }
        if (moveError != NoCallError || locals.moveOut.transferredAmount != locals.stranded.amount)
        {
            output.returnCode = QPIPE_ERR_SWAP;
            return;
        }
        state.mut().stranded.removeByKey(input.strandedId);
        state.mut().stranded.cleanupIfNeeded();
        state.mut().totalPiped = state.get().totalPiped + 1;
        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QPIPE_LOG_PIPED;
        locals.log.refId = input.strandedId;
        locals.log.actor = locals.stranded.owner;
        locals.log.amount = locals.stranded.amount;
        LOG_INFO(locals.log);
        output.delivered = locals.stranded.amount;
        output.returnCode = QPIPE_OK;
    }

    struct FindReservation_locals
    {
        PairKeyData pairData;
    };

    PUBLIC_FUNCTION_WITH_LOCALS(FindReservation)
    {
        locals.pairData.sellerAddr = input.sellerAddr;
        locals.pairData.buyerAddr = input.buyerAddr;
        output.found = state.get().activePairs.get(qpi.K12(locals.pairData), output.reservationId);
    }

    PUBLIC_FUNCTION(GetPriceHistory)
    {
        output.points = state.get().priceHistory;
        output.count = state.get().priceHistoryCount;
    }

    PUBLIC_FUNCTION(GetRecentTrades)
    {
        output.trades = state.get().tradeHistory;
        output.count = state.get().tradeHistoryCount;
    }

    PUBLIC_FUNCTION(GetStrandedAsset)
    {
        output.found = state.get().stranded.get(input.strandedId, output.asset);
    }

    PUBLIC_FUNCTION(GetMarketPrice)
    {
        output.price = state.get().marketPrice;
        output.updatedTick = state.get().marketPriceTick;
        output.currentTick = qpi.tick();
        output.subscriptionId = state.get().priceSubscriptionId;
        output.priceSource = state.get().params.priceSource;
        output.fresh = state.get().marketPrice > 0
            && (uint64)qpi.tick() <= (uint64)state.get().marketPriceTick + state.get().params.maxPriceAgeTicks;
    }

    PUBLIC_FUNCTION(GetTokenCandidates)
    {
        output.candidates = state.get().candidates;
        output.currentEpoch = qpi.epoch();
    }

    struct IsPaymentUsed_locals
    {
        PaymentKeyData keyData;
    };

    PUBLIC_FUNCTION_WITH_LOCALS(IsPaymentUsed)
    {
        locals.keyData.paymentRef = input.paymentRef;
        locals.keyData.rail = input.rail;
        locals.keyData.chainId = input.chainId;
        locals.keyData.paymentIndex = input.paymentIndex;
        output.used = state.get().usedPayments.contains(qpi.K12(locals.keyData));
    }

    struct ListOffers_locals
    {
        sint64 idx;
    };

    PUBLIC_FUNCTION_WITH_LOCALS(ListOffers)
    {
        output.count = 0;
        locals.idx = state.get().offers.nextElementIndex(input.startIndex);
        while (locals.idx != NULL_INDEX && output.count < QPIPE_LIST_PAGE)
        {
            output.offers.set(output.count, state.get().offers.value(locals.idx));
            output.offerIds.set(output.count, state.get().offers.key(locals.idx));
            output.count = output.count + 1;
            output.nextIndex = locals.idx;
            locals.idx = state.get().offers.nextElementIndex(locals.idx);
        }
        if (locals.idx == NULL_INDEX)
        {
            output.nextIndex = NULL_INDEX;
        }
    }

    struct ListBuyRequests_locals
    {
        sint64 idx;
    };

    PUBLIC_FUNCTION_WITH_LOCALS(ListBuyRequests)
    {
        output.count = 0;
        locals.idx = state.get().requests.nextElementIndex(input.startIndex);
        while (locals.idx != NULL_INDEX && output.count < QPIPE_LIST_PAGE)
        {
            output.requests.set(output.count, state.get().requests.value(locals.idx));
            output.requestIds.set(output.count, state.get().requests.key(locals.idx));
            output.count = output.count + 1;
            output.nextIndex = locals.idx;
            locals.idx = state.get().requests.nextElementIndex(locals.idx);
        }
        if (locals.idx == NULL_INDEX)
        {
            output.nextIndex = NULL_INDEX;
        }
    }

    // ------------------------------------------------------- registration

    REGISTER_USER_FUNCTIONS_AND_PROCEDURES()
    {
        REGISTER_USER_FUNCTION(GetOffer, 1);
        REGISTER_USER_FUNCTION(GetBuyRequest, 2);
        REGISTER_USER_FUNCTION(GetReservation, 3);
        REGISTER_USER_FUNCTION(GetTokens, 4);
        REGISTER_USER_FUNCTION(GetInfo, 5);
        REGISTER_USER_FUNCTION(IsPaymentUsed, 6);
        REGISTER_USER_FUNCTION(ListOffers, 7);
        REGISTER_USER_FUNCTION(ListBuyRequests, 8);
        REGISTER_USER_FUNCTION(GetTokenCandidates, 9);
        REGISTER_USER_FUNCTION(GetMarketPrice, 10);
        REGISTER_USER_FUNCTION(GetStrandedAsset, 11);
        REGISTER_USER_FUNCTION(FindReservation, 12);
        REGISTER_USER_FUNCTION(GetPriceHistory, 13);
        REGISTER_USER_FUNCTION(GetRecentTrades, 14);

        REGISTER_USER_PROCEDURE(CreateOffer, 1);
        REGISTER_USER_PROCEDURE(CancelOffer, 2);
        REGISTER_USER_PROCEDURE(Reserve, 3);
        REGISTER_USER_PROCEDURE(CreateBuyRequest, 4);
        REGISTER_USER_PROCEDURE(CancelBuyRequest, 5);
        REGISTER_USER_PROCEDURE(FillBuyRequest, 6);
        REGISTER_USER_PROCEDURE(SubmitPayment, 7);
        REGISTER_USER_PROCEDURE(ExpireReservation, 8);
        REGISTER_USER_PROCEDURE(RegisterTokenCandidate, 9);
        REGISTER_USER_PROCEDURE(SubscribePriceFeed, 10);
        REGISTER_USER_PROCEDURE(RetryPipeDelivery, 11);
        REGISTER_USER_PROCEDURE(ConfirmPayment, 12);

        // oracle callback: registered as a notification only, never callable by users
        REGISTER_USER_PROCEDURE_NOTIFICATION(NotifyEvmLog);
        REGISTER_USER_PROCEDURE_NOTIFICATION(NotifyPriceFeed);

        // standard shareholder proposal interface (procedures 65534/65535, functions 65531..65535)
        REGISTER_SHAREHOLDER_PROPOSAL_VOTING();
    }

    struct INITIALIZE_locals
    {
        AddLaunchToken_input launch;
        AddLaunchToken_output launchOut;
    };

    INITIALIZE_WITH_LOCALS()
    {
        state.mut().params.takerFeeBps = 30;
        state.mut().params.bondBps = 100;
        state.mut().params.minBond = 100000;
        state.mut().params.burnPercent = 20;
        state.mut().params.keeperPercent = 10;
        state.mut().params.maxTradeQu = 100000000000ULL;      // launch cap: 100B QU per trade
        state.mut().params.maxOfferQu = 1000000000000ULL;     // launch cap: 1T QU per offer or request
        state.mut().params.graceTicks = 3600;
        state.mut().params.maxBuyerFailures = 5;
        state.mut().params.minWindowTicks = 600;
        state.mut().params.maxWindowTicks = 7200;
        state.mut().params.candidateFee = QPIPE_DEFAULT_CANDIDATE_FEE;
        state.mut().params.maxPriceAgeTicks = 1200;
        state.mut().params.priceSource = QPIPE_PRICE_SOURCE_MEXC;
        state.mut().params.actionFee = QPIPE_DEFAULT_ACTION_FEE;
        state.mut().params.reserveTarget = QPIPE_DEFAULT_RESERVE_TARGET;
        state.mut().params.bondBurnPercent = QPIPE_DEFAULT_BOND_BURN_PERCENT;
        state.mut().proposalFee = QPIPE_DEFAULT_PROPOSAL_FEE;
        state.mut().priceSubscriptionId = -1;

        // Launch whitelist (EVM rail): native USDC and EURC from Circle's developer docs. Every token must support
        // EIP-3009 transferWithAuthorization, because proofs require its AuthorizationUsed log; Tether's
        // USDT/USDT0 don't, so they are left out. Later tokens are added only by shareholder vote.
        // 0: USDC Ethereum 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48
        locals.launch.hi = 0xa0b86991ULL; locals.launch.mid = 0xc6218b36c1d19d4aULL; locals.launch.lo = 0x2e9eb0ce3606eb48ULL;
        locals.launch.chainId = 1; locals.launch.decimals = 6; locals.launch.currency = QPIPE_CURRENCY_USD;
        CALL(AddLaunchToken, locals.launch, locals.launchOut);
        // 1: USDC Arbitrum 0xaf88d065e77c8cC2239327C5EDb3A432268e5831
        locals.launch.hi = 0xaf88d065ULL; locals.launch.mid = 0xe77c8cc2239327c5ULL; locals.launch.lo = 0xedb3a432268e5831ULL;
        locals.launch.chainId = 42161; locals.launch.decimals = 6; locals.launch.currency = QPIPE_CURRENCY_USD;
        CALL(AddLaunchToken, locals.launch, locals.launchOut);
        // 2: USDC Base 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 (real oracle test 197605196111544320)
        locals.launch.hi = 0x833589fcULL; locals.launch.mid = 0xd6edb6e08f4c7c32ULL; locals.launch.lo = 0xd4f71b54bda02913ULL;
        locals.launch.chainId = 8453; locals.launch.decimals = 6; locals.launch.currency = QPIPE_CURRENCY_USD;
        CALL(AddLaunchToken, locals.launch, locals.launchOut);
        // 3: USDC Polygon 0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359
        locals.launch.hi = 0x3c499c54ULL; locals.launch.mid = 0x2cef5e3811e1192cULL; locals.launch.lo = 0xe70d8cc03d5c3359ULL;
        locals.launch.chainId = 137; locals.launch.decimals = 6; locals.launch.currency = QPIPE_CURRENCY_USD;
        CALL(AddLaunchToken, locals.launch, locals.launchOut);
        // 4: USDC Optimism 0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85
        locals.launch.hi = 0x0b2c639cULL; locals.launch.mid = 0x533813f4aa9d7837ULL; locals.launch.lo = 0xcaf62653d097ff85ULL;
        locals.launch.chainId = 10; locals.launch.decimals = 6; locals.launch.currency = QPIPE_CURRENCY_USD;
        CALL(AddLaunchToken, locals.launch, locals.launchOut);
        // 5: USDC Avalanche 0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E
        locals.launch.hi = 0xb97ef9efULL; locals.launch.mid = 0x8734c71904d8002fULL; locals.launch.lo = 0x8b6bc66dd9c48a6eULL;
        locals.launch.chainId = 43114; locals.launch.decimals = 6; locals.launch.currency = QPIPE_CURRENCY_USD;
        CALL(AddLaunchToken, locals.launch, locals.launchOut);
        // 6: EURC Ethereum 0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c
        locals.launch.hi = 0x1abaea1fULL; locals.launch.mid = 0x7c830bd89acc67ecULL; locals.launch.lo = 0x4af516284b1bc33cULL;
        locals.launch.chainId = 1; locals.launch.decimals = 6; locals.launch.currency = QPIPE_CURRENCY_EUR;
        CALL(AddLaunchToken, locals.launch, locals.launchOut);
        // 7: EURC Base 0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42
        locals.launch.hi = 0x60a3e35cULL; locals.launch.mid = 0xc302bfa44cb288bcULL; locals.launch.lo = 0x5a4f316fdb1adb42ULL;
        locals.launch.chainId = 8453; locals.launch.decimals = 6; locals.launch.currency = QPIPE_CURRENCY_EUR;
        CALL(AddLaunchToken, locals.launch, locals.launchOut);
        // 8: EURC Avalanche 0xC891EB4cbdEFf6e073e859e987815Ed1505c2ACD
        locals.launch.hi = 0xc891eb4cULL; locals.launch.mid = 0xbdeff6e073e859e9ULL; locals.launch.lo = 0x87815ed1505c2acdULL;
        locals.launch.chainId = 43114; locals.launch.decimals = 6; locals.launch.currency = QPIPE_CURRENCY_EUR;
        CALL(AddLaunchToken, locals.launch, locals.launchOut);
    }

    // QU that arrives outside a QPipe procedure. A plain transfer from a wallet is almost always a
    // mistake (someone expecting the contract to do something), so it goes straight back to the
    // sender. QU from other contracts (transfers, donations, dividends, refunds) is not bounced, to
    // avoid ping-pong between contracts; it joins the fee pool for shareholders instead of being
    // stranded. Procedure calls are accounted inside each procedure and are ignored here, and so is QU
    // QSwap returns during a pipe (it goes to the buyer or the caller).
    POST_INCOMING_TRANSFER()
    {
        if (input.amount <= 0)
        {
            return;
        }
        if (input.type == TransferType::standardTransaction)
        {
            qpi.transfer(input.sourceId, input.amount);
        }
        else if (input.type == TransferType::qpiTransfer && state.get().pipeInProgress
            && input.sourceId == id(QSWAP_CONTRACT_INDEX, 0, 0, 0))
        {
            // QSwap returning unspent pipe QU: DeliverToBuyer/RetryPipeDelivery pass it on
        }
        else if (input.type == TransferType::qpiTransfer
            || input.type == TransferType::revenueDonation
            || input.type == TransferType::qpiDistributeDividends
            || input.type == TransferType::ipoBidRefund)
        {
            state.mut().pendingFees += input.amount;
        }
    }

    // Oracle subscriptions don't survive the epoch change, so forget this epoch's id; anyone can then
    // call SubscribePriceFeed again. The last price stays stored but ages out like any other.
    BEGIN_EPOCH()
    {
        state.mut().priceSubscriptionId = -1;
    }

    struct END_EPOCH_locals
    {
        FinalizeGovernance_input govIn;
        FinalizeGovernance_output govOut;
        sint64 burnAmount;
        sint64 perShare;
        sint64 idx;
        sint64 reserve;
        sint64 shortfall;
    };

    END_EPOCH_WITH_LOCALS()
    {
        // fees: part burned into the execution fee reserve, the rest paid to shareholders
        if (state.get().pendingFees > 0)
        {
            locals.burnAmount = (sint64)div((uint64)state.get().pendingFees * state.get().params.burnPercent, 100ULL);
            // below the reserve target, burn whatever is needed to reach it (up to all pending fees) first
            locals.reserve = qpi.queryFeeReserve(SELF_INDEX);
            if (locals.reserve < (sint64)state.get().params.reserveTarget)
            {
                locals.shortfall = (sint64)state.get().params.reserveTarget - locals.reserve;
                if (locals.shortfall > state.get().pendingFees)
                {
                    locals.shortfall = state.get().pendingFees;
                }
                if (locals.shortfall > locals.burnAmount)
                {
                    locals.burnAmount = locals.shortfall;
                }
            }
            if (locals.burnAmount > 0 && qpi.burn(locals.burnAmount) >= 0)
            {
                state.mut().pendingFees -= locals.burnAmount;
                state.mut().totalBurned += locals.burnAmount;
            }
            locals.perShare = (sint64)div((uint64)state.get().pendingFees, (uint64)NUMBER_OF_COMPUTORS);
            if (locals.perShare > 0 && qpi.distributeDividends(locals.perShare))
            {
                state.mut().pendingFees -= locals.perShare * (sint64)NUMBER_OF_COMPUTORS;
                state.mut().totalDividends += locals.perShare * (sint64)NUMBER_OF_COMPUTORS;
            }
        }

        // prune old used-payment records once the set is half full
        if (state.get().usedPayments.population() > div(QPIPE_MAX_USED_PAYMENTS, 2ULL))
        {
            locals.idx = state.get().usedPayments.nextElementIndex(NULL_INDEX);
            while (locals.idx != NULL_INDEX)
            {
                if ((uint64)state.get().usedPayments.value(locals.idx) + QPIPE_USED_PAYMENT_KEEP_EPOCHS < (uint64)qpi.epoch())
                {
                    state.mut().usedPayments.removeByIndex(locals.idx);
                }
                locals.idx = state.get().usedPayments.nextElementIndex(locals.idx);
            }
            state.mut().usedPayments.cleanupIfNeeded();
        }

        // shareholder decisions of this epoch take effect for the next one
        CALL(FinalizeGovernance, locals.govIn, locals.govOut);
    }
};

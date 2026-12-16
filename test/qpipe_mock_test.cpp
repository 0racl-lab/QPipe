// Native tests for QPIPE.h against mock_qpi.h (oracle simulated).
#include <gtest/gtest.h>
#include "mock_qpi.h"
#include "../QPipe.h"

typedef Array<uint8, 32> Word;
typedef Array<uint8, 64> Ref;
static Ref ref64(const Word& w) { Ref r; r.setAll(0); for (int i = 0; i < 32; i++) r.set(i, w.get(i)); return r; }

static const id ADMIN = ID(_Q, _P, _T, _W, _O, _P, _A, _D, _M, _I, _N, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A, _A);
static const id SELLER = id(11, 1, 1, 1), BUYER = id(22, 2, 2, 2), ATTACKER = id(33, 3, 3, 3), KEEPER = id(44, 4, 4, 4), SELLER2 = id(55, 5, 5, 5);

static Word evm(uint8 tagByte)
{
    Word w; w.setAll(0);
    for (int i = 12; i < 32; i++) w.set(i, (uint8)(tagByte + i));
    return w;
}
static Word hash32(uint64 n) { Word w; w.setAll(0); for (int i = 0; i < 8; i++) w.set(31 - i, (uint8)(n >> (8 * i))); w.set(0, 0xAB); return w; }
static sint64 bal(const id& u) { return chain().balances[u]; }

static const Word USDT_ARB = evm(0x10), USDT_BSC = evm(0x20);
static const Word SELLER_EVM = evm(0x40), BUYER_EVM = evm(0x50), ATTACKER_EVM = evm(0x60), SELLER2_EVM = evm(0x70);

static OI::EvmLogRead::OracleReply authLog(const Word& token, const Word& authorizer, const Array<uint8, 32>& nonce);
static OI::EvmLogRead::OracleReply transferLog(const Word& token, const Word& from, const Word& to, uint64 micro, uint8 decimals);
static OI::EvmLogRead::OracleReply paidLog(const Word& router, const Array<uint8, 32>& orderRef, const Word& payer, const Word& token,
                                           const Word& seller, uint64 micro, uint8 decimals);
static const Word ROUTER_EVM = evm(0x91), USDT_ROUTED = evm(0x92);

struct H
{
    QPIPE::StateData* s;
    ContractState<QPIPE::StateData> cs;
    // launch = keep the real launch whitelist from INITIALIZE; otherwise start with no tokens
    explicit H(bool launch = false)
    {
        chain() = MockChain();
        s = (QPIPE::StateData*)calloc(1, sizeof(QPIPE::StateData));
        cs.s = s;
        QpiCtx q{NULL_ID, 0};
        auto* il = (QPIPE::INITIALIZE_locals*)calloc(1, sizeof(QPIPE::INITIALIZE_locals));
        QPIPE::initialize(q, cs, *il); free(il);
        if (!launch) { memset((void*)&s->tokens, 0, sizeof(s->tokens)); s->tokenCount = 0; }
    }
    ~H() { free(s); }

#define P(NAME) \
    QPIPE::NAME##_output NAME(const QPIPE::NAME##_input& in, const id& user, sint64 amount = 0) \
    { \
        QPIPE::NAME##_output out; memset(&out, 0xee, sizeof(out)); \
        chain().balances[user] -= amount; chain().balances[MOCK_CONTRACT_ID] += amount; \
        QpiCtx q{user, amount}; auto* l = (QPIPE::NAME##_locals*)calloc(1, sizeof(QPIPE::NAME##_locals)); QPIPE::NAME(q, cs, in, out, *l); free(l); return out; \
    }
#define F(NAME) \
    QPIPE::NAME##_output NAME(const QPIPE::NAME##_input& in) \
    { \
        QPIPE::NAME##_output out; memset(&out, 0, sizeof(out)); \
        QpiCtx q{NULL_ID, 0}; auto inCopy = in; auto* l = (QPIPE::NAME##_locals*)calloc(1, sizeof(QPIPE::NAME##_locals)); QPIPE::NAME(q, cs, inCopy, out, *l); free(l); return out; \
    }
    P(CreateOffer) P(CancelOffer) P(Reserve) P(CreateBuyRequest) P(CancelBuyRequest) P(FillBuyRequest)
    P(SubmitPayment) P(ExpireReservation) P(RegisterTokenCandidate) P(SetShareholderProposal) P(SetShareholderVotes) P(ConfirmPayment)
    P(SubscribePriceFeed) F(GetMarketPrice) P(RetryPipeDelivery) F(GetStrandedAsset) F(FindReservation) F(GetPriceHistory) F(GetRecentTrades)
    F(GetOffer) F(GetBuyRequest) F(GetReservation) F(GetTokens) F(GetInfo) F(IsPaymentUsed) F(ListOffers) F(ListBuyRequests)
    F(GetTokenCandidates) F(GetShareholderVotingResults) F(GetShareholderProposal)

    // a token inserted directly, standing in for one activated by shareholder vote
    uint8 forceToken(const Word& addr, uint64 chainId, uint8 decimals, uint8 rail = QPIPE_RAIL_EVM_LOG)
    {
        QPIPE::Token t; memset(&t, 0, sizeof(t)); t.address = addr; t.chainId = chainId; t.decimals = decimals; t.enabled = 1; t.rail = rail;
        uint8 idx = (uint8)s->tokenCount; s->tokens.set(s->tokenCount, t); s->tokenCount++; return idx;
    }
    // a router-proof token (QPipeRouter payments), inserted directly like forceToken
    uint8 forceRouterToken(const Word& addr, const Word& router, uint64 chainId, uint8 decimals, uint8 currency = QPIPE_CURRENCY_USD)
    {
        uint8 idx = forceToken(addr, chainId, decimals);
        QPIPE::Token t = s->tokens.get(idx); t.router = router; t.proof = QPIPE_PROOF_ROUTER; t.currency = currency; s->tokens.set(idx, t);
        return idx;
    }
    void setTokenEnabled(uint8 idx, bool on) { QPIPE::Token t = s->tokens.get(idx); t.enabled = on ? 1 : 0; s->tokens.set(idx, t); }

    // ---- governance helpers: propose "set variable to value", vote yes/no with given shareholders
    uint16 propose(const id& who, uint64 variable, sint64 value, sint64 fee = QPIPE_DEFAULT_PROPOSAL_FEE)
    {
        QPIPE::SetShareholderProposal_input in; memset(&in, 0, sizeof(in));
        in.epoch = chain().epoch; in.type = ProposalTypes::VariableYesNo;
        in.data.variableOptions.variable = variable; in.data.variableOptions.value = value;
        return SetShareholderProposal(in, who, fee);
    }
    bool vote(const id& who, uint16 idx, sint64 option)
    {
        QPIPE::GetShareholderProposal_input gi{}; gi.proposalIndex = idx; auto pr = GetShareholderProposal(gi);
        ProposalMultiVoteDataV1 v; memset(&v, 0, sizeof(v));
        v.proposalIndex = idx; v.proposalType = pr.proposal.type; v.proposalTick = pr.proposal.tick; v.voteValues.set(0, option);
        return SetShareholderVotes(v, who);
    }

    // Deliver a reply. When it answers a reservation's Transfer query and the AuthorizationUsed half is
    // still pending, a valid authorization reply is delivered first (autoAuth), so tests about the
    // Transfer check read as before. Tests about the authorization turn autoAuth off.
    bool autoAuth = true;
    void notify(sint64 queryId, uint8 status, const OI::EvmLogRead::OracleReply& reply)
    {
        uint64 rid;
        QPIPE::Reservation r;
        if (autoAuth && s->queryToReservation.get(queryId, rid) && s->reservations.get(rid, r)
            && r.pendingQueryId == queryId && r.authVerdict == QPIPE_VERDICT_PENDING && r.authQueryId >= 0)
        {
            QPIPE::Token t = s->tokens.get(r.tokenIndex);
            if (t.proof == QPIPE_PROOF_ROUTER)
                notifyRaw(r.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, paidLog(t.router, r.authNonce, r.buyerAddr, t.address, r.sellerAddr, r.requiredMicro, t.decimals));
            else
                notifyRaw(r.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(t.address, r.buyerAddr, r.authNonce));
        }
        notifyRaw(queryId, status, reply);
    }
    void notifyRaw(sint64 queryId, uint8 status, const OI::EvmLogRead::OracleReply& reply)
    {
        QPIPE::NotifyEvmLog_input in; memset(&in, 0, sizeof(in));
        in.queryId = queryId; in.subscriptionId = -1; in.status = status; in.reply = reply;
        QPIPE::NotifyEvmLog_output out;
        chain().queryStatus[queryId] = status;
        QpiCtx q{NULL_ID, 0}; auto* l = (QPIPE::NotifyEvmLog_locals*)calloc(1, sizeof(QPIPE::NotifyEvmLog_locals)); QPIPE::NotifyEvmLog(q, cs, in, out, *l); free(l);
    }
    // ---- market price: deliver a Price oracle reply to the subscription (default: the current one)
    void priceReply(sint64 num, sint64 den, uint8 status = ORACLE_QUERY_STATUS_SUCCESS, sint64 subId = -2)
    {
        QPIPE::NotifyPriceFeed_input in; memset(&in, 0, sizeof(in));
        in.queryId = 900000 + (sint64)chain().tick; in.subscriptionId = (sint32)(subId == -2 ? s->priceSubscriptionId : subId);
        in.status = status; in.reply.numerator = num; in.reply.denominator = den;
        QPIPE::NotifyPriceFeed_output out;
        QpiCtx q{NULL_ID, 0}; auto* l = (QPIPE::NotifyPriceFeed_locals*)calloc(1, sizeof(QPIPE::NotifyPriceFeed_locals)); QPIPE::NotifyPriceFeed(q, cs, in, out, *l); free(l);
    }
    // market price in micro-USDT per 1M QU, via the real subscription and notification path
    void setMarket(uint64 price)
    {
        if (s->priceSubscriptionId < 0) { auto o = SubscribePriceFeed({}, id(66, 6, 6, 6), 10000); EXPECT_EQ(o.returnCode, QPIPE_OK); }
        priceReply((sint64)price, 1000000000000LL);
        EXPECT_EQ(s->marketPrice, price);
    }
    void beginEpoch() { QpiCtx q{NULL_ID, 0}; QPIPE::beginEpoch(q, cs); }

    void endEpoch() { QpiCtx q{NULL_ID, 0}; auto* l = (QPIPE::END_EPOCH_locals*)calloc(1, sizeof(QPIPE::END_EPOCH_locals)); QPIPE::endEpoch(q, cs, *l); free(l); chain().epoch++; }

    // QU arriving outside a procedure: the chain moves it first, then calls the contract's hook
    void incoming(const id& from, sint64 amount, uint8 type)
    {
        chain().balances[from] -= amount; chain().balances[MOCK_CONTRACT_ID] += amount;
        QpiCtx q{NULL_ID, 0}; PostIncomingTransfer_input in{from, amount, type};
        QPIPE::postIncomingTransfer(q, cs, in);
    }

    // ---- convenience
    void setupTokens()
    {
        forceToken(USDT_ARB, OI::EvmLogRead::ChainId::arbitrum, 6);
        forceToken(USDT_BSC, OI::EvmLogRead::ChainId::bsc, 18);
    }
    uint64 offer(const id& who, const Word& sevm, uint64 lockQu, uint64 price = 740000, uint64 minFill = 1000000, uint64 maxFill = 100000000000ULL)
    {
        QPIPE::CreateOffer_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.sellerAddr = sevm; in.price = price; in.minFill = minFill; in.maxFill = maxFill; in.windowTicks = 1800; in.tokenMask = 3;
        auto o = CreateOffer(in, who, (sint64)lockQu); EXPECT_EQ(o.returnCode, QPIPE_OK); return o.offerId;
    }
    QPIPE::Reserve_output reserve(const id& who, const Word& bevm, uint64 offerId, uint64 qu, uint8 token = 0, sint64 bond = -1)
    {
        QPIPE::Reserve_input in{}; in.buyerAddr = bevm; in.offerId = offerId; in.quAmount = qu; in.tokenIndex = token;
        if (bond < 0) { bond = (sint64)(qu / 100); if (bond < 100000) bond = 100000; }
        return Reserve(in, who, bond);
    }
    // reserve with a pipe target (QSwap asset); bond as reserve()
    QPIPE::Reserve_output reservePipe(const id& who, const Word& bevm, uint64 offerId, uint64 qu, const id& issuer, uint64 name, sint64 minOut)
    {
        QPIPE::Reserve_input in{}; in.buyerAddr = bevm; in.offerId = offerId; in.quAmount = qu; in.tokenIndex = 0;
        in.swapAssetIssuer = issuer; in.swapAssetName = name; in.swapMinOut = minOut;
        sint64 bond = (sint64)(qu / 100); if (bond < 100000) bond = 100000;
        return Reserve(in, who, bond);
    }
    // pay and prove a reservation on token 0 (Arbitrum)
    void settle(const id& who, const Word& bevm, const Word& sevm, uint64 resId, uint64 requiredMicro, uint64 txn)
    {
        auto sp = submit(who, resId, txn);
        ASSERT_EQ(sp.returnCode, QPIPE_OK);
        notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, bevm, sevm, requiredMicro, 6));
    }
    QPIPE::SubmitPayment_output submit(const id& who, uint64 resId, uint64 txn, uint64 logIndex = 1, sint64 fee = 2000 + QPIPE_DEFAULT_ACTION_FEE)
    {
        QPIPE::SubmitPayment_input in{}; in.paymentRef = ref64(hash32(txn)); in.reservationId = resId; in.paymentIndex = logIndex;
        return SubmitPayment(in, who, fee);
    }
    QPIPE::ConfirmPayment_output confirm(const id& who, uint64 resId, sint64 amount = 0)
    {
        QPIPE::ConfirmPayment_input in{}; in.reservationId = resId; return ConfirmPayment(in, who, amount);
    }
    QPIPE::Reservation res(uint64 id) { QPIPE::GetReservation_input in{}; in.reservationId = id; return GetReservation(in).reservation; }
    QPIPE::BuyRequest req(uint64 id) { QPIPE::BuyRequest b{}; s->requests.get(id, b); return b; }
    bool resExists(uint64 id) { QPIPE::GetReservation_input in{}; in.reservationId = id; return GetReservation(in).found; }
};

// Build an ERC-20 Transfer log reply
static OI::EvmLogRead::OracleReply transferLog(const Word& token, const Word& from, const Word& to, uint64 micro, uint8 decimals)
{
    OI::EvmLogRead::OracleReply r; memset(&r, 0, sizeof(r));
    r.code = OI::EvmLogRead::RESULT_SUCCESS;
    r.address = token;
    r.topicCount = 3;
    const uint8 sig[32] = {0xdd,0xf2,0x52,0xad,0x1b,0xe2,0xc8,0x9b,0x69,0xc2,0xb0,0x68,0xfc,0x37,0x8d,0xaa,0x95,0x2b,0xa7,0xf1,0x63,0xc4,0xa1,0x16,0x28,0xf5,0x5a,0x4d,0xf5,0x23,0xb3,0xef};
    for (int i = 0; i < 32; i++) { r.topics.set(i, sig[i]); r.topics.set(32 + i, from.get(i)); r.topics.set(64 + i, to.get(i)); }
    unsigned __int128 v = micro; for (int d = 6; d < decimals; d++) v *= 10;
    r.dataLen = 32;
    for (int i = 0; i < 16; i++) r.data.set(31 - i, (uint8)(v >> (8 * i)));
    return r;
}

// Build an EIP-3009 AuthorizationUsed(authorizer, nonce) log reply
static OI::EvmLogRead::OracleReply authLog(const Word& token, const Word& authorizer, const Array<uint8, 32>& nonce)
{
    OI::EvmLogRead::OracleReply r; memset(&r, 0, sizeof(r));
    r.code = OI::EvmLogRead::RESULT_SUCCESS;
    r.address = token;
    r.topicCount = 3;
    const uint8 sig[32] = {0x98,0xde,0x50,0x35,0x28,0xee,0x59,0xb5,0x75,0xef,0x0c,0x0a,0x25,0x76,0xa8,0x24,0x97,0xbf,0xc0,0x29,0xa5,0x68,0x5b,0x20,0x9e,0x9e,0xc3,0x33,0x47,0x9b,0x10,0xa5};
    for (int i = 0; i < 32; i++) { r.topics.set(i, sig[i]); r.topics.set(32 + i, authorizer.get(i)); r.topics.set(64 + i, nonce.get(i)); }
    r.dataLen = 0;
    return r;
}

// Build a QPipeRouter Paid(orderRef, payer, token, seller, amount) log reply
static OI::EvmLogRead::OracleReply paidLog(const Word& router, const Array<uint8, 32>& orderRef, const Word& payer, const Word& token,
                                           const Word& seller, uint64 micro, uint8 decimals)
{
    OI::EvmLogRead::OracleReply r; memset(&r, 0, sizeof(r));
    r.code = OI::EvmLogRead::RESULT_SUCCESS;
    r.address = router;
    r.topicCount = 4;
    // keccak256("Paid(bytes32,address,address,address,uint256)"), checked against the Solidity event in evm/test
    const uint8 sig[32] = {0x06,0x0b,0xb9,0x54,0xaf,0x96,0x7e,0xcb,0x7a,0xa0,0x8a,0x00,0x72,0xa7,0xf8,0xfe,0x30,0x8c,0xee,0xe2,0xf5,0xd1,0x5f,0x4a,0x9d,0x4a,0x52,0x75,0xa5,0xfe,0x79,0xe9};
    for (int i = 0; i < 32; i++) { r.topics.set(i, sig[i]); r.topics.set(32 + i, orderRef.get(i)); r.topics.set(64 + i, payer.get(i)); r.topics.set(96 + i, token.get(i)); }
    unsigned __int128 v = micro; for (int d = 6; d < decimals; d++) v *= 10;
    r.dataLen = 64;
    for (int i = 0; i < 32; i++) r.data.set(i, seller.get(i));
    for (int i = 0; i < 16; i++) r.data.set(63 - i, (uint8)(v >> (8 * i)));
    return r;
}

static OI::EvmLogRead::OracleReply codeOnly(uint64 code) { OI::EvmLogRead::OracleReply r; memset(&r, 0, sizeof(r)); r.code = code; return r; }
static sint64 lastQuery() { return chain().queries.back().queryId; }

// ------------------------------------------------------------------ tests

TEST(QPIPE, SellOfferHappyPath6Decimals)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);               // 500M QU at 0.74 USDT / 1M
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), 500000000);

    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);               // 50M QU, bond 500k
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    EXPECT_EQ(r.requiredMicro, 37000000ULL + 1 + (r.reservationId % 9999)); // 37 USDT + tag
    auto o = h.GetOffer({off}).offer;
    EXPECT_EQ(o.quAvailable, 450000000u); EXPECT_EQ(o.quReserved, 50000000u);

    auto sp = h.submit(BUYER, r.reservationId, 1, 3);
    ASSERT_EQ(sp.returnCode, QPIPE_OK);
    EXPECT_EQ(chain().oracleFeesBurned, 2000);                                          // two log queries
    EXPECT_EQ(chain().queries[chain().queries.size() - 2].query.logIndex, 2u);          // AuthorizationUsed just before
    EXPECT_EQ(chain().queries.back().query.chainId, OI::EvmLogRead::ChainId::arbitrum);
    EXPECT_EQ(chain().queries.back().query.logIndex, 3u);
    EXPECT_EQ(h.res(r.reservationId).status, QPIPE_RES_VERIFYING);

    sint64 before = bal(BUYER);
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(h.resExists(r.reservationId));
    uint64 fee = 50000000ULL * 30 / 10000;                                 // 150,000 QU
    EXPECT_EQ(bal(BUYER) - before, (sint64)(50000000ULL - fee + 500000));  // QU minus fee, plus bond back
    EXPECT_EQ(h.GetInfo({}).pendingFees, (sint64)fee);
    EXPECT_EQ(h.GetOffer({off}).offer.quReserved, 0u);
    QPIPE::IsPaymentUsed_input u{}; u.paymentRef = ref64(hash32(1)); u.chainId = OI::EvmLogRead::ChainId::arbitrum; u.paymentIndex = 3; u.rail = QPIPE_RAIL_EVM_LOG;
    EXPECT_TRUE(h.IsPaymentUsed(u).used);
    // contract still holds exactly the unreserved offer QU plus fees
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), (sint64)(450000000ULL + fee));
}

TEST(QPIPE, EighteenDecimalToken)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL, 1);            // BSC, 18 decimals
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    auto sp = h.submit(BUYER, r.reservationId, 7);
    // amount with a stray wei is not an exact multiple: buyer-side failure
    auto bad = transferLog(USDT_BSC, BUYER_EVM, SELLER_EVM, r.requiredMicro, 18);
    bad.data.set(31, (uint8)(bad.data.get(31) + 1));
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, bad);
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, 1);
    sp = h.submit(BUYER, r.reservationId, 8);
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_BSC, BUYER_EVM, SELLER_EVM, r.requiredMicro, 18));
    EXPECT_FALSE(h.resExists(r.reservationId));
}

TEST(QPIPE, EveryCheckRejectsBadLogs)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    h.s->params.maxBuyerFailures = 20;
    uint64 m = r.requiredMicro;
    std::vector<OI::EvmLogRead::OracleReply> bads;
    bads.push_back(transferLog(USDT_BSC, BUYER_EVM, SELLER_EVM, m, 6));        // wrong token contract
    bads.push_back(transferLog(USDT_ARB, ATTACKER_EVM, SELLER_EVM, m, 6));     // wrong sender
    bads.push_back(transferLog(USDT_ARB, BUYER_EVM, ATTACKER_EVM, m, 6));      // wrong recipient
    bads.push_back(transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, m - 1, 6));    // underpaid
    bads.push_back(transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, m + 1, 6));    // not exact
    auto t = transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, m, 6); t.topics.set(0, 0x00); bads.push_back(t);   // not a Transfer event
    t = transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, m, 6); t.topicCount = 2; bads.push_back(t);
    t = transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, m, 6); t.dataLen = 64; bads.push_back(t);
    t = transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, m, 6); t.data.set(0, 1); bads.push_back(t);              // > 64 bits
    OI::EvmLogRead::OracleReply nf; memset(&nf, 0, sizeof(nf)); nf.code = OI::EvmLogRead::RESULT_TX_NOT_FOUND; bads.push_back(nf);
    uint64 txn = 100;
    for (size_t i = 0; i < bads.size(); i++)
    {
        auto sp = h.submit(BUYER, r.reservationId, txn++);
        ASSERT_EQ(sp.returnCode, QPIPE_OK) << "case " << i;
        h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, bads[i]);
        ASSERT_TRUE(h.resExists(r.reservationId)) << "case " << i << " settled a bad log";
        EXPECT_EQ(h.res(r.reservationId).status, QPIPE_RES_RESERVED);
        EXPECT_EQ(h.res(r.reservationId).buyerFailures, i + 1);
    }
    EXPECT_EQ(h.GetInfo({}).totalTrades, 0u);
}

TEST(QPIPE, OracleFailuresNeverCountAgainstBuyer)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    auto sp = h.submit(BUYER, r.reservationId, 1);
    OI::EvmLogRead::OracleReply empty; memset(&empty, 0, sizeof(empty));
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_TIMEOUT, empty);
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, 0);
    EXPECT_EQ(h.res(r.reservationId).status, QPIPE_RES_RESERVED);

    // long after the payment window, the reservation is still held for the buyer
    chain().tick += 1800 + 3000;
    EXPECT_EQ(h.ExpireReservation({r.reservationId}, KEEPER).returnCode, QPIPE_ERR_NOT_EXPIRED);
    sp = h.submit(BUYER, r.reservationId, 1);                               // same payment, retried
    ASSERT_EQ(sp.returnCode, QPIPE_OK);
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_UNRESOLVABLE, empty);
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, 0);
    sp = h.submit(BUYER, r.reservationId, 1);
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(h.resExists(r.reservationId));
}

TEST(QPIPE, LostQueryAtEpochEnd)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    auto sp = h.submit(BUYER, r.reservationId, 1);
    EXPECT_EQ(h.submit(BUYER, r.reservationId, 1).returnCode, QPIPE_ERR_WRONG_STATE);   // still pending
    chain().queryStatus.erase(sp.queryId);                                   // discarded at epoch end, no notification
    chain().tick += 99999;
    EXPECT_EQ(h.ExpireReservation({r.reservationId}, KEEPER).returnCode, QPIPE_INFO_REVERTED);
    EXPECT_EQ(h.res(r.reservationId).status, QPIPE_RES_RESERVED);
    sp = h.submit(BUYER, r.reservationId, 1);
    ASSERT_EQ(sp.returnCode, QPIPE_OK);
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(h.resExists(r.reservationId));
}

TEST(QPIPE, ReplayAndHijackBlocked)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    // hijack: attacker reserves the same offer claiming the victim's EVM address
    EXPECT_EQ(h.reserve(ATTACKER, BUYER_EVM, off, 50000000ULL).returnCode, QPIPE_ERR_PAIR_BUSY);
    EXPECT_EQ(h.reserve(BUYER, SELLER_EVM, off, 50000000ULL).returnCode, QPIPE_ERR_ADDRESS);   // pay yourself
    EXPECT_EQ(h.reserve(SELLER, ATTACKER_EVM, off, 50000000ULL).returnCode, QPIPE_ERR_INVALID_INPUT); // own offer
    auto sp = h.submit(BUYER, r.reservationId, 42);
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    ASSERT_FALSE(h.resExists(r.reservationId));
    // replay: the same transfer cannot settle a new reservation
    auto r2 = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    ASSERT_EQ(r2.returnCode, QPIPE_OK);
    EXPECT_NE(r2.requiredMicro, r.requiredMicro);                            // different tag
    EXPECT_EQ(h.submit(BUYER, r2.reservationId, 42).returnCode, QPIPE_ERR_PAYMENT_USED);
    // only the buyer may submit proof
    EXPECT_EQ(h.submit(ATTACKER, r2.reservationId, 43).returnCode, QPIPE_ERR_NOT_AUTHORIZED);
}

TEST(QPIPE, ExpiryPaysSellerAndKeeper)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);                // bond 500,000
    EXPECT_EQ(h.ExpireReservation({r.reservationId}, KEEPER).returnCode, QPIPE_ERR_NOT_EXPIRED);
    chain().tick += 1801;
    EXPECT_EQ(h.submit(BUYER, r.reservationId, 1).returnCode, QPIPE_ERR_DEADLINE);   // too late, never submitted
    sint64 s0 = bal(SELLER), k0 = bal(KEEPER);
    EXPECT_EQ(h.ExpireReservation({r.reservationId}, KEEPER).returnCode, QPIPE_OK);
    EXPECT_EQ(bal(KEEPER) - k0, 50000);                                      // keeper 10%
    EXPECT_EQ(bal(SELLER) - s0, 325000);                                     // seller 65%; 25% burned
    EXPECT_EQ(h.GetInfo({}).totalBondsBurned, 125000);
    EXPECT_EQ(h.GetOffer({off}).offer.quAvailable, 500000000u);              // QU back in the offer
    EXPECT_FALSE(h.resExists(r.reservationId));
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), 500000000);
    // the pair is free again
    EXPECT_EQ(h.reserve(BUYER, BUYER_EVM, off, 50000000ULL).returnCode, QPIPE_OK);
}

TEST(QPIPE, BuyerFailureCapAndGrace)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    auto sp = h.submit(BUYER, r.reservationId, 1);                          // in time
    OI::EvmLogRead::OracleReply nf; memset(&nf, 0, sizeof(nf)); nf.code = OI::EvmLogRead::RESULT_TX_NOT_FINALIZED;
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, nf);
    chain().tick += 1801;                                                    // past the window, inside grace
    EXPECT_EQ(h.ExpireReservation({r.reservationId}, KEEPER).returnCode, QPIPE_ERR_NOT_EXPIRED);
    for (int i = 0; i < 4; i++)
    {
        sp = h.submit(BUYER, r.reservationId, 2 + i);
        ASSERT_EQ(sp.returnCode, QPIPE_OK);
        h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, nf);
    }
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, 5);
    EXPECT_EQ(h.submit(BUYER, r.reservationId, 9).returnCode, QPIPE_ERR_DEADLINE);   // cap reached
    EXPECT_EQ(h.ExpireReservation({r.reservationId}, KEEPER).returnCode, QPIPE_OK);
}

TEST(QPIPE, BuyRequestFlow)
{
    H h; h.setupTokens();
    QPIPE::CreateBuyRequest_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = BUYER_EVM; in.price = 742000; in.quWanted = 200000000ULL;
    in.minFill = 20000000ULL; in.maxFill = 200000000ULL; in.windowTicks = 1800; in.tokenMask = 1;
    EXPECT_EQ(h.CreateBuyRequest(in, BUYER, 1000).returnCode, QPIPE_ERR_FEE);           // bond is 2,000,000
    auto cr = h.CreateBuyRequest(in, BUYER, 2500000);
    ASSERT_EQ(cr.returnCode, QPIPE_OK);
    EXPECT_EQ(cr.bond, 2000000u);
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), 2000000);                                         // excess refunded

    QPIPE::FillBuyRequest_input f{}; f.sellerAddr = SELLER_EVM; f.requestId = cr.requestId; f.quAmount = 120000000ULL; f.tokenIndex = 0;
    EXPECT_EQ(h.FillBuyRequest(f, BUYER, 120360000).returnCode, QPIPE_ERR_INVALID_INPUT); // own request
    f.tokenIndex = 1; EXPECT_EQ(h.FillBuyRequest(f, SELLER, 120360000).returnCode, QPIPE_ERR_TOKEN);   // not in mask
    f.tokenIndex = 0;
    EXPECT_EQ(h.FillBuyRequest(f, SELLER, 120000000).returnCode, QPIPE_ERR_FEE);          // fee on top missing
    auto fr = h.FillBuyRequest(f, SELLER, 120360000);
    ASSERT_EQ(fr.returnCode, QPIPE_OK);
    EXPECT_EQ(fr.requiredMicro, 89040000ULL + 1 + (fr.reservationId % 9999));
    auto req = h.GetBuyRequest({cr.requestId}).request;
    EXPECT_EQ(req.quRemaining, 80000000u); EXPECT_EQ(req.bondRemaining, 800000u); EXPECT_EQ(req.activeFills, 1u);

    sint64 b0 = bal(BUYER);
    auto sp = h.submit(BUYER, fr.reservationId, 5);
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, fr.requiredMicro, 6));
    EXPECT_FALSE(h.resExists(fr.reservationId));
    EXPECT_EQ(bal(BUYER) - b0, 120000000 + 1200000 - 2100);                             // QU + bond share, minus oracle fees
    EXPECT_EQ(h.GetInfo({}).pendingFees, 360000);

    // cancel the rest: remaining bond back
    sint64 b1 = bal(BUYER);
    EXPECT_EQ(h.CancelBuyRequest({cr.requestId}, BUYER).returnCode, QPIPE_OK);
    EXPECT_EQ(bal(BUYER) - b1, 800000 - 100);                                           // bond back, less the action fee
    EXPECT_FALSE(h.GetBuyRequest({cr.requestId}).found);
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), 360000);
}

TEST(QPIPE, BuyRequestUnpaidFill)
{
    H h; h.setupTokens();
    QPIPE::CreateBuyRequest_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = BUYER_EVM; in.price = 742000; in.quWanted = 100000000ULL;
    in.minFill = 10000000ULL; in.maxFill = 100000000ULL; in.windowTicks = 1800; in.tokenMask = 1;
    auto cr = h.CreateBuyRequest(in, BUYER, 1000000);
    QPIPE::FillBuyRequest_input f{}; f.sellerAddr = SELLER_EVM; f.requestId = cr.requestId; f.quAmount = 100000000ULL;
    sint64 s0 = bal(SELLER);
    auto fr = h.FillBuyRequest(f, SELLER, 100300000);
    ASSERT_EQ(fr.returnCode, QPIPE_OK);
    chain().tick += 1801;
    EXPECT_EQ(h.ExpireReservation({fr.reservationId}, KEEPER).returnCode, QPIPE_OK);
    EXPECT_EQ(bal(SELLER) - s0, 650000);                                                // all QU + fee back, plus 65% of the bond (25% burned)
    EXPECT_EQ(bal(KEEPER), 100000);
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), 0);
}

TEST(QPIPE, CancelOfferWhileReserved)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r1 = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    auto r2 = h.reserve(ATTACKER, ATTACKER_EVM, off, 30000000ULL);
    sint64 s0 = bal(SELLER);
    EXPECT_EQ(h.CancelOffer({off}, BUYER).returnCode, QPIPE_ERR_NOT_AUTHORIZED);
    EXPECT_EQ(h.CancelOffer({off}, SELLER).returnCode, QPIPE_OK);
    EXPECT_EQ(bal(SELLER) - s0, 420000000 - 100);
    EXPECT_EQ(h.reserve(KEEPER, SELLER2_EVM, off, 10000000ULL).returnCode, QPIPE_ERR_CLOSED);
    // one settles, one expires: the QU of the expired one goes straight back to the seller
    auto sp = h.submit(BUYER, r1.reservationId, 1);
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r1.requiredMicro, 6));
    chain().tick += 1801;
    sint64 s1 = bal(SELLER);
    EXPECT_EQ(h.ExpireReservation({r2.reservationId}, KEEPER).returnCode, QPIPE_OK);
    EXPECT_EQ(bal(SELLER) - s1, 30000000 + 195000);                                     // QU back, plus 65% of the 300,000 bond
    EXPECT_FALSE(h.GetOffer({off}).found);                                              // fully wound down
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), h.GetInfo({}).pendingFees);
}

TEST(QPIPE, OfferRemainderBelowMinFillCanBeTaken)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 25000000ULL, 740000, 10000000ULL);      // 25M QU, 10M minimum per trade
    ASSERT_EQ(h.reserve(BUYER, BUYER_EVM, off, 10000000ULL).returnCode, QPIPE_OK);
    ASSERT_EQ(h.reserve(ATTACKER, ATTACKER_EVM, off, 10000000ULL).returnCode, QPIPE_OK);
    EXPECT_EQ(h.GetOffer({off}).offer.quAvailable, 5000000u);                          // 5M left, below the minimum
    EXPECT_EQ(h.reserve(KEEPER, SELLER2_EVM, off, 4000000ULL).returnCode, QPIPE_ERR_LIMITS);   // below minimum and not the whole rest
    EXPECT_EQ(h.reserve(KEEPER, SELLER2_EVM, off, 0ULL).returnCode, QPIPE_ERR_LIMITS);
    auto r = h.reserve(KEEPER, SELLER2_EVM, off, 5000000ULL);                           // exactly the remainder
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    EXPECT_EQ(r.requiredMicro, 3700000u + 1 + (r.reservationId % 9999));                // 3.70 USDT plus the trade tag
    EXPECT_EQ(h.GetOffer({off}).offer.quAvailable, 0u);
    auto sp = h.submit(KEEPER, r.reservationId, 9);
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, SELLER2_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(h.resExists(r.reservationId));                                         // the remainder trades normally
}

TEST(QPIPE, OfferRemainderStillPaysTheMinimum)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 10100000ULL, 740000, 10000000ULL);       // 10.1M QU, 10M minimum
    ASSERT_EQ(h.reserve(BUYER, BUYER_EVM, off, 10000000ULL).returnCode, QPIPE_OK);
    EXPECT_EQ(h.GetOffer({off}).offer.quAvailable, 100000u);                            // 100k QU = 0.074 USDT < 0.10 minimum
    EXPECT_EQ(h.reserve(ATTACKER, ATTACKER_EVM, off, 100000ULL).returnCode, QPIPE_ERR_LIMITS);
    sint64 s0 = bal(SELLER);
    EXPECT_EQ(h.CancelOffer({off}, SELLER).returnCode, QPIPE_OK);                       // the seller takes it back instead
    EXPECT_EQ(bal(SELLER) - s0, 100000 - 100);
}

TEST(QPIPE, Limits)
{
    H h; h.setupTokens();
    QPIPE::CreateOffer_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.sellerAddr = SELLER_EVM; in.price = 740000; in.minFill = 1000000; in.maxFill = 100000000000ULL; in.windowTicks = 1800; in.tokenMask = 3;
    EXPECT_EQ(h.CreateOffer(in, SELLER, (sint64)2000000000000ULL).returnCode, QPIPE_ERR_LIMITS);   // above per-offer cap
    in.minFill = 100000; EXPECT_EQ(h.CreateOffer(in, SELLER, 500000000).returnCode, QPIPE_ERR_INVALID_INPUT);
    in.minFill = 1000000; in.tokenMask = 4; EXPECT_EQ(h.CreateOffer(in, SELLER, 500000000).returnCode, QPIPE_ERR_TOKEN); // no token 2
    in.tokenMask = 3; in.windowTicks = 10; EXPECT_EQ(h.CreateOffer(in, SELLER, 500000000).returnCode, QPIPE_ERR_INVALID_INPUT);
    in.windowTicks = 1800; in.price = 50000; EXPECT_EQ(h.CreateOffer(in, SELLER, 500000000).returnCode, QPIPE_ERR_LIMITS); // min fill pays < 0.10 USDT
    EXPECT_EQ(bal(SELLER), -500);                                                             // every failure refunded, less the 100 QU action fee
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000000ULL);
    EXPECT_EQ(h.reserve(BUYER, BUYER_EVM, off, 200000000000ULL).returnCode, QPIPE_ERR_LIMITS); // above per-trade cap
    EXPECT_EQ(h.reserve(BUYER, BUYER_EVM, off, 500000ULL).returnCode, QPIPE_ERR_LIMITS);       // below min fill
    EXPECT_EQ(h.reserve(BUYER, BUYER_EVM, off, 50000000ULL, 0, 10).returnCode, QPIPE_ERR_FEE); // bond too small
    h.setTokenEnabled(0, false);
    EXPECT_EQ(h.reserve(BUYER, BUYER_EVM, off, 50000000ULL, 0).returnCode, QPIPE_ERR_TOKEN);   // disabled token
}

TEST(QPIPE, EndEpochAndListing)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    for (int i = 0; i < 10; i++) h.offer(SELLER2, SELLER2_EVM, 100000000ULL);
    QPIPE::ListOffers_input li{}; li.startIndex = NULL_INDEX;
    auto p1 = h.ListOffers(li);
    EXPECT_EQ(p1.count, 8); EXPECT_NE(p1.nextIndex, NULL_INDEX);
    li.startIndex = p1.nextIndex;
    auto p2 = h.ListOffers(li);
    EXPECT_EQ(p2.count, 3); EXPECT_EQ(p2.nextIndex, NULL_INDEX);

    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    auto sp = h.submit(BUYER, r.reservationId, 1);
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    sint64 fee = h.GetInfo({}).pendingFees;
    ASSERT_EQ(fee, 150000);
    h.endEpoch();
    auto info = h.GetInfo({});
    EXPECT_EQ(info.totalBurned, 30000 + 100);                                // 20% of fees, plus the proof's action fee
    EXPECT_EQ(info.totalActionFees, 100);
    EXPECT_EQ(info.totalDividends, (120000 / 676) * 676);
    EXPECT_EQ(info.pendingFees, fee - (info.totalBurned - info.totalActionFees) - info.totalDividends);
}

// Real EvmLogRead reply from mainnet (query 170524548989452288, tick 79,406,681, 676/676 commits).
// It is not an ERC-20 Transfer (1 topic), so it must be rejected as a buyer-side failure even if the emitter were whitelisted.
static void hexTo(const char* hex, uint8* out, int n) { for (int i = 0; i < n; i++) { unsigned v; sscanf(hex + 2 * i, "%2x", &v); out[i] = (uint8)v; } }
TEST(QPIPE, RealMainnetReplyNonTransferRejected)
{
    H h;
    OI::EvmLogRead::OracleReply r; memset(&r, 0, sizeof(r));
    uint8 buf[32];
    r.code = 0;
    hexTo("0000000000000000000000007dcf71a9f45be4b0c028e3bfb78bdbce8c682e57", buf, 32); for (int i = 0; i < 32; i++) r.address.set(i, buf[i]);
    r.topicCount = 1;
    hexTo("cb8241adb0c3fdb35b70c24ce35c5eb0c17af7431c99f827d44a445ca624176a", buf, 32); for (int i = 0; i < 32; i++) r.topics.set(i, buf[i]);
    r.dataLen = 32;
    hexTo("00000000000000000000000000000000000000000000003a8c02c5ea2de00000", buf, 32); for (int i = 0; i < 32; i++) r.data.set(i, buf[i]);

    // whitelist the real emitter as if it were a token, on Ethereum, 18 decimals
    h.forceToken(r.address, OI::EvmLogRead::ChainId::ethereum, 18);
    QPIPE::CreateOffer_input co{}; co.rail = QPIPE_RAIL_EVM_LOG; co.sellerAddr = SELLER_EVM; co.price = 740000; co.minFill = 1000000; co.maxFill = 100000000000ULL; co.windowTicks = 1800; co.tokenMask = 1;
    auto oo = h.CreateOffer(co, SELLER, 500000000);
    ASSERT_EQ(oo.returnCode, QPIPE_OK);
    uint64 off = oo.offerId;
    QPIPE::Reserve_input in{}; in.buyerAddr = BUYER_EVM; in.offerId = off; in.quAmount = 50000000ULL; in.tokenIndex = 0;
    auto rs = h.Reserve(in, BUYER, 500000);
    ASSERT_EQ(rs.returnCode, QPIPE_OK);
    QPIPE::SubmitPayment_input sp{}; sp.reservationId = rs.reservationId; sp.paymentIndex = 1;
    hexTo("b421fa7dd5aba6ea91f9c8758018ad1d266386cef3e0dbccb147fbbd403834f7", buf, 32); for (int i = 0; i < 32; i++) sp.paymentRef.set(i, buf[i]);
    auto so = h.SubmitPayment(sp, BUYER, 2100);
    ASSERT_EQ(so.returnCode, QPIPE_OK);
    EXPECT_EQ(chain().queries.back().query.chainId, 1u);
    h.notify(so.queryId, ORACLE_QUERY_STATUS_SUCCESS, r);
    ASSERT_TRUE(h.resExists(rs.reservationId));
    EXPECT_EQ(h.res(rs.reservationId).buyerFailures, 1);
    EXPECT_EQ(h.GetInfo({}).totalTrades, 0u);
}

// The real mainnet replies below were plain transfers, not EIP-3009 payments, so a real QPipe proof
// could not use them on their own. Here they serve as the Transfer half (submitted at log index 1 or
// their real index) with a synthetic AuthorizationUsed half delivered by the harness: they check the
// Transfer decoding against real oracle bytes.
// Real successful EvmLogRead reply from mainnet, sent from sergey.live's oracle lab:
// query 197432403134775296 (tick 91,936,627, success @ 91,936,633), Arbitrum tx
// 0xe53585c69c62e6fc48acf7bfdc57d5537c0f786bdd031bf3566c4f9bfe0fa2ff log 0:
// USDT0 Transfer of 8,432.681356 from 0xf17719d0…b4cd to 0x2e69797d…898d (matches Qfront).
static OI::EvmLogRead::OracleReply realUsdt0Reply()
{
    OI::EvmLogRead::OracleReply r; memset(&r, 0, sizeof(r));
    uint8 buf[32];
    r.code = 0;
    hexTo("000000000000000000000000fd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9", buf, 32); for (int i = 0; i < 32; i++) r.address.set(i, buf[i]);
    r.topicCount = 3;
    const char* t[3] = {"ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                        "000000000000000000000000f17719d0a31afce4d88d57c83c4b2265f6a6b4cd",
                        "0000000000000000000000002e69797d37e888d62974a1ffa20816a5f55f898d"};
    for (int k = 0; k < 3; k++) { hexTo(t[k], buf, 32); for (int i = 0; i < 32; i++) r.topics.set(32 * k + i, buf[i]); }
    r.dataLen = 32;
    hexTo("00000000000000000000000000000000000000000000000000000001f6a0818c", buf, 32); for (int i = 0; i < 32; i++) r.data.set(i, buf[i]);
    return r;
}
static Word wordFromHex(const char* hex) { Word w; uint8 buf[32]; hexTo(hex, buf, 32); for (int i = 0; i < 32; i++) w.set(i, buf[i]); return w; }
static const Word REAL_USDT0 = wordFromHex("000000000000000000000000fd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9");
static const Word REAL_FROM  = wordFromHex("000000000000000000000000f17719d0a31afce4d88d57c83c4b2265f6a6b4cd");
static const Word REAL_TO    = wordFromHex("0000000000000000000000002e69797d37e888d62974a1ffa20816a5f55f898d");
static const char* REAL_TX   = "e53585c69c62e6fc48acf7bfdc57d5537c0f786bdd031bf3566c4f9bfe0fa2ff";

// Sets up USDT0 on Arbitrum, an offer at 1 USDT per 1M QU (price 1,000,000 micro) to sellerEvm,
// and reserves tradeQu for buyerEvm. Returns the reservation id after SubmitPayment for the real tx.
static uint64 realSetup(H& h, const Word& sellerEvm, const Word& buyerEvm, uint64 tradeQu, sint64& queryId, uint64& requiredMicro)
{
    h.forceToken(REAL_USDT0, OI::EvmLogRead::ChainId::arbitrum, 6);
    QPIPE::CreateOffer_input co{}; co.rail = QPIPE_RAIL_EVM_LOG; co.sellerAddr = sellerEvm; co.price = 1000000; co.minFill = 1000000; co.maxFill = 100000000000ULL; co.windowTicks = 1800; co.tokenMask = 1;
    auto oo = h.CreateOffer(co, SELLER, 10000000000LL);
    EXPECT_EQ(oo.returnCode, QPIPE_OK);
    QPIPE::Reserve_input in{}; in.buyerAddr = buyerEvm; in.offerId = oo.offerId; in.quAmount = tradeQu; in.tokenIndex = 0;
    auto rs = h.Reserve(in, BUYER, (sint64)(tradeQu / 100));
    EXPECT_EQ(rs.returnCode, QPIPE_OK);
    requiredMicro = rs.requiredMicro;
    QPIPE::SubmitPayment_input sp{}; sp.reservationId = rs.reservationId; sp.paymentIndex = 1; sp.paymentRef = ref64(wordFromHex(REAL_TX));
    auto so = h.SubmitPayment(sp, BUYER, 2100);
    EXPECT_EQ(so.returnCode, QPIPE_OK);
    queryId = so.queryId;
    return rs.reservationId;
}

TEST(QPIPE, RealMainnetUsdt0TransferSettles)
{
    H h;
    const uint64 tradeQu = 8432681354ULL;                   // base 8,432.681354 USDT0 + tag 0.000002 (first reservation)
    sint64 qid; uint64 required;
    uint64 rid = realSetup(h, REAL_TO, REAL_FROM, tradeQu, qid, required);
    ASSERT_EQ(required, 8432681356ULL);                     // exactly what the real transfer moved
    EXPECT_EQ(chain().queries.back().query.chainId, OI::EvmLogRead::ChainId::arbitrum);

    sint64 before = bal(BUYER);
    h.notify(qid, ORACLE_QUERY_STATUS_SUCCESS, realUsdt0Reply());
    EXPECT_FALSE(h.resExists(rid));                         // settled
    uint64 fee = tradeQu * 30 / 10000;
    EXPECT_EQ(bal(BUYER) - before, (sint64)(tradeQu - fee + tradeQu / 100));
    EXPECT_EQ(h.GetInfo({}).totalTrades, 1u);
    QPIPE::IsPaymentUsed_input u{}; u.paymentRef = ref64(wordFromHex(REAL_TX)); u.chainId = OI::EvmLogRead::ChainId::arbitrum; u.paymentIndex = 1; u.rail = QPIPE_RAIL_EVM_LOG;
    EXPECT_TRUE(h.IsPaymentUsed(u).used);                   // the same log can never pay twice
}

// Second real reply, sent from sergey.live on 20 Nov 2026: query 197605196111544320 (tick 92,017,090,
// success @ 92,017,096), Base tx 0xf5339ecb…c183a136 log 66 (receipt-local; Basescan shows 614):
// native USDC Transfer of 1,850.6259 from 0x416d6865…0086c429 to 0x6c561b44…a4171372.
static const char* BASE_TX = "f5339ecbb0094c066ecad8dbb02b95a62adbea48996b01ca127e9290c183a136";
static const Word BASE_USDC = wordFromHex("000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda02913");
static const Word BASE_EURC = wordFromHex("00000000000000000000000060a3e35cc302bfa44cb288bc5a4f316fdb1adb42");
static const Word BASE_FROM = wordFromHex("000000000000000000000000416d6865de48b7110797118a2290639b0086c429");
static const Word BASE_TO   = wordFromHex("0000000000000000000000006c561b446416e1a00e8e93e221854d6ea4171372");
static OI::EvmLogRead::OracleReply realBaseUsdcReply()
{
    OI::EvmLogRead::OracleReply r; memset(&r, 0, sizeof(r));
    uint8 buf[32];
    r.code = 0;
    r.address = BASE_USDC;
    r.topicCount = 3;
    hexTo("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", buf, 32); for (int i = 0; i < 32; i++) r.topics.set(i, buf[i]);
    for (int i = 0; i < 32; i++) { r.topics.set(32 + i, BASE_FROM.get(i)); r.topics.set(64 + i, BASE_TO.get(i)); }
    r.dataLen = 32;
    hexTo("000000000000000000000000000000000000000000000000000000006e4e4f6c", buf, 32); for (int i = 0; i < 32; i++) r.data.set(i, buf[i]);
    return r;
}

TEST(QPIPE, RealMainnetBaseUsdcTransferSettles)
{
    H h(true);                                              // launch whitelist: token 2 is USDC on Base
    QPIPE::CreateOffer_input co{}; co.rail = QPIPE_RAIL_EVM_LOG; co.sellerAddr = BASE_TO; co.price = 1000000; co.minFill = 1000000; co.maxFill = 100000000000ULL; co.windowTicks = 1800; co.tokenMask = (uint16)(1u << 2);
    auto oo = h.CreateOffer(co, SELLER, 10000000000LL);
    ASSERT_EQ(oo.returnCode, QPIPE_OK);
    const uint64 tradeQu = 1850625898ULL;                   // 1,850.625898 USDC + tag 0.000002 (first reservation)
    QPIPE::Reserve_input in{}; in.buyerAddr = BASE_FROM; in.offerId = oo.offerId; in.quAmount = tradeQu; in.tokenIndex = 2;
    auto rs = h.Reserve(in, BUYER, (sint64)(tradeQu / 100));
    ASSERT_EQ(rs.returnCode, QPIPE_OK);
    ASSERT_EQ(rs.requiredMicro, 1850625900ULL);             // exactly what the real transfer moved
    QPIPE::SubmitPayment_input sp{}; sp.reservationId = rs.reservationId; sp.paymentIndex = 66; sp.paymentRef = ref64(wordFromHex(BASE_TX));
    auto so = h.SubmitPayment(sp, BUYER, 2100);
    ASSERT_EQ(so.returnCode, QPIPE_OK);
    EXPECT_EQ(chain().queries.back().query.chainId, OI::EvmLogRead::ChainId::base);
    EXPECT_EQ(chain().queries.back().query.logIndex, 66u);
    h.notify(so.queryId, ORACLE_QUERY_STATUS_SUCCESS, realBaseUsdcReply());
    EXPECT_FALSE(h.resExists(rs.reservationId));            // settled
    EXPECT_EQ(h.GetInfo({}).totalTrades, 1u);
    QPIPE::IsPaymentUsed_input u{}; u.paymentRef = ref64(wordFromHex(BASE_TX)); u.chainId = OI::EvmLogRead::ChainId::base; u.paymentIndex = 66; u.rail = QPIPE_RAIL_EVM_LOG;
    EXPECT_TRUE(h.IsPaymentUsed(u).used);
}

TEST(QPIPE, RealMainnetUsdt0WrongRecipientOrAmountRejected)
{
    {   // same real payment, but the offer's seller address is someone else
        H h; sint64 qid; uint64 required;
        uint64 rid = realSetup(h, SELLER_EVM, REAL_FROM, 8432681354ULL, qid, required);
        h.notify(qid, ORACLE_QUERY_STATUS_SUCCESS, realUsdt0Reply());
        ASSERT_TRUE(h.resExists(rid));
        EXPECT_EQ(h.res(rid).buyerFailures, 1);
        EXPECT_EQ(h.GetInfo({}).totalTrades, 0u);
    }
    {   // right seller, but the reservation expects one micro-USDT more than was sent
        H h; sint64 qid; uint64 required;
        uint64 rid = realSetup(h, REAL_TO, REAL_FROM, 8432681355ULL, qid, required);
        ASSERT_EQ(required, 8432681357ULL);
        h.notify(qid, ORACLE_QUERY_STATUS_SUCCESS, realUsdt0Reply());
        ASSERT_TRUE(h.resExists(rid));
        EXPECT_EQ(h.res(rid).buyerFailures, 1);
    }
    {   // right seller and amount, but the reservation was made for a different buyer address
        H h; sint64 qid; uint64 required;
        uint64 rid = realSetup(h, REAL_TO, BUYER_EVM, 8432681354ULL, qid, required);
        h.notify(qid, ORACLE_QUERY_STATUS_SUCCESS, realUsdt0Reply());
        ASSERT_TRUE(h.resExists(rid));
        EXPECT_EQ(h.res(rid).buyerFailures, 1);
    }
}

// ------------------------------------------------------------- payment rails

TEST(QPIPE, RailRequiredOnTokensOffersAndRequests)
{
    H h;
    // a token needs a known rail
    QPIPE::RegisterTokenCandidate_input t{}; t.address = USDT_ARB; t.chainId = OI::EvmLogRead::ChainId::arbitrum; t.decimals = 6;
    t.rail = 0; EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);
    t.rail = 2; EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);   // no oracle for rail 2 yet
    h.forceToken(USDT_ARB, OI::EvmLogRead::ChainId::arbitrum, 6);
    EXPECT_EQ(h.GetTokens({}).tokens.get(0).rail, QPIPE_RAIL_EVM_LOG);

    // an offer on an unknown rail has no valid address format; QU is refunded
    QPIPE::CreateOffer_input co{}; co.sellerAddr = SELLER_EVM; co.price = 740000; co.minFill = 1000000; co.maxFill = 100000000000ULL; co.windowTicks = 1800; co.tokenMask = 1;
    sint64 before = bal(SELLER);
    co.rail = 2; EXPECT_EQ(h.CreateOffer(co, SELLER, 500000000).returnCode, QPIPE_ERR_ADDRESS);
    EXPECT_EQ(bal(SELLER), before - 100);              // refused: all back but the 100 QU action fee
    QPIPE::CreateBuyRequest_input br{}; br.buyerAddr = BUYER_EVM; br.price = 740000; br.quWanted = 100000000ULL; br.minFill = 1000000; br.maxFill = 100000000ULL; br.windowTicks = 1800; br.tokenMask = 1;
    br.rail = 0; EXPECT_EQ(h.CreateBuyRequest(br, BUYER, 1000000).returnCode, QPIPE_ERR_ADDRESS);

    // the reservation records its rail
    co.rail = QPIPE_RAIL_EVM_LOG;
    auto oo = h.CreateOffer(co, SELLER, 500000000); ASSERT_EQ(oo.returnCode, QPIPE_OK);
    EXPECT_EQ(h.GetOffer({oo.offerId}).offer.rail, QPIPE_RAIL_EVM_LOG);
    auto r = h.reserve(BUYER, BUYER_EVM, oo.offerId, 50000000ULL);
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    EXPECT_EQ(h.res(r.reservationId).rail, QPIPE_RAIL_EVM_LOG);
}

TEST(QPIPE, TokenMaskMustMatchRail)
{
    H h; h.setupTokens();                                   // tokens 0, 1: EVM
    // simulate a token added by a future upgrade on another rail
    QPIPE::Token future{}; future.address = evm(0x99); future.chainId = 1; future.decimals = 6; future.enabled = 1; future.rail = 2;
    h.s->tokens.set(2, future); h.s->tokenCount = 3;

    QPIPE::CreateOffer_input co{}; co.rail = QPIPE_RAIL_EVM_LOG; co.sellerAddr = SELLER_EVM; co.price = 740000; co.minFill = 1000000; co.maxFill = 100000000000ULL; co.windowTicks = 1800;
    co.tokenMask = 7; EXPECT_EQ(h.CreateOffer(co, SELLER, 500000000).returnCode, QPIPE_ERR_TOKEN);   // mixes rails
    co.tokenMask = 4; EXPECT_EQ(h.CreateOffer(co, SELLER, 500000000).returnCode, QPIPE_ERR_TOKEN);   // other rail only
    co.tokenMask = 3; auto oo = h.CreateOffer(co, SELLER, 500000000); EXPECT_EQ(oo.returnCode, QPIPE_OK);

    // even if an offer's mask somehow covered it, a reservation cannot pick a token of another rail
    QPIPE::Offer o; ASSERT_TRUE(h.s->offers.get(oo.offerId, o)); o.tokenMask = 7; h.s->offers.set(oo.offerId, o);
    EXPECT_EQ(h.reserve(BUYER, BUYER_EVM, oo.offerId, 50000000ULL, 2).returnCode, QPIPE_ERR_TOKEN);
    EXPECT_EQ(h.reserve(BUYER, BUYER_EVM, oo.offerId, 50000000ULL, 0).returnCode, QPIPE_OK);
}

TEST(QPIPE, EvmPaymentRefMustBeZeroPadded)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    QPIPE::SubmitPayment_input in{}; in.paymentRef = ref64(hash32(1)); in.reservationId = r.reservationId; in.paymentIndex = 1;
    in.paymentRef.set(40, 1);                               // junk after the 32-byte tx hash would make a second key for the same payment
    sint64 before = bal(BUYER);
    auto sp = h.SubmitPayment(in, BUYER, 2100);
    EXPECT_EQ(sp.returnCode, QPIPE_ERR_INVALID_INPUT);
    EXPECT_EQ(bal(BUYER), before - 100);                          // fee refunded
    EXPECT_EQ(chain().queries.size(), 0u);
    in.paymentRef.set(40, 0);
    EXPECT_EQ(h.SubmitPayment(in, BUYER, 2100).returnCode, QPIPE_OK);
}

TEST(QPIPE, ReplayKeyIncludesRail)
{
    H h;
    sint64 qid; uint64 required;
    realSetup(h, REAL_TO, REAL_FROM, 8432681354ULL, qid, required);
    h.notify(qid, ORACLE_QUERY_STATUS_SUCCESS, realUsdt0Reply());
    QPIPE::IsPaymentUsed_input u{}; u.paymentRef = ref64(wordFromHex(REAL_TX)); u.chainId = OI::EvmLogRead::ChainId::arbitrum; u.paymentIndex = 1;
    u.rail = QPIPE_RAIL_EVM_LOG; EXPECT_TRUE(h.IsPaymentUsed(u).used);
    u.rail = 2; EXPECT_FALSE(h.IsPaymentUsed(u).used);      // same bytes on another rail are a different payment
    u.rail = QPIPE_RAIL_EVM_LOG; u.chainId = OI::EvmLogRead::ChainId::base; EXPECT_FALSE(h.IsPaymentUsed(u).used);
}

// Second replay layer: a payment recorded as used after SubmitPayment but before the oracle answers
// (a race between two reservations, or a future rail without a pair lock) must not settle again.
TEST(QPIPE, ReplayCheckedAgainWhenOracleAnswers)
{
    H h;
    sint64 qid; uint64 required;
    uint64 rid = realSetup(h, REAL_TO, REAL_FROM, 8432681354ULL, qid, required);
    QPIPE::PaymentKeyData kd; memset(&kd, 0, sizeof(kd));
    kd.paymentRef = ref64(wordFromHex(REAL_TX)); kd.rail = QPIPE_RAIL_EVM_LOG; kd.chainId = OI::EvmLogRead::ChainId::arbitrum; kd.paymentIndex = 1;
    QpiCtx q{NULL_ID, 0};
    h.s->usedPayments.set(q.K12(kd), 1);                   // someone else settled this exact payment meanwhile
    h.notify(qid, ORACLE_QUERY_STATUS_SUCCESS, realUsdt0Reply());
    ASSERT_TRUE(h.resExists(rid));                          // not settled
    EXPECT_EQ(h.res(rid).buyerFailures, 1);
    EXPECT_EQ(h.GetInfo({}).totalTrades, 0u);
}

// ------------------------------------------------------------- governance (no admin)

static const id SH_A = ID(_S, _H, _A), SH_B = ID(_S, _H, _B), SH_C = ID(_S, _H, _C), LATECOMER = ID(_L, _A, _T, _E);
static void giveShares(sint64 a = 300, sint64 b = 200, sint64 c = 176)   // 676 in total
{
    chain().shares.clear(); chain().shares[SH_A] = a; chain().shares[SH_B] = b; chain().shares[SH_C] = c;
}
static Word wordFromAddr(const char* hex40)  // "0x" + 40 hex chars -> right-aligned word
{
    Word w; w.setAll(0);
    for (int i = 0; i < 20; i++) { unsigned v; sscanf(hex40 + 2 + 2 * i, "%2x", &v); w.set(12 + i, (uint8)v); }
    return w;
}
static bool sameWord(const Word& a, const Word& b) { for (int i = 0; i < 32; i++) if (a.get(i) != b.get(i)) return false; return true; }

// ------------------------------------------------------------------ EIP-3009 payment binding

static Array<uint8, 32> nonceBytes(uint8 fill) { Array<uint8, 32> n; for (int i = 0; i < 32; i++) n.set(i, (uint8)(fill + i)); return n; }

// Regression for the old-payment attack: an attacker names someone else's EVM address as the paying
// address, sizes the trade so the required amount equals an old, unrelated transfer from that address
// to the seller, and submits the old transaction. The log before an ordinary transfer is not this
// reservation's AuthorizationUsed, so nothing settles.
TEST(QPIPE, OldUnrelatedTransferCannotBeClaimed)
{
    H h; h.setupTokens(); h.autoAuth = false;
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    const uint64 oldAmount = 25123456ULL;                                  // the victim paid the seller this last month
    const uint64 tag = 1 + (1 % 9999);                                     // first reservation: predictable tag
    const uint64 qu = ((oldAmount - tag) * 1000000ULL + 739999ULL) / 740000ULL;
    QPIPE::Reserve_input in{}; in.buyerAddr = BUYER_EVM; in.offerId = off; in.quAmount = qu; in.tokenIndex = 0;
    auto r = h.Reserve(in, ATTACKER, 1000000);
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    ASSERT_EQ(r.requiredMicro, oldAmount);                                 // the amount trick still lines up...
    sint64 a0 = bal(ATTACKER);
    auto sp = h.submit(ATTACKER, r.reservationId, 777, 5);
    ASSERT_EQ(sp.returnCode, QPIPE_OK);
    // ...but log 4 of the old transaction is something else (here: another Transfer), and log 5 is the old payment
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, SELLER2_EVM, SELLER_EVM, 1000000, 6));
    h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, oldAmount, 6));
    ASSERT_TRUE(h.resExists(r.reservationId));
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, 1);
    EXPECT_EQ(bal(ATTACKER), a0 - 2100);                                   // no QU for a payment they never made, just the proof fee
    EXPECT_EQ(h.GetInfo({}).totalTrades, 0u);
    // the same with the authorization log missing entirely (the old transfer was log 0 of its tx)
    sp = h.submit(ATTACKER, r.reservationId, 778, 1);
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, oldAmount, 6));
    h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, codeOnly(OI::EvmLogRead::RESULT_LOG_INDEX_OUT_OF_RANGE));
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, 2);
    EXPECT_EQ(bal(ATTACKER), a0 - 4200);
}

// Real signed USDC payment on Base (20 Nov 2026), read through Qubic's oracle from sergey.live:
// tx 0xb9f11147…34c2a. Log 0 AuthorizationUsed (query 197617372343828480), log 1 Transfer of 0.10 USDC
// (query 197617572059807744), both answered in 6 ticks. The bytes below are the oracle's replies.
static const char* SIGNED_TX = "b9f11147bef1ffcf967af648030879aef6aa521c05a0cc5f9d40aeb741734c2a";
static const Word SIGNED_FROM  = wordFromHex("00000000000000000000000025fc5b245e163c57a4985759205b0dd12569dff6");
static const Word SIGNED_TO    = wordFromHex("00000000000000000000000076601fbb6b6f4aed9f2cd1406cf79d0c119e2ce8");
static const Word SIGNED_NONCE = wordFromHex("3ca7e09163b916c0c39353aceb072c8ad0e6e9971cff42162439d067587b9de4");
static OI::EvmLogRead::OracleReply realSignedAuthReply() { return authLog(BASE_USDC, SIGNED_FROM, SIGNED_NONCE); }
static OI::EvmLogRead::OracleReply realSignedTransferReply()
{
    OI::EvmLogRead::OracleReply r = transferLog(BASE_USDC, SIGNED_FROM, SIGNED_TO, 100000, 6);   // 0x186a0
    return r;
}
// The real payment was signed before any reservation existed, so here the reservation's nonce and amount
// are set to the ones it was signed with. Everything else is the real oracle bytes on the real path.
TEST(QPIPE, RealSignedUsdcPaymentSettles)
{
    H h(true); h.autoAuth = false;                          // launch whitelist: token 2 is USDC on Base
    uint64 rid;
    QPIPE::Reservation r;
    {
        QPIPE::CreateOffer_input co{}; co.rail = QPIPE_RAIL_EVM_LOG; co.sellerAddr = SIGNED_TO; co.price = 1000000; co.minFill = 1000000; co.maxFill = 100000000000ULL; co.windowTicks = 1800; co.tokenMask = (uint16)(1u << 2);
        auto oo = h.CreateOffer(co, SELLER, 10000000000LL); ASSERT_EQ(oo.returnCode, QPIPE_OK);
        QPIPE::Reserve_input in{}; in.buyerAddr = SIGNED_FROM; in.offerId = oo.offerId; in.quAmount = 1000000; in.tokenIndex = 2;
        auto rs = h.Reserve(in, BUYER, 100000); ASSERT_EQ(rs.returnCode, QPIPE_OK);
        rid = rs.reservationId;
    }
    ASSERT_TRUE(h.s->reservations.get(rid, r));
    r.authNonce = SIGNED_NONCE; r.requiredMicro = 100000; h.s->reservations.set(rid, r);
    QPIPE::SubmitPayment_input sp{}; sp.reservationId = rid; sp.paymentIndex = 1; sp.paymentRef = ref64(wordFromHex(SIGNED_TX));
    auto so = h.SubmitPayment(sp, BUYER, 2100);
    ASSERT_EQ(so.returnCode, QPIPE_OK);
    EXPECT_EQ(chain().queries[chain().queries.size() - 2].query.logIndex, 0u);     // asks for log 0: the authorization
    EXPECT_EQ(chain().queries.back().query.logIndex, 1u);                          // and log 1: the transfer
    EXPECT_EQ(chain().queries.back().query.chainId, OI::EvmLogRead::ChainId::base);
    h.notifyRaw(so.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, realSignedAuthReply());
    h.notifyRaw(so.queryId, ORACLE_QUERY_STATUS_SUCCESS, realSignedTransferReply());
    EXPECT_FALSE(h.resExists(rid));                                                // settled
    EXPECT_EQ(h.GetInfo({}).totalTrades, 1u);
}

// The same real payment, but the reservation keeps the nonce the contract generated for it: the payment
// wasn't signed for this reservation, so it is refused even though signer, payee and amount all match.
TEST(QPIPE, RealSignedPaymentForAnotherReservationIsRefused)
{
    H h(true); h.autoAuth = false;
    uint64 rid;
    QPIPE::CreateOffer_input co{}; co.rail = QPIPE_RAIL_EVM_LOG; co.sellerAddr = SIGNED_TO; co.price = 1000000; co.minFill = 1000000; co.maxFill = 100000000000ULL; co.windowTicks = 1800; co.tokenMask = (uint16)(1u << 2);
    auto oo = h.CreateOffer(co, SELLER, 10000000000LL); ASSERT_EQ(oo.returnCode, QPIPE_OK);
    QPIPE::Reserve_input in{}; in.buyerAddr = SIGNED_FROM; in.offerId = oo.offerId; in.quAmount = 1000000; in.tokenIndex = 2;
    auto rs = h.Reserve(in, ATTACKER, 100000); ASSERT_EQ(rs.returnCode, QPIPE_OK);
    rid = rs.reservationId;
    QPIPE::Reservation r; ASSERT_TRUE(h.s->reservations.get(rid, r));
    r.requiredMicro = 100000; h.s->reservations.set(rid, r);                       // even with the amount lined up
    QPIPE::SubmitPayment_input sp{}; sp.reservationId = rid; sp.paymentIndex = 1; sp.paymentRef = ref64(wordFromHex(SIGNED_TX));
    auto so = h.SubmitPayment(sp, ATTACKER, 2100);
    ASSERT_EQ(so.returnCode, QPIPE_OK);
    h.notifyRaw(so.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, realSignedAuthReply());
    h.notifyRaw(so.queryId, ORACLE_QUERY_STATUS_SUCCESS, realSignedTransferReply());
    ASSERT_TRUE(h.resExists(rid));
    EXPECT_EQ(h.res(rid).buyerFailures, 1);
    EXPECT_EQ(h.GetInfo({}).totalTrades, 0u);
}

TEST(QPIPE, AuthorizationMustCarryThisReservationsNonceSignerAndToken)
{
    H h; h.setupTokens(); h.autoAuth = false;
    h.s->params.maxBuyerFailures = 20;
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    const auto nonce = h.res(r.reservationId).authNonce;
    const auto good = transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6);
    struct Case { const char* what; OI::EvmLogRead::OracleReply auth; } cases[] = {
        { "old EIP-3009 payment with another nonce", authLog(USDT_ARB, BUYER_EVM, nonceBytes(0x11)) },
        { "signed by someone else",                   authLog(USDT_ARB, ATTACKER_EVM, nonce) },
        { "emitted by a fake token contract",         authLog(evm(0x99), BUYER_EVM, nonce) },
        { "emitted by another whitelisted token",     authLog(USDT_BSC, BUYER_EVM, nonce) },
    };
    uint64 txn = 300;
    int expected = 0;
    for (auto& c : cases)
    {
        auto sp = h.submit(BUYER, r.reservationId, txn++, 2);
        ASSERT_EQ(sp.returnCode, QPIPE_OK) << c.what;
        h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, c.auth);
        h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, good);
        ASSERT_TRUE(h.resExists(r.reservationId)) << c.what << " settled";
        EXPECT_EQ(h.res(r.reservationId).buyerFailures, ++expected) << c.what;
    }
    // a wrong event signature, extra data or a wrong topic count
    auto bad = authLog(USDT_ARB, BUYER_EVM, nonce); bad.topics.set(0, 0x00);
    auto sp = h.submit(BUYER, r.reservationId, txn++, 2);
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, bad); h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, good);
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, ++expected);
    bad = authLog(USDT_ARB, BUYER_EVM, nonce); bad.dataLen = 32;
    sp = h.submit(BUYER, r.reservationId, txn++, 2);
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, bad); h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, good);
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, ++expected);
    bad = authLog(USDT_ARB, BUYER_EVM, nonce); bad.topicCount = 2;
    sp = h.submit(BUYER, r.reservationId, txn++, 2);
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, bad); h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, good);
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, ++expected);
    // the real thing settles
    sp = h.submit(BUYER, r.reservationId, txn++, 2);
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, nonce));
    h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, good);
    EXPECT_FALSE(h.resExists(r.reservationId));
}

TEST(QPIPE, BothHalvesNeededInEitherOrder)
{
    H h; h.setupTokens(); h.autoAuth = false;
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    auto res = h.res(r.reservationId);
    auto sp = h.submit(BUYER, r.reservationId, 1, 4);
    ASSERT_EQ(sp.returnCode, QPIPE_OK);
    EXPECT_EQ(chain().queries[chain().queries.size() - 2].query.logIndex, 3u);       // authorization query: log 3
    EXPECT_EQ(chain().queries.back().query.logIndex, 4u);                            // transfer query: log 4
    h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    ASSERT_TRUE(h.resExists(r.reservationId));                                       // the Transfer alone settles nothing
    EXPECT_EQ(h.res(r.reservationId).status, QPIPE_RES_VERIFYING);
    EXPECT_EQ(h.submit(BUYER, r.reservationId, 2, 4).returnCode, QPIPE_ERR_WRONG_STATE);
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, res.authNonce));
    EXPECT_FALSE(h.resExists(r.reservationId));                                      // both checked out
    // a late duplicate notification changes nothing
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, res.authNonce));
    EXPECT_EQ(h.GetInfo({}).totalTrades, 1u);
}

TEST(QPIPE, OracleFailureOnEitherHalfIsNeverCounted)
{
    for (int failAuth = 0; failAuth < 2; failAuth++)
    {
        H h; h.setupTokens(); h.autoAuth = false;
        uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
        auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
        auto nonce = h.res(r.reservationId).authNonce;
        auto good = transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6);
        auto sp = h.submit(BUYER, r.reservationId, 1);
        if (failAuth) { h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_TIMEOUT, codeOnly(0)); h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, good); }
        else { h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, nonce)); h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_UNRESOLVABLE, codeOnly(0)); }
        ASSERT_TRUE(h.resExists(r.reservationId));
        EXPECT_EQ(h.res(r.reservationId).buyerFailures, 0) << "failAuth " << failAuth;
        EXPECT_EQ(h.res(r.reservationId).status, QPIPE_RES_RESERVED);
        chain().tick += 1800 + 3000;                                                 // held for the buyer past the window
        EXPECT_EQ(h.ExpireReservation({r.reservationId}, KEEPER).returnCode, QPIPE_ERR_NOT_EXPIRED);
        sp = h.submit(BUYER, r.reservationId, 1);                                    // same payment, retried
        h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, nonce));
        h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, good);
        EXPECT_FALSE(h.resExists(r.reservationId));
    }
}

TEST(QPIPE, LostHalfReopensTheReservation)
{
    H h; h.setupTokens(); h.autoAuth = false;
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    auto nonce = h.res(r.reservationId).authNonce;
    auto sp = h.submit(BUYER, r.reservationId, 1);
    h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    chain().queryStatus.erase(sp.authQueryId);                                       // the authorization query is dropped at epoch end
    chain().tick += 99999;
    EXPECT_EQ(h.ExpireReservation({r.reservationId}, KEEPER).returnCode, QPIPE_INFO_REVERTED);
    EXPECT_EQ(h.res(r.reservationId).status, QPIPE_RES_RESERVED);
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, 0);
    // a stale reply for the dropped query is ignored
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, nonce));
    EXPECT_TRUE(h.resExists(r.reservationId));
    sp = h.submit(BUYER, r.reservationId, 1);
    ASSERT_EQ(sp.returnCode, QPIPE_OK);
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, nonce));
    h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(h.resExists(r.reservationId));
}

TEST(QPIPE, SecondQueryRefusedResolvesAsOracleFailure)
{
    H h; h.setupTokens(); h.autoAuth = false;
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    auto nonce = h.res(r.reservationId).authNonce;
    chain().oracleAcceptsBeforeReject = 1;                                           // the authorization query goes out, the transfer query doesn't
    sint64 b0 = bal(BUYER);
    auto sp = h.submit(BUYER, r.reservationId, 1);
    ASSERT_EQ(sp.returnCode, QPIPE_OK);
    EXPECT_EQ(sp.queryId, NULL_INDEX);
    EXPECT_EQ(b0 - bal(BUYER), 1000 + 100);                                                             // only the query that went out is paid for
    chain().oracleAcceptsBeforeReject = -1;
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, nonce));
    EXPECT_EQ(h.res(r.reservationId).status, QPIPE_RES_RESERVED);
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, 0);
    // when the very first query is refused, everything is refunded
    chain().oracleRejects = true;
    b0 = bal(BUYER);
    EXPECT_EQ(h.submit(BUYER, r.reservationId, 1).returnCode, QPIPE_ERR_ORACLE);
    EXPECT_EQ(bal(BUYER), b0);
}

TEST(QPIPE, ProofRulesAndNonces)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r1 = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    auto r2 = h.reserve(ATTACKER, ATTACKER_EVM, off, 50000000ULL);
    auto n1 = h.res(r1.reservationId).authNonce, n2 = h.res(r2.reservationId).authNonce;
    bool same = true, zero = true;
    for (int i = 0; i < 32; i++) { if (n1.get(i) != n2.get(i)) same = false; if (n1.get(i) != 0) zero = false; }
    EXPECT_FALSE(same);                                                              // every reservation gets its own nonce
    EXPECT_FALSE(zero);
    sint64 b0 = bal(BUYER);
    EXPECT_EQ(h.submit(BUYER, r1.reservationId, 1, 0).returnCode, QPIPE_ERR_INVALID_INPUT);       // the Transfer can't be log 0
    EXPECT_EQ(h.submit(BUYER, r1.reservationId, 1, 1, 1000).returnCode, QPIPE_ERR_FEE);          // two queries: 2,000 QU
    EXPECT_EQ(bal(BUYER), b0 - 200);                                                       // both refunded
}

// QU sent to the contract by mistake (a plain transfer, not a procedure call) goes straight back.
TEST(QPIPE, PlainTransferToContractIsReturned)
{
    H h(true);
    sint64 b0 = bal(BUYER), c0 = chain().balances[MOCK_CONTRACT_ID], f0 = h.s->pendingFees;
    h.incoming(BUYER, 5000000000LL, TransferType::standardTransaction);
    EXPECT_EQ(bal(BUYER), b0);                                       // all of it back
    EXPECT_EQ(chain().balances[MOCK_CONTRACT_ID], c0);
    EXPECT_EQ(h.s->pendingFees, f0);
    // QU from another contract isn't bounced (no ping-pong); it joins the fee pool, never stranded
    h.incoming(SELLER, 700, TransferType::qpiTransfer);
    h.incoming(SELLER, 300, TransferType::revenueDonation);
    EXPECT_EQ(h.s->pendingFees, f0 + 1000);
    // procedure payments are handled by the procedures themselves, not here
    h.incoming(SELLER, 50, TransferType::procedureTransaction);
    EXPECT_EQ(h.s->pendingFees, f0 + 1000);
}

// ============================================================== market price: floating prices and price guards

static QPIPE::CreateOffer_input mktOffer(uint8 mode, uint64 price, sint64 margin, uint64 lo, uint64 hi, uint16 mask = (uint16)(1u << 2))
{
    QPIPE::CreateOffer_input co{}; co.rail = QPIPE_RAIL_EVM_LOG; co.sellerAddr = SELLER_EVM; co.minFill = 1000000; co.maxFill = 100000000000ULL;
    co.windowTicks = 1800; co.tokenMask = mask; co.priceMode = mode; co.price = price; co.marginBps = margin; co.guardLow = lo; co.guardHigh = hi;
    return co;
}
static QPIPE::Reserve_output mktReserve(H& h, uint64 offerId, uint8 buyerTag, const id& buyer, uint64 qu = 1000000000ULL)
{
    QPIPE::Reserve_input in{}; in.buyerAddr = evm(buyerTag); in.offerId = offerId; in.quAmount = qu; in.tokenIndex = 2;
    return h.Reserve(in, buyer, 100000000);
}

// The subscription costs the Price oracle's fee for a 1-minute period, is paid by the caller (or the fee
// pool when the caller sends nothing), is fixed to QUBIC/USDT, runs once per epoch and is refunded on failure.
TEST(QPIPE, PriceFeedSubscriptionPaysOncePerEpoch)
{
    H h(true);
    const sint64 fee = 10000;
    sint64 b0 = bal(KEEPER);
    EXPECT_EQ(h.SubscribePriceFeed({}, KEEPER, fee - 1).returnCode, QPIPE_ERR_FEE);
    EXPECT_EQ(bal(KEEPER), b0);
    auto o = h.SubscribePriceFeed({}, KEEPER, fee + 500);
    ASSERT_EQ(o.returnCode, QPIPE_OK);
    EXPECT_EQ(bal(KEEPER), b0 - fee);                                                  // excess refunded
    ASSERT_EQ(chain().subscriptions.size(), 1u);
    const auto& sub = chain().subscriptions[0];
    EXPECT_EQ(sub.periodMs, QPIPE_PRICE_FEED_PERIOD_MS);
    EXPECT_TRUE(sub.q.oracle == OI::Price::getMexcOracleId());
    EXPECT_TRUE(sub.q.currency1 == id(QPIPE_ID_QUBIC, 0, 0, 0));
    EXPECT_TRUE(sub.q.currency2 == id(QPIPE_ID_USDT, 0, 0, 0));
    EXPECT_EQ(h.GetMarketPrice({}).subscriptionId, o.subscriptionId);
    EXPECT_EQ(h.SubscribePriceFeed({}, KEEPER, fee).returnCode, QPIPE_ERR_WRONG_STATE);  // one per epoch
    EXPECT_EQ(bal(KEEPER), b0 - fee - 100);                                // the refused second call keeps the action fee
    h.beginEpoch();                                                                    // subscriptions end with the epoch
    EXPECT_EQ(h.GetMarketPrice({}).subscriptionId, -1);
    // a call with no QU is paid from the fee pool when it can cover it
    h.s->pendingFees = 15000; chain().balances[MOCK_CONTRACT_ID] += 15000;
    ASSERT_EQ(h.SubscribePriceFeed({}, KEEPER, 0).returnCode, QPIPE_OK);
    EXPECT_EQ(h.s->pendingFees, 5000);
    h.beginEpoch();
    EXPECT_EQ(h.SubscribePriceFeed({}, KEEPER, 0).returnCode, QPIPE_ERR_FEE);          // pool too small now
    // a refused subscription gives the fee back to whoever paid it
    chain().subscribeRejects = true;
    sint64 b1 = bal(KEEPER);
    EXPECT_EQ(h.SubscribePriceFeed({}, KEEPER, fee).returnCode, QPIPE_ERR_ORACLE);
    EXPECT_EQ(bal(KEEPER), b1);
    h.s->pendingFees = 20000; chain().balances[MOCK_CONTRACT_ID] += 15000;
    EXPECT_EQ(h.SubscribePriceFeed({}, KEEPER, 0).returnCode, QPIPE_ERR_ORACLE);
    EXPECT_EQ(h.s->pendingFees, 20000);
    EXPECT_EQ(h.s->priceSubscriptionId, -1);
}

// QUBIC = USDT * numerator / denominator becomes micro-USDT per 1M QU; bad, failed or foreign replies are ignored.
TEST(QPIPE, PriceFeedConvertsRepliesAndIgnoresBadOnes)
{
    H h(true);
    ASSERT_EQ(h.SubscribePriceFeed({}, KEEPER, 10000).returnCode, QPIPE_OK);
    h.priceReply(3936, 10000000000LL);                         // 1 QUBIC = 0.0000003936 USDT
    EXPECT_EQ(h.GetMarketPrice({}).price, 393600u);             // 0.3936 USDT per 1M QU
    EXPECT_TRUE(h.GetMarketPrice({}).fresh);
    h.priceReply(3936000000LL, 10000000000000000LL);            // same rate, huge denominator: scaled down exactly
    EXPECT_EQ(h.s->marketPrice, 393600u);
    const uint32 t0 = h.s->marketPriceTick;
    chain().tick += 5;
    h.priceReply(0, 5); h.priceReply(5, 0); h.priceReply(-1, 5);
    h.priceReply(1, 1);                                         // 1 USDT per QU: beyond QPIPE_MAX_PRICE
    h.priceReply(1, 100000000000000000LL);                     // rounds to 0 per 1M QU: unusable
    h.priceReply(5000, 10000000000LL, ORACLE_QUERY_STATUS_TIMEOUT);
    h.priceReply(5000, 10000000000LL, ORACLE_QUERY_STATUS_SUCCESS, 999);   // not our subscription
    EXPECT_EQ(h.s->marketPrice, 393600u);
    EXPECT_EQ(h.s->marketPriceTick, t0);
    chain().tick = t0 + (uint32)h.s->params.maxPriceAgeTicks;
    EXPECT_TRUE(h.GetMarketPrice({}).fresh);
    chain().tick++;
    EXPECT_FALSE(h.GetMarketPrice({}).fresh);                   // ages out
}

// A floating offer sells at market * (1 + margin), recalculated at each reservation, never below its floor.
TEST(QPIPE, FloatingOfferFollowsTheMarketAboveItsFloor)
{
    H h(true);
    h.setMarket(400000);
    auto oo = h.CreateOffer(mktOffer(QPIPE_PRICE_FLOATING, 0, 500, 0, 0), SELLER, 10000000000LL);
    ASSERT_EQ(oo.returnCode, QPIPE_OK);
    auto r1 = mktReserve(h, oo.offerId, 0x81, BUYER);
    ASSERT_EQ(r1.returnCode, QPIPE_OK);
    EXPECT_EQ(r1.price, 420000u);                                                       // +5%
    EXPECT_EQ(r1.requiredMicro, 1000u * 420000u + 1 + r1.reservationId % QPIPE_TAG_MODULUS);
    h.setMarket(1000000);
    auto r2 = mktReserve(h, oo.offerId, 0x82, ATTACKER);
    ASSERT_EQ(r2.returnCode, QPIPE_OK);
    EXPECT_EQ(r2.price, 1050000u);
    EXPECT_EQ(h.res(r1.reservationId).requiredMicro, r1.requiredMicro);                 // earlier reservation keeps its price
    // floor
    auto of = h.CreateOffer(mktOffer(QPIPE_PRICE_FLOATING, 900000, -1000, 0, 0), SELLER2, 10000000000LL);
    ASSERT_EQ(of.returnCode, QPIPE_OK);
    EXPECT_EQ(mktReserve(h, of.offerId, 0x83, BUYER).price, 900000u);                   // 1,000,000 - 10% = 900,000
    h.setMarket(500000);
    EXPECT_EQ(mktReserve(h, of.offerId, 0x84, ATTACKER).price, 900000u);                // 450,000 is below the floor
}

// No fresh price: floating and guarded offers can't be taken (bond refunded); fixed, unguarded ones never need the feed.
TEST(QPIPE, MarketPricedTradesNeedAFreshPrice)
{
    H h(true);
    auto fl = h.CreateOffer(mktOffer(QPIPE_PRICE_FLOATING, 0, 0, 0, 0), SELLER, 10000000000LL);
    auto gd = h.CreateOffer(mktOffer(QPIPE_PRICE_FIXED, 400000, 0, 0, 500000), SELLER2, 10000000000LL);
    QPIPE::CreateOffer_input fx = mktOffer(QPIPE_PRICE_FIXED, 400000, 0, 0, 0); fx.sellerAddr = evm(0x91);
    auto fo = h.CreateOffer(fx, KEEPER, 10000000000LL);
    ASSERT_EQ(fl.returnCode, QPIPE_OK); ASSERT_EQ(gd.returnCode, QPIPE_OK); ASSERT_EQ(fo.returnCode, QPIPE_OK);
    sint64 b0 = bal(BUYER);
    EXPECT_EQ(mktReserve(h, fl.offerId, 0x81, BUYER).returnCode, QPIPE_ERR_PRICE_STALE);
    EXPECT_EQ(mktReserve(h, gd.offerId, 0x81, BUYER).returnCode, QPIPE_ERR_PRICE_STALE);
    EXPECT_EQ(bal(BUYER), b0 - 200);
    EXPECT_EQ(mktReserve(h, fo.offerId, 0x81, BUYER).returnCode, QPIPE_OK);           // fixed: no feed needed
    h.setMarket(400000);
    EXPECT_EQ(mktReserve(h, fl.offerId, 0x82, BUYER).returnCode, QPIPE_OK);
    chain().tick += (uint32)h.s->params.maxPriceAgeTicks + 1;
    EXPECT_EQ(mktReserve(h, gd.offerId, 0x83, BUYER).returnCode, QPIPE_ERR_PRICE_STALE);  // aged out
}

// Guards: an offer guarded by guardHigh is a stop-loss (dormant until the market falls to it); guardLow
// keeps a buy request from paying a fixed price after a crash. Guards combine with floating prices.
TEST(QPIPE, PriceGuardsWorkAsStopLossAndCrashProtection)
{
    H h(true);
    h.setMarket(400000);
    auto stop = h.CreateOffer(mktOffer(QPIPE_PRICE_FIXED, 300000, 0, 0, 350000), SELLER, 10000000000LL);
    ASSERT_EQ(stop.returnCode, QPIPE_OK);
    EXPECT_EQ(mktReserve(h, stop.offerId, 0x81, BUYER).returnCode, QPIPE_ERR_PRICE_GUARD);   // market above the trigger
    h.setMarket(340000);
    auto r = mktReserve(h, stop.offerId, 0x81, BUYER);
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    EXPECT_EQ(r.price, 300000u);
    // stop-loss that sells at market -1%, never below 250,000
    QPIPE::CreateOffer_input sm = mktOffer(QPIPE_PRICE_FLOATING, 250000, -100, 0, 350000); sm.sellerAddr = SELLER2_EVM;
    auto so = h.CreateOffer(sm, SELLER2, 10000000000LL);
    ASSERT_EQ(so.returnCode, QPIPE_OK);
    EXPECT_EQ(mktReserve(h, so.offerId, 0x82, ATTACKER).price, 336600u);
    // buy request at a fixed 400,000 that refuses fills once the market is below 380,000
    QPIPE::CreateBuyRequest_input br{}; br.rail = QPIPE_RAIL_EVM_LOG; br.buyerAddr = BUYER_EVM; br.price = 400000; br.quWanted = 10000000000ULL;
    br.minFill = 1000000; br.maxFill = 10000000000ULL; br.windowTicks = 1800; br.tokenMask = (uint16)(1u << 2); br.guardLow = 380000;
    auto rq = h.CreateBuyRequest(br, BUYER, 100000000);
    ASSERT_EQ(rq.returnCode, QPIPE_OK);
    QPIPE::FillBuyRequest_input fi{}; fi.requestId = rq.requestId; fi.sellerAddr = evm(0x93); fi.quAmount = 1000000000ULL; fi.tokenIndex = 2;
    EXPECT_EQ(h.FillBuyRequest(fi, KEEPER, 1100000000LL).returnCode, QPIPE_ERR_PRICE_GUARD);
    h.setMarket(390000);
    auto f = h.FillBuyRequest(fi, KEEPER, 1100000000LL);
    ASSERT_EQ(f.returnCode, QPIPE_OK);
    EXPECT_EQ(f.price, 400000u);
}

// A floating buy request pays market * (1 + margin), never above its ceiling.
TEST(QPIPE, FloatingBuyRequestStaysUnderItsCeiling)
{
    H h(true);
    h.setMarket(400000);
    QPIPE::CreateBuyRequest_input br{}; br.rail = QPIPE_RAIL_EVM_LOG; br.buyerAddr = BUYER_EVM; br.priceMode = QPIPE_PRICE_FLOATING;
    br.marginBps = 200; br.price = 500000; br.quWanted = 10000000000ULL; br.minFill = 1000000; br.maxFill = 10000000000ULL;
    br.windowTicks = 1800; br.tokenMask = (uint16)(1u << 2);
    auto rq = h.CreateBuyRequest(br, BUYER, 100000000);
    ASSERT_EQ(rq.returnCode, QPIPE_OK);
    QPIPE::FillBuyRequest_input fi{}; fi.requestId = rq.requestId; fi.sellerAddr = evm(0x93); fi.quAmount = 1000000000ULL; fi.tokenIndex = 2;
    auto f1 = h.FillBuyRequest(fi, SELLER, 1100000000LL);
    ASSERT_EQ(f1.returnCode, QPIPE_OK);
    EXPECT_EQ(f1.price, 408000u);
    h.setMarket(600000);
    fi.sellerAddr = evm(0x94);
    auto f2 = h.FillBuyRequest(fi, SELLER2, 1100000000LL);
    ASSERT_EQ(f2.returnCode, QPIPE_OK);
    EXPECT_EQ(f2.price, 500000u);                                                       // 612,000 capped at the ceiling
}

// Pricing settings are checked at creation; market features need USD tokens because the feed is QUBIC/USDT.
TEST(QPIPE, MarketPricingSettingsAreValidated)
{
    H h(true);
    struct C { uint8 mode; uint64 price; sint64 margin; uint64 lo, hi; uint16 mask; uint8 rc; } cases[] = {
        {QPIPE_PRICE_FLOATING, 0, 0, 0, 0, (uint16)(1u << 7), QPIPE_ERR_TOKEN},               // EURC: no EUR feed
        {QPIPE_PRICE_FIXED, 400000, 0, 0, 500000, (uint16)(1u << 7), QPIPE_ERR_TOKEN},         // guard on EURC
        {QPIPE_PRICE_FIXED, 400000, 0, 0, 0, (uint16)(1u << 7), QPIPE_OK},                     // fixed EURC is fine
        {QPIPE_PRICE_FLOATING, 0, QPIPE_MAX_MARGIN_BPS + 1, 0, 0, (uint16)(1u << 2), QPIPE_ERR_INVALID_INPUT},
        {QPIPE_PRICE_FLOATING, 0, -QPIPE_MAX_MARGIN_BPS - 1, 0, 0, (uint16)(1u << 2), QPIPE_ERR_INVALID_INPUT},
        {QPIPE_PRICE_FLOATING, 0, -QPIPE_MAX_MARGIN_BPS, 0, 0, (uint16)(1u << 2), QPIPE_OK},
        {QPIPE_PRICE_FIXED, 400000, 5, 0, 0, (uint16)(1u << 2), QPIPE_ERR_INVALID_INPUT},      // margin on a fixed price
        {QPIPE_PRICE_FIXED, 0, 0, 0, 0, (uint16)(1u << 2), QPIPE_ERR_INVALID_INPUT},           // fixed needs a price
        {QPIPE_PRICE_FIXED, 400000, 0, 500000, 400000, (uint16)(1u << 2), QPIPE_ERR_INVALID_INPUT},  // low above high
        {QPIPE_PRICE_FIXED, 400000, 0, 0, QPIPE_MAX_PRICE + 1, (uint16)(1u << 2), QPIPE_ERR_INVALID_INPUT},
        {2, 400000, 0, 0, 0, (uint16)(1u << 2), QPIPE_ERR_INVALID_INPUT},                      // unknown mode
    };
    int n = 0;
    for (auto& c : cases)
    {
        QPIPE::CreateOffer_input co = mktOffer(c.mode, c.price, c.margin, c.lo, c.hi, c.mask); co.sellerAddr = evm((uint8)(0xA0 + n++));
        sint64 b0 = bal(SELLER);
        auto o = h.CreateOffer(co, SELLER, 10000000000LL);
        EXPECT_EQ(o.returnCode, c.rc) << "case " << n;
        if (c.rc != QPIPE_OK) EXPECT_EQ(bal(SELLER), b0 - 100) << "case " << n;               // refunded
    }
    QPIPE::CreateBuyRequest_input br{}; br.rail = QPIPE_RAIL_EVM_LOG; br.buyerAddr = BUYER_EVM; br.priceMode = QPIPE_PRICE_FLOATING;
    br.quWanted = 10000000000ULL; br.minFill = 1000000; br.maxFill = 10000000000ULL; br.windowTicks = 1800; br.tokenMask = (uint16)(1u << 6);
    EXPECT_EQ(h.CreateBuyRequest(br, BUYER, 100000000).returnCode, QPIPE_ERR_TOKEN);
    br.tokenMask = (uint16)(1u << 2); br.marginBps = 3000;
    EXPECT_EQ(h.CreateBuyRequest(br, BUYER, 100000000).returnCode, QPIPE_ERR_INVALID_INPUT);
    br.marginBps = 0;
    EXPECT_EQ(h.CreateBuyRequest(br, BUYER, 100000000).returnCode, QPIPE_OK);           // no ceiling needed
}

// Shareholders pick the price source; it applies from the next subscription.
TEST(QPIPE, PriceSourceIsChosenByVote)
{
    H h(true); giveShares();
    uint16 idx = h.propose(SH_A, QPIPE_GOV_PRICE_SOURCE, (sint64)QPIPE_PRICE_SOURCE_GATE_MEXC);
    ASSERT_NE(idx, INVALID_PROPOSAL_INDEX);
    ASSERT_TRUE(h.vote(SH_A, idx, 1)); ASSERT_TRUE(h.vote(SH_B, idx, 1)); ASSERT_TRUE(h.vote(SH_C, idx, 1));
    h.endEpoch(); h.beginEpoch();
    EXPECT_EQ(h.GetInfo({}).params.priceSource, QPIPE_PRICE_SOURCE_GATE_MEXC);
    ASSERT_EQ(h.SubscribePriceFeed({}, KEEPER, 10000).returnCode, QPIPE_OK);
    EXPECT_TRUE(chain().subscriptions.back().q.oracle == OI::Price::getGateMexcOracleId());
}

TEST(QPIPE, LaunchWhitelistIsFixedAndCorrect)
{
    H h(true);
    auto t = h.GetTokens({});
    ASSERT_EQ(t.tokenCount, 9u);                                    // native USDC and EURC: every token must support EIP-3009
    const uint8 U = QPIPE_CURRENCY_USD, E_ = QPIPE_CURRENCY_EUR;
    struct E { int idx; const char* addr; uint64 chain; uint8 dec; uint8 cur; } expect[] = {
        {0, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", 1, 6, U},       {1, "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", 42161, 6, U},
        {2, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 8453, 6, U},    {3, "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", 137, 6, U},
        {4, "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", 10, 6, U},      {5, "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E", 43114, 6, U},
        {6, "0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c", 1, 6, E_},      {7, "0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42", 8453, 6, E_},
        {8, "0xC891EB4cbdEFf6e073e859e987815Ed1505c2ACD", 43114, 6, E_} };
    for (auto& e : expect)
    {
        auto tok = t.tokens.get(e.idx);
        EXPECT_TRUE(sameWord(tok.address, wordFromAddr(e.addr))) << "token " << e.idx;
        EXPECT_EQ(tok.chainId, e.chain); EXPECT_EQ(tok.decimals, e.dec); EXPECT_EQ(tok.enabled, 1); EXPECT_EQ(tok.rail, QPIPE_RAIL_EVM_LOG);
        EXPECT_EQ(tok.currency, e.cur) << "token " << e.idx;
    }
    EXPECT_TRUE(sameWord(t.tokens.get(2).address, BASE_USDC));     // the token proven on mainnet by the oracle test
    EXPECT_EQ(h.GetInfo({}).proposalFee, QPIPE_DEFAULT_PROPOSAL_FEE);
}

// EURC (euro) and USDC (dollar) can't share an offer or buy request: each has one price.
TEST(QPIPE, OneOfferOneCurrency)
{
    H h(true);
    QPIPE::CreateOffer_input co{}; co.rail = QPIPE_RAIL_EVM_LOG; co.sellerAddr = SELLER_EVM; co.price = 740000; co.minFill = 1000000; co.maxFill = 100000000000ULL; co.windowTicks = 1800;
    co.tokenMask = (uint16)((1u << 2) | (1u << 7));                                      // USDC Base + EURC Base
    EXPECT_EQ(h.CreateOffer(co, SELLER, 10000000000LL).returnCode, QPIPE_ERR_TOKEN);
    co.tokenMask = (uint16)((1u << 6) | (1u << 7) | (1u << 8));                          // EURC on all three chains
    auto eur = h.CreateOffer(co, SELLER, 10000000000LL); ASSERT_EQ(eur.returnCode, QPIPE_OK);
    co.tokenMask = (uint16)0x3f;                                                         // USDC on all six chains
    EXPECT_EQ(h.CreateOffer(co, SELLER, 10000000000LL).returnCode, QPIPE_OK);
    QPIPE::CreateBuyRequest_input br{}; br.rail = QPIPE_RAIL_EVM_LOG; br.buyerAddr = BUYER_EVM; br.price = 740000; br.quWanted = 200000000ULL;
    br.minFill = 20000000ULL; br.maxFill = 200000000ULL; br.windowTicks = 1800;
    br.tokenMask = (uint16)((1u << 0) | (1u << 6));                                      // USDC Ethereum + EURC Ethereum
    EXPECT_EQ(h.CreateBuyRequest(br, BUYER, 2500000).returnCode, QPIPE_ERR_TOKEN);
    br.tokenMask = (uint16)(1u << 6);
    EXPECT_EQ(h.CreateBuyRequest(br, BUYER, 2500000).returnCode, QPIPE_OK);
    // a EURC trade settles exactly like a USDC one
    QPIPE::Reserve_input in{}; in.buyerAddr = BUYER_EVM; in.offerId = eur.offerId; in.quAmount = 10000000; in.tokenIndex = 7;
    auto rs = h.Reserve(in, BUYER, 100000); ASSERT_EQ(rs.returnCode, QPIPE_OK);
    QPIPE::Reservation r = h.res(rs.reservationId);
    auto so = h.submit(BUYER, rs.reservationId, 0xE0, 1);
    ASSERT_EQ(so.returnCode, QPIPE_OK);
    h.notify(so.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(BASE_EURC, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(h.resExists(rs.reservationId));
}

// A candidate token must say which currency it is pegged to.
// Testnet tokens are free, so a testnet can never be listed, even though the oracle serves Sepolia.
TEST(QPIPE, TestnetTokensCanNeverBeListed)
{
    H h(true);
    QPIPE::RegisterTokenCandidate_input t{}; t.rail = QPIPE_RAIL_EVM_LOG; t.address = evm(0x79); t.decimals = 6; t.currency = QPIPE_CURRENCY_USD;
    t.chainId = OI::EvmLogRead::ChainId::sepolia;
    EXPECT_TRUE(OI::EvmLogRead::isSupportedChain(t.chainId));                         // the oracle does serve it
    sint64 b0 = bal(SELLER);
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);
    EXPECT_EQ(bal(SELLER), b0 - 100);                                                  // refused: refunded less the action fee
    t.chainId = QPIPE_TESTNET_BASE_SEPOLIA;
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);
    t.chainId = OI::EvmLogRead::ChainId::base;                                         // a mainnet is fine
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_OK);
}

TEST(QPIPE, CandidateCurrencyMustBeKnown)
{
    H h(true);
    QPIPE::RegisterTokenCandidate_input t{}; t.rail = QPIPE_RAIL_EVM_LOG; t.address = evm(0x78); t.chainId = OI::EvmLogRead::ChainId::base; t.decimals = 6;
    t.currency = QPIPE_CURRENCY_COUNT;
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);
    t.currency = QPIPE_CURRENCY_EUR;
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_OK);
    EXPECT_EQ(h.GetTokenCandidates({}).candidates.get(0).token.currency, QPIPE_CURRENCY_EUR);
}

TEST(QPIPE, OnlyShareholdersCanProposeAndBadProposalsRefund)
{
    H h; giveShares();
    sint64 before = bal(ATTACKER);
    EXPECT_EQ(h.propose(ATTACKER, QPIPE_GOV_TAKER_FEE_BPS, 50), INVALID_PROPOSAL_INDEX);          // holds no share
    EXPECT_EQ(bal(ATTACKER), before);                                                             // fee refunded
    before = bal(SH_A);
    EXPECT_EQ(h.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 50, QPIPE_DEFAULT_PROPOSAL_FEE - 1), INVALID_PROPOSAL_INDEX);  // fee too low
    EXPECT_EQ(h.propose(SH_A, QPIPE_GOV_VARIABLE_COUNT, 1), INVALID_PROPOSAL_INDEX);              // unknown variable
    EXPECT_EQ(h.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, -1), INVALID_PROPOSAL_INDEX);              // negative value
    EXPECT_EQ(bal(SH_A), before);
    sint64 burned = chain().burned;
    uint16 idx = h.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 50, QPIPE_DEFAULT_PROPOSAL_FEE + 5);
    EXPECT_NE(idx, INVALID_PROPOSAL_INDEX);
    EXPECT_EQ(chain().burned - burned, QPIPE_DEFAULT_PROPOSAL_FEE);                              // fee burned, excess back
    EXPECT_EQ(before - bal(SH_A), QPIPE_DEFAULT_PROPOSAL_FEE);
}

TEST(QPIPE, AcceptedProposalAppliesAtEpochEndOnly)
{
    H h; giveShares();
    uint16 idx = h.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 50);
    ASSERT_TRUE(h.vote(SH_A, idx, 1)); ASSERT_TRUE(h.vote(SH_B, idx, 1));        // 500 of 676 yes
    EXPECT_EQ(h.GetInfo({}).params.takerFeeBps, 30u);                            // nothing changes mid-epoch
    h.endEpoch();
    EXPECT_EQ(h.GetInfo({}).params.takerFeeBps, 50u);
}

TEST(QPIPE, NoQuorumOrMajorityNoMeansNoChange)
{
    {   // 300 of 676 cast: below two-thirds turnout
        H h; giveShares();
        uint16 idx = h.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 50);
        ASSERT_TRUE(h.vote(SH_A, idx, 1));
        h.endEpoch();
        EXPECT_EQ(h.GetInfo({}).params.takerFeeBps, 30u);
    }
    {   // everyone votes, "no" wins 376 to 300
        H h; giveShares();
        uint16 idx = h.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 50);
        ASSERT_TRUE(h.vote(SH_A, idx, 1)); ASSERT_TRUE(h.vote(SH_B, idx, 0)); ASSERT_TRUE(h.vote(SH_C, idx, 0));
        h.endEpoch();
        EXPECT_EQ(h.GetInfo({}).params.takerFeeBps, 30u);
    }
    {   // a proposal from a past epoch can't be applied later
        H h; giveShares();
        uint16 idx = h.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 50);
        h.endEpoch();                                       // no votes: not accepted
        EXPECT_FALSE(h.vote(SH_A, idx, 1));                 // voting closed with the epoch
        h.endEpoch();
        EXPECT_EQ(h.GetInfo({}).params.takerFeeBps, 30u);
    }
}

TEST(QPIPE, SharesBoughtAfterProposalCannotVote)
{
    H h; giveShares(100, 100, 476);
    uint16 idx = h.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 100);
    chain().shares[LATECOMER] = 476; chain().shares[SH_C] = 0;        // whale buys C's shares after the proposal
    EXPECT_FALSE(h.vote(LATECOMER, idx, 1));                           // rights were fixed when the proposal was set
    ASSERT_TRUE(h.vote(SH_C, idx, 0));                                 // the seller keeps the vote for this proposal
    ASSERT_TRUE(h.vote(SH_A, idx, 1)); ASSERT_TRUE(h.vote(SH_B, idx, 1));
    h.endEpoch();
    EXPECT_EQ(h.GetInfo({}).params.takerFeeBps, 30u);                  // 200 yes vs 476 no
}

// The candidate fee starts at 1B QU (burned) and shareholders can move it within fixed bounds.
TEST(QPIPE, CandidateFeeIsVotedWithinBounds)
{
    H h(true); giveShares();
    EXPECT_EQ(h.GetInfo({}).params.candidateFee, QPIPE_DEFAULT_CANDIDATE_FEE);
    QPIPE::RegisterTokenCandidate_input t{}; t.rail = QPIPE_RAIL_EVM_LOG; t.address = evm(0x7a); t.chainId = OI::EvmLogRead::ChainId::base; t.decimals = 6; t.currency = QPIPE_CURRENCY_USD;
    sint64 b0 = bal(SELLER);
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE - 1).returnCode, QPIPE_ERR_FEE);
    EXPECT_EQ(bal(SELLER), b0 - 100);                                                  // underpaid: refunded less the action fee
    uint16 idx = h.propose(SH_A, QPIPE_GOV_CANDIDATE_FEE, 5000000000LL);
    ASSERT_NE(idx, INVALID_PROPOSAL_INDEX);
    ASSERT_TRUE(h.vote(SH_A, idx, 1)); ASSERT_TRUE(h.vote(SH_B, idx, 1)); ASSERT_TRUE(h.vote(SH_C, idx, 1));
    h.endEpoch();
    EXPECT_EQ(h.GetInfo({}).params.candidateFee, 5000000000ULL);
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_FEE);
    sint64 b1 = bal(SELLER);
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, 5000000000LL).returnCode, QPIPE_OK);
    EXPECT_EQ(bal(SELLER), b1 - 5000000000LL);                                         // the new fee, burned
}

TEST(QPIPE, AcceptedButOutOfBoundsChangesNothing)
{
    struct Case { uint64 var; sint64 value; } cases[] = {
        {QPIPE_GOV_TAKER_FEE_BPS, 101},                       // above the 1% hard cap
        {QPIPE_GOV_BOND_BPS, 1001},
        {QPIPE_GOV_BURN_PERCENT, 101},
        {QPIPE_GOV_KEEPER_PERCENT, 51},
        {QPIPE_GOV_MAX_TRADE_QU, 999999},                     // below the minimum fill
        {QPIPE_GOV_MAX_TRADE_QU, 1000000000001LL},            // above the ceiling (and above maxOfferQu)
        {QPIPE_GOV_MAX_OFFER_QU, 1000},                       // below maxTradeQu
        {QPIPE_GOV_GRACE_TICKS, 59},
        {QPIPE_GOV_MAX_BUYER_FAILURES, 0},
        {QPIPE_GOV_MIN_WINDOW_TICKS, 7201},                   // above maxWindowTicks
        {QPIPE_GOV_MAX_WINDOW_TICKS, 599},                    // below minWindowTicks
        {QPIPE_GOV_MIN_BOND, 1000001},
        {QPIPE_GOV_PROPOSAL_FEE, QPIPE_MAX_PROPOSAL_FEE + 1},
        {QPIPE_GOV_ENABLE_TOKEN, 99},                         // no such token
        {QPIPE_GOV_ACTIVATE_CANDIDATE, 12345},                // no such candidate
        {QPIPE_GOV_CANDIDATE_FEE, (sint64)QPIPE_MIN_CANDIDATE_FEE - 1},
        {QPIPE_GOV_CANDIDATE_FEE, (sint64)QPIPE_MAX_CANDIDATE_FEE + 1},
        {QPIPE_GOV_MAX_PRICE_AGE_TICKS, (sint64)QPIPE_MIN_PRICE_AGE_TICKS - 1},
        {QPIPE_GOV_MAX_PRICE_AGE_TICKS, (sint64)QPIPE_MAX_PRICE_AGE_TICKS + 1},
        {QPIPE_GOV_PRICE_SOURCE, (sint64)QPIPE_PRICE_SOURCE_COUNT},
    };
    for (auto& c : cases)
    {
        H h; giveShares(); h.setupTokens();
        QPIPE::Params before = h.s->params; sint64 feeBefore = h.s->proposalFee; uint64 tokensBefore = h.s->tokenCount;
        auto tokenArrayBefore = h.s->tokens;
        uint16 idx = h.propose(SH_A, c.var, c.value);
        ASSERT_NE(idx, INVALID_PROPOSAL_INDEX);
        ASSERT_TRUE(h.vote(SH_A, idx, 1)); ASSERT_TRUE(h.vote(SH_B, idx, 1)); ASSERT_TRUE(h.vote(SH_C, idx, 1));
        h.endEpoch();
        EXPECT_EQ(memcmp(&before, &h.s->params, sizeof(before)), 0) << "variable " << c.var;
        EXPECT_EQ(h.s->proposalFee, feeBefore);
        EXPECT_EQ(h.s->tokenCount, tokensBefore);
        EXPECT_EQ(memcmp(&tokenArrayBefore, &h.s->tokens, sizeof(tokenArrayBefore)), 0) << "variable " << c.var;
    }
}

TEST(QPIPE, OutOfRangeTokenIndexNeverWrapsOntoARealToken)
{
    // Qubic arrays mask indices (18 & 15 == 2): without the bound check this would disable USDC on Base
    H h(true); giveShares();
    for (sint64 bad : {16LL, 18LL, 1000002LL})
    {
        uint16 idx = h.propose(SH_A, QPIPE_GOV_DISABLE_TOKEN, bad);
        ASSERT_TRUE(h.vote(SH_A, idx, 1)); ASSERT_TRUE(h.vote(SH_B, idx, 1));
        h.endEpoch();
        for (int i = 0; i < 6; i++) EXPECT_EQ(h.GetTokens({}).tokens.get(i).enabled, 1) << "value " << bad << " token " << i;
    }
}

TEST(QPIPE, NonVariableProposalTypesAreNeverApplied)
{
    // The standard entry point refuses other types; this checks the last line of defence in END_EPOCH:
    // a transfer proposal's bytes, read through the union, look like "set variable 0 (taker fee) to 100".
    H h; giveShares();
    uint16 idx = h.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 100);
    ASSERT_NE(idx, INVALID_PROPOSAL_INDEX);
    h.s->proposals.slot[idx].data.type = ProposalTypes::TransferYesNo;     // simulate a non-variable proposal in storage
    ProposalMultiVoteDataV1 v; memset(&v, 0, sizeof(v));
    v.proposalIndex = idx; v.proposalType = ProposalTypes::TransferYesNo; v.proposalTick = h.s->proposals.slot[idx].data.tick; v.voteValues.set(0, 1);
    ASSERT_TRUE(h.SetShareholderVotes(v, SH_A)); ASSERT_TRUE(h.SetShareholderVotes(v, SH_B));
    h.endEpoch();
    EXPECT_EQ(h.GetInfo({}).params.takerFeeBps, 30u);
}

TEST(QPIPE, EveryParamCanBeChangedWithinBounds)
{
    struct Case { uint64 var; sint64 value; } cases[] = {
        {QPIPE_GOV_TAKER_FEE_BPS, 100}, {QPIPE_GOV_BOND_BPS, 1000}, {QPIPE_GOV_MIN_BOND, 0}, {QPIPE_GOV_BURN_PERCENT, 100},
        {QPIPE_GOV_KEEPER_PERCENT, 50}, {QPIPE_GOV_MAX_TRADE_QU, 1000000}, {QPIPE_GOV_MAX_OFFER_QU, 10000000000000LL},
        {QPIPE_GOV_GRACE_TICKS, 86400}, {QPIPE_GOV_MAX_BUYER_FAILURES, 20}, {QPIPE_GOV_MIN_WINDOW_TICKS, 60},
        {QPIPE_GOV_MAX_WINDOW_TICKS, 86400}, {QPIPE_GOV_PROPOSAL_FEE, 0} };
    for (auto& c : cases)
    {
        H h; giveShares();
        uint16 idx = h.propose(SH_A, c.var, c.value);
        ASSERT_TRUE(h.vote(SH_A, idx, 1)); ASSERT_TRUE(h.vote(SH_B, idx, 1));
        h.endEpoch();
        const QPIPE::Params& p = h.s->params;
        uint64 got = c.var == QPIPE_GOV_TAKER_FEE_BPS ? p.takerFeeBps : c.var == QPIPE_GOV_BOND_BPS ? p.bondBps : c.var == QPIPE_GOV_MIN_BOND ? p.minBond
            : c.var == QPIPE_GOV_BURN_PERCENT ? p.burnPercent : c.var == QPIPE_GOV_KEEPER_PERCENT ? p.keeperPercent : c.var == QPIPE_GOV_MAX_TRADE_QU ? p.maxTradeQu
            : c.var == QPIPE_GOV_MAX_OFFER_QU ? p.maxOfferQu : c.var == QPIPE_GOV_GRACE_TICKS ? p.graceTicks : c.var == QPIPE_GOV_MAX_BUYER_FAILURES ? p.maxBuyerFailures
            : c.var == QPIPE_GOV_MIN_WINDOW_TICKS ? p.minWindowTicks : c.var == QPIPE_GOV_MAX_WINDOW_TICKS ? p.maxWindowTicks : (uint64)h.s->proposalFee;
        EXPECT_EQ(got, (uint64)c.value) << "variable " << c.var;
    }
}

TEST(QPIPE, TokenCandidateRegistrationIsValidatedAndImmutable)
{
    H h(true);
    QPIPE::RegisterTokenCandidate_input t{}; t.rail = QPIPE_RAIL_EVM_LOG; t.address = evm(0x77); t.chainId = OI::EvmLogRead::ChainId::base; t.decimals = 6;
    sint64 before = bal(SELLER);
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE - 1).returnCode, QPIPE_ERR_FEE);
    t.chainId = 999; EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);
    t.chainId = OI::EvmLogRead::ChainId::base; t.decimals = 5; EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);
    t.decimals = 6; t.address.set(0, 1); EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);   // not right-aligned
    QPIPE::RegisterTokenCandidate_input dup{}; dup.rail = QPIPE_RAIL_EVM_LOG; dup.address = BASE_USDC; dup.chainId = OI::EvmLogRead::ChainId::base; dup.decimals = 6;
    EXPECT_EQ(h.RegisterTokenCandidate(dup, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_TOKEN);       // already whitelisted
    EXPECT_EQ(bal(SELLER), before - 500);                                                                    // five refusals, 100 QU each
    t.address = evm(0x77);
    sint64 burned = chain().burned;
    auto r = h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE + 7);
    ASSERT_EQ(r.returnCode, QPIPE_OK); EXPECT_EQ(r.candidateId, 1u);
    EXPECT_EQ(chain().burned - burned, QPIPE_DEFAULT_CANDIDATE_FEE);
    EXPECT_EQ(before - bal(SELLER), QPIPE_DEFAULT_CANDIDATE_FEE + 500);
    EXPECT_EQ(h.RegisterTokenCandidate(t, ATTACKER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_TOKEN);      // same token can't be queued twice
    auto c = h.GetTokenCandidates({});
    EXPECT_EQ(c.candidates.get(0).candidateId, 1u);
    EXPECT_EQ(c.candidates.get(0).token.enabled, 0);            // a candidate trades nothing until voted in
    EXPECT_TRUE(c.candidates.get(0).registrant == SELLER);
}

TEST(QPIPE, CandidateActivatedOnlyByVoteThenTradable)
{
    H h(true); giveShares();
    QPIPE::RegisterTokenCandidate_input t{}; t.rail = QPIPE_RAIL_EVM_LOG; t.address = evm(0x77); t.chainId = OI::EvmLogRead::ChainId::base; t.decimals = 6;
    auto r = h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE);
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    EXPECT_EQ(h.GetTokens({}).tokenCount, 9u);
    uint16 idx = h.propose(SH_A, QPIPE_GOV_ACTIVATE_CANDIDATE, (sint64)r.candidateId);
    ASSERT_TRUE(h.vote(SH_A, idx, 1)); ASSERT_TRUE(h.vote(SH_B, idx, 1));
    h.endEpoch();
    auto tk = h.GetTokens({});
    ASSERT_EQ(tk.tokenCount, 10u);
    EXPECT_TRUE(sameWord(tk.tokens.get(9).address, evm(0x77)));
    EXPECT_EQ(tk.tokens.get(9).enabled, 1);
    EXPECT_EQ(h.GetTokenCandidates({}).candidates.get(0).used, 0);      // slot freed
    // the new token works in an offer
    QPIPE::CreateOffer_input co{}; co.rail = QPIPE_RAIL_EVM_LOG; co.sellerAddr = SELLER_EVM; co.price = 740000; co.minFill = 1000000; co.maxFill = 100000000000ULL; co.windowTicks = 1800; co.tokenMask = (uint16)(1u << 9);
    auto oo = h.CreateOffer(co, SELLER, 500000000); ASSERT_EQ(oo.returnCode, QPIPE_OK);
    EXPECT_EQ(h.reserve(BUYER, BUYER_EVM, oo.offerId, 50000000ULL, 9).returnCode, QPIPE_OK);
    // the same candidate id can't be activated a second time
    uint16 idx2 = h.propose(SH_A, QPIPE_GOV_ACTIVATE_CANDIDATE, (sint64)r.candidateId);
    ASSERT_TRUE(h.vote(SH_A, idx2, 1)); ASSERT_TRUE(h.vote(SH_B, idx2, 1));
    h.endEpoch();
    EXPECT_EQ(h.GetTokens({}).tokenCount, 10u);
}

TEST(QPIPE, ExpiredCandidateCannotBeActivatedAndSlotsRecycle)
{
    H h(true); giveShares();
    QPIPE::RegisterTokenCandidate_input t{}; t.rail = QPIPE_RAIL_EVM_LOG; t.chainId = OI::EvmLogRead::ChainId::base; t.decimals = 6;
    uint64 firstId = 0;
    for (int i = 0; i < (int)QPIPE_MAX_CANDIDATES; i++)
    {
        t.address = evm((uint8)(0x80 + i));
        auto r = h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE); ASSERT_EQ(r.returnCode, QPIPE_OK);
        if (i == 0) firstId = r.candidateId;
    }
    t.address = evm(0xC0);
    sint64 before = bal(SELLER);
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_CAPACITY);
    EXPECT_EQ(bal(SELLER), before - 100);
    for (uint64 e = 0; e <= QPIPE_CANDIDATE_KEEP_EPOCHS; e++) h.endEpoch();          // candidates age out
    uint16 idx = h.propose(SH_A, QPIPE_GOV_ACTIVATE_CANDIDATE, (sint64)firstId);
    ASSERT_TRUE(h.vote(SH_A, idx, 1)); ASSERT_TRUE(h.vote(SH_B, idx, 1));
    h.endEpoch();
    EXPECT_EQ(h.GetTokens({}).tokenCount, 9u);                                          // stale candidate refused
    auto r = h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE);
    EXPECT_EQ(r.returnCode, QPIPE_OK);                                                  // its slot is reusable
    EXPECT_GT(r.candidateId, firstId + QPIPE_MAX_CANDIDATES - 1);                       // ids are never reused
}

TEST(QPIPE, DisableAndEnableTokenByVote)
{
    H h(true); giveShares();
    uint16 idx = h.propose(SH_A, QPIPE_GOV_DISABLE_TOKEN, 2);       // USDC Base
    ASSERT_TRUE(h.vote(SH_A, idx, 1)); ASSERT_TRUE(h.vote(SH_B, idx, 1));
    h.endEpoch();
    EXPECT_EQ(h.GetTokens({}).tokens.get(2).enabled, 0);
    QPIPE::CreateOffer_input co{}; co.rail = QPIPE_RAIL_EVM_LOG; co.sellerAddr = SELLER_EVM; co.price = 740000; co.minFill = 1000000; co.maxFill = 100000000000ULL; co.windowTicks = 1800; co.tokenMask = 4;
    auto oo = h.CreateOffer(co, SELLER, 500000000); ASSERT_EQ(oo.returnCode, QPIPE_OK);
    EXPECT_EQ(h.reserve(BUYER, BUYER_EVM, oo.offerId, 50000000ULL, 2).returnCode, QPIPE_ERR_TOKEN);
    idx = h.propose(SH_B, QPIPE_GOV_ENABLE_TOKEN, 2);
    ASSERT_TRUE(h.vote(SH_A, idx, 1)); ASSERT_TRUE(h.vote(SH_B, idx, 1));
    h.endEpoch();
    EXPECT_EQ(h.reserve(BUYER, BUYER_EVM, oo.offerId, 50000000ULL, 2).returnCode, QPIPE_OK);
}

TEST(QPIPE, ConflictingProposalsInOneEpochKeepParamsConsistent)
{
    H h; giveShares();
    // raise maxTrade above the current maxOffer while another proposal lowers maxOffer: the second must not break the cross-rule
    uint16 a = h.propose(SH_A, QPIPE_GOV_MAX_TRADE_QU, 900000000000LL);
    uint16 b = h.propose(SH_B, QPIPE_GOV_MAX_OFFER_QU, 200000000000LL);
    for (uint16 i : {a, b}) { ASSERT_TRUE(h.vote(SH_A, i, 1)); ASSERT_TRUE(h.vote(SH_B, i, 1)); }
    h.endEpoch();
    QPIPE::CheckParams_input ci{}; ci.params = h.s->params; QPIPE::CheckParams_output co{};
    QpiCtx q{NULL_ID, 0}; QPIPE::CheckParams_locals cl{}; QPIPE::CheckParams(q, h.cs, ci, co, cl);
    EXPECT_TRUE(co.valid);
    EXPECT_GE(h.s->params.maxOfferQu, h.s->params.maxTradeQu);
}

// ------------------------------------------------------------------ QSwap pipe

static const id ASSET_ISSUER = id(77, 7, 7, 7);
static const uint64 ASSET_NAME = 0x474F4F44ULL;   // "DOOG"
// what the mock pool pays for quIn (after QSwap's flat fee and 0.3%), at 2 asset units per QU
static sint64 poolOut(sint64 quIn) { return (sint64)((__int128)(quIn - 100000) * 2000000 * 997 / 1000 / 1000000); }

TEST(QPIPE, PipeDeliversTheAssetInsteadOfQu)
{
    H h; h.setupTokens();
    chain().pools.push_back({ASSET_ISSUER, ASSET_NAME, 2000000});
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    uint64 fee = 50000000ULL * 30 / 10000;
    sint64 swapped = (sint64)(50000000ULL - fee) - 100;                     // QSwap's transfer fee held back
    sint64 expectOut = poolOut(swapped);
    auto r = h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME, expectOut - 1000);
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    EXPECT_EQ(h.res(r.reservationId).swapAssetName, ASSET_NAME);
    EXPECT_EQ(h.res(r.reservationId).swapMinOut, expectOut - 1000);

    sint64 b0 = bal(BUYER), q0 = bal(MOCK_QSWAP_ID);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, r.reservationId, r.requiredMicro, 1);
    EXPECT_FALSE(h.resExists(r.reservationId));
    EXPECT_EQ(assetUnits(BUYER, ASSET_ISSUER, ASSET_NAME), expectOut);       // the asset, in the same step
    EXPECT_EQ(assetUnits(MOCK_CONTRACT_ID, ASSET_ISSUER, ASSET_NAME), 0);     // QPipe keeps none of it
    EXPECT_EQ(bal(BUYER) - b0, 500000 - 2100);                                // only the bond back (minus oracle fees): no QU
    EXPECT_EQ(bal(MOCK_QSWAP_ID) - q0, (sint64)(50000000ULL - fee));          // all the buyer's QU went to QSwap
    EXPECT_EQ(h.GetInfo({}).pendingFees, (sint64)fee);                        // QPipe's own fee unchanged
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), (sint64)(450000000ULL + fee));
    EXPECT_EQ(h.s->totalPiped, 1);
}

TEST(QPIPE, FailedSwapDeliversQuAndNeverCountsAsFees)
{
    for (int mode = 0; mode < 5; mode++)
    {
        H h; h.setupTokens();
        chain().pools.push_back({ASSET_ISSUER, ASSET_NAME, 2000000});
        uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
        uint64 fee = 50000000ULL * 30 / 10000;
        sint64 minOut = poolOut((sint64)(50000000ULL - fee) - 100);
        auto r = h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME, minOut);
        ASSERT_EQ(r.returnCode, QPIPE_OK) << mode;
        if (mode == 0) chain().pools[0].assetPerMillionQu = 1900000;   // price moved past the buyer's minimum
        if (mode == 1) chain().pools.clear();                           // liquidity gone
        if (mode == 2) chain().qswapInactive = true;                    // QSwap can't be called
        if (mode == 3) chain().qswapFeeReserve = 0;                     // QSwap out of execution fees
        if (mode == 4) chain().qswapFeesError = true;                   // QSwap's fee table unreadable
        sint64 b0 = bal(BUYER), q0 = bal(MOCK_QSWAP_ID);
        h.settle(BUYER, BUYER_EVM, SELLER_EVM, r.reservationId, r.requiredMicro, 1);
        EXPECT_FALSE(h.resExists(r.reservationId)) << mode;
        EXPECT_EQ(bal(BUYER) - b0, (sint64)(50000000ULL - fee) + 500000 - 2100) << mode;   // the QU, as without a pipe
        EXPECT_EQ(assetUnits(BUYER, ASSET_ISSUER, ASSET_NAME), 0) << mode;
        EXPECT_EQ(bal(MOCK_QSWAP_ID), q0) << mode;                                          // QSwap kept nothing
        EXPECT_EQ(h.GetInfo({}).pendingFees, (sint64)fee) << mode;                          // refund not taken as fees
        EXPECT_EQ(bal(MOCK_CONTRACT_ID), (sint64)(450000000ULL + fee)) << mode;
        EXPECT_EQ(h.s->totalPiped, 0) << mode;
    }
}

TEST(QPIPE, PipeTargetIsCheckedAtReservation)
{
    H h; h.setupTokens();
    chain().pools.push_back({ASSET_ISSUER, ASSET_NAME, 2000000});
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    sint64 b0 = bal(BUYER);
    EXPECT_EQ(h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME + 1, 1).returnCode, QPIPE_ERR_SWAP);   // no pool
    EXPECT_EQ(h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, id(78, 7, 7, 7), ASSET_NAME, 1).returnCode, QPIPE_ERR_SWAP);    // wrong issuer
    EXPECT_EQ(h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME, 0).returnCode, QPIPE_ERR_SWAP);       // no minimum
    EXPECT_EQ(h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME, -5).returnCode, QPIPE_ERR_SWAP);
    EXPECT_EQ(h.reservePipe(BUYER, BUYER_EVM, off, 10000000ULL, ASSET_ISSUER, ASSET_NAME, 1).returnCode, QPIPE_ERR_SWAP);       // delivers < 10M after fee
    EXPECT_EQ(bal(BUYER), b0 - 500);                                                                                                  // bonds returned, less 100 QU per refusal (five)
    chain().qswapInactive = true;
    EXPECT_EQ(h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME, 1).returnCode, QPIPE_ERR_SWAP);       // QSwap unreachable
    chain().qswapInactive = false;
    // no pipe: issuer and minimum are ignored and nothing is stored
    auto r = h.reservePipe(BUYER, BUYER_EVM, off, 10000000ULL, ASSET_ISSUER, 0, 0);
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    EXPECT_EQ(h.res(r.reservationId).swapAssetIssuer, NULL_ID);
    EXPECT_EQ(h.res(r.reservationId).swapMinOut, 0);
    // the smallest pipe
    auto r2 = h.reservePipe(SELLER2, ATTACKER_EVM, off, 10100000ULL, ASSET_ISSUER, ASSET_NAME, 1);
    EXPECT_EQ(r2.returnCode, QPIPE_OK);
}

// A minimum the pool can't meet right now is refused at reservation, before the buyer pays,
// instead of the trade falling back to QU after payment.
TEST(QPIPE, ReservationNeedsAQuoteThatMeetsTheMinimum)
{
    H h; h.setupTokens();
    chain().pools.push_back({ASSET_ISSUER, ASSET_NAME, 2000000});
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    uint64 fee = 50000000ULL * 30 / 10000;
    sint64 quote = poolOut((sint64)(50000000ULL - fee) - 100);           // what delivery would swap, priced now
    sint64 b0 = bal(BUYER);
    EXPECT_EQ(h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME, quote + 1).returnCode, QPIPE_ERR_SWAP);
    chain().pools[0].assetPerMillionQu = 10;                               // a pool too thin to give anything useful
    EXPECT_EQ(h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME, 1000).returnCode, QPIPE_ERR_SWAP);
    chain().pools[0].assetPerMillionQu = 2000000;
    chain().qswapQuoteError = true;                                        // QSwap can't quote
    EXPECT_EQ(h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME, 1).returnCode, QPIPE_ERR_SWAP);
    chain().qswapQuoteError = false;
    chain().qswapFeesError = true;                                         // QSwap's fee table unreadable
    EXPECT_EQ(h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME, 1).returnCode, QPIPE_ERR_SWAP);
    chain().qswapFeesError = false;
    EXPECT_EQ(bal(BUYER), b0 - 400);                                       // four refusals: all back but 100 QU each
    EXPECT_EQ(h.s->offers.population(), 1);
    QPIPE::Offer o{}; h.s->offers.get(off, o);
    EXPECT_EQ(o.quReserved, 0ULL);                                         // and nothing was locked
    EXPECT_EQ(h.s->activePairs.population(), 0);

    auto r = h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME, quote);   // exactly the quote: accepted
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, r.reservationId, r.requiredMicro, 1);
    EXPECT_EQ(assetUnits(BUYER, ASSET_ISSUER, ASSET_NAME), quote);         // and delivered as quoted
}

// Each piped fill of a buy request is quoted too: a seller can't open a fill whose minimum the pool can't meet.
TEST(QPIPE, PipedFillNeedsAQuoteThatMeetsTheBuyersRate)
{
    H h; h.setupTokens();
    chain().pools.push_back({ASSET_ISSUER, ASSET_NAME, 2000000});
    QPIPE::CreateBuyRequest_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = BUYER_EVM; in.price = 742000; in.quWanted = 205000000ULL;
    in.minFill = 20000000ULL; in.maxFill = 200000000ULL; in.windowTicks = 1800; in.tokenMask = 1;
    in.swapAssetIssuer = ASSET_ISSUER; in.swapAssetName = ASSET_NAME; in.swapMinPerMillion = 1900000;
    auto cr = h.CreateBuyRequest(in, BUYER, 3000000);
    ASSERT_EQ(cr.returnCode, QPIPE_OK);
    chain().pools[0].assetPerMillionQu = 1800000;                          // the pool moved below the buyer's rate
    QPIPE::FillBuyRequest_input f{}; f.sellerAddr = SELLER_EVM; f.requestId = cr.requestId; f.quAmount = 199500000ULL; f.tokenIndex = 0;
    sint64 s0 = bal(SELLER);
    EXPECT_EQ(h.FillBuyRequest(f, SELLER, 200098500).returnCode, QPIPE_ERR_SWAP);
    EXPECT_EQ(bal(SELLER), s0 - 100);                                            // seller refunded in full
    EXPECT_EQ(h.req(cr.requestId).quRemaining, 205000000ULL);              // request untouched
    EXPECT_EQ(h.req(cr.requestId).activeFills, 0ULL);
    EXPECT_EQ(h.s->reservations.population(), 0);
    // a fill below the pipe minimum isn't swapped, so it isn't quoted either
    f.quAmount = 5000000ULL;
    EXPECT_EQ(h.FillBuyRequest(f, SELLER, 5015000).returnCode, QPIPE_ERR_LIMITS);   // (below minFill: refused for size, not the pool)
    chain().pools[0].assetPerMillionQu = 2000000;
    f.quAmount = 199500000ULL;
    auto fr = h.FillBuyRequest(f, SELLER, 200098500);
    ASSERT_EQ(fr.returnCode, QPIPE_OK);
    EXPECT_EQ(h.res(fr.reservationId).swapMinOut, 379050000);
}

TEST(QPIPE, BuyRequestPipeAppliesToEachFill)
{
    H h; h.setupTokens();
    chain().pools.push_back({ASSET_ISSUER, ASSET_NAME, 2000000});
    QPIPE::CreateBuyRequest_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = BUYER_EVM; in.price = 742000; in.quWanted = 205000000ULL;
    in.minFill = 20000000ULL; in.maxFill = 200000000ULL; in.windowTicks = 1800; in.tokenMask = 1;
    in.swapAssetIssuer = ASSET_ISSUER; in.swapAssetName = ASSET_NAME;
    in.swapMinPerMillion = 0;
    EXPECT_EQ(h.CreateBuyRequest(in, BUYER, 3000000).returnCode, QPIPE_ERR_SWAP);                 // no minimum
    in.swapMinPerMillion = QPIPE_MAX_SWAP_RATE + 1;
    EXPECT_EQ(h.CreateBuyRequest(in, BUYER, 3000000).returnCode, QPIPE_ERR_SWAP);                 // out of range
    in.swapMinPerMillion = 1900000; in.minFill = 5000000ULL;
    EXPECT_EQ(h.CreateBuyRequest(in, BUYER, 3000000).returnCode, QPIPE_ERR_SWAP);                 // fills could be too small
    in.minFill = 20000000ULL; in.swapAssetName = ASSET_NAME + 1;
    EXPECT_EQ(h.CreateBuyRequest(in, BUYER, 3000000).returnCode, QPIPE_ERR_SWAP);                 // no pool
    in.swapAssetName = ASSET_NAME;
    auto cr = h.CreateBuyRequest(in, BUYER, 3000000);
    ASSERT_EQ(cr.returnCode, QPIPE_OK);

    // fill 1: 199.5M, piped with minimum 199.5 * 1.9M
    QPIPE::FillBuyRequest_input f{}; f.sellerAddr = SELLER_EVM; f.requestId = cr.requestId; f.quAmount = 199500000ULL; f.tokenIndex = 0;
    auto fr = h.FillBuyRequest(f, SELLER, 200098500);
    ASSERT_EQ(fr.returnCode, QPIPE_OK);
    EXPECT_EQ(h.res(fr.reservationId).swapMinOut, 379050000);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, fr.reservationId, fr.requiredMicro, 1);
    EXPECT_EQ(assetUnits(BUYER, ASSET_ISSUER, ASSET_NAME), poolOut(199500000 - 100));

    // fill 2: the 5.5M remainder is below the pipe minimum and arrives as QU
    f.sellerAddr = SELLER2_EVM; f.quAmount = 5500000ULL;
    auto fr2 = h.FillBuyRequest(f, SELLER2, 5516500);
    ASSERT_EQ(fr2.returnCode, QPIPE_OK);
    EXPECT_EQ(h.res(fr2.reservationId).swapAssetName, 0u);
    sint64 b0 = bal(BUYER);
    h.settle(BUYER, BUYER_EVM, SELLER2_EVM, fr2.reservationId, fr2.requiredMicro, 2);
    EXPECT_EQ(bal(BUYER) - b0, 5500000 + 55000 - 2100);                          // the QU plus the last bond share, minus oracle fees
    EXPECT_EQ(assetUnits(BUYER, ASSET_ISSUER, ASSET_NAME), poolOut(199500000 - 100));
    EXPECT_EQ(h.GetInfo({}).pendingFees, 615000);
}

TEST(QPIPE, PipeMinimumScalesWithoutOverflow)
{
    H h; h.setupTokens();
    chain().pools.push_back({ASSET_ISSUER, ASSET_NAME, 2000000000000LL});   // deep enough to quote the 1e18 minimum
    h.s->params.maxTradeQu = QPIPE_MAX_TRADE_QU; h.s->params.maxOfferQu = QPIPE_MAX_OFFER_QU;
    QPIPE::CreateBuyRequest_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = BUYER_EVM; in.price = 1000; in.quWanted = QPIPE_MAX_TRADE_QU;
    in.minFill = QPIPE_MAX_TRADE_QU; in.maxFill = QPIPE_MAX_TRADE_QU; in.windowTicks = 1800; in.tokenMask = 1;
    in.swapAssetIssuer = ASSET_ISSUER; in.swapAssetName = ASSET_NAME; in.swapMinPerMillion = QPIPE_MAX_SWAP_RATE;
    auto cr = h.CreateBuyRequest(in, BUYER, 20000000000LL);
    ASSERT_EQ(cr.returnCode, QPIPE_OK);
    QPIPE::FillBuyRequest_input f{}; f.sellerAddr = SELLER_EVM; f.requestId = cr.requestId; f.quAmount = QPIPE_MAX_TRADE_QU; f.tokenIndex = 0;
    auto fr = h.FillBuyRequest(f, SELLER, (sint64)(QPIPE_MAX_TRADE_QU + QPIPE_MAX_TRADE_QU * 30 / 10000));
    ASSERT_EQ(fr.returnCode, QPIPE_OK);
    EXPECT_EQ(h.res(fr.reservationId).swapMinOut, (sint64)1000000000000000000LL);   // 1e12 QU * 1e12 / 1e6, exact
}

TEST(QPIPE, StrandedAssetIsRecordedAndCanBeRetried)
{
    H h; h.setupTokens();
    chain().pools.push_back({ASSET_ISSUER, ASSET_NAME, 2000000});
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    uint64 fee = 50000000ULL * 30 / 10000;
    sint64 out = poolOut((sint64)(50000000ULL - fee) - 100);
    auto r = h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME, 1);
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    chain().qswapMoveFailsTimes = 2;                     // passing the asset on fails, then the first retry fails too
    sint64 b0 = bal(BUYER);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, r.reservationId, r.requiredMicro, 1);
    EXPECT_EQ(assetUnits(BUYER, ASSET_ISSUER, ASSET_NAME), 0);
    EXPECT_EQ(assetUnits(MOCK_CONTRACT_ID, ASSET_ISSUER, ASSET_NAME), out);
    EXPECT_EQ(bal(BUYER) - b0, 100 + 500000 - 2100);                          // the held-back transfer fee comes back as QU
    EXPECT_EQ(h.GetInfo({}).pendingFees, (sint64)fee);
    auto st = h.GetStrandedAsset({1});
    ASSERT_TRUE(st.found);
    EXPECT_EQ(st.asset.owner, BUYER); EXPECT_EQ(st.asset.amount, out); EXPECT_EQ(st.asset.assetName, ASSET_NAME);

    sint64 k0 = bal(KEEPER);
    auto rt = h.RetryPipeDelivery({1}, KEEPER, 1000);
    EXPECT_EQ(rt.returnCode, QPIPE_ERR_SWAP);
    EXPECT_EQ(bal(KEEPER), k0);                                                // refused: caller refunded in full
    EXPECT_TRUE(h.GetStrandedAsset({1}).found);
    rt = h.RetryPipeDelivery({1}, KEEPER, 1000);
    EXPECT_EQ(rt.returnCode, QPIPE_OK);
    EXPECT_EQ(rt.delivered, out);
    EXPECT_EQ(bal(KEEPER) - k0, -100);                                        // pays only QSwap's transfer fee
    EXPECT_EQ(assetUnits(BUYER, ASSET_ISSUER, ASSET_NAME), out);
    EXPECT_EQ(assetUnits(MOCK_CONTRACT_ID, ASSET_ISSUER, ASSET_NAME), 0);
    EXPECT_FALSE(h.GetStrandedAsset({1}).found);
    EXPECT_EQ(h.RetryPipeDelivery({1}, KEEPER, 1000).returnCode, QPIPE_ERR_NOT_FOUND);
    EXPECT_EQ(bal(KEEPER) - k0, -200);                                        // plus the action fee kept on the refused call
    EXPECT_EQ(h.GetInfo({}).pendingFees, (sint64)fee);
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), (sint64)(450000000ULL + fee));
}

TEST(QPIPE, QswapQuOutsideAPipeStillJoinsTheFeePool)
{
    H h;
    h.incoming(MOCK_QSWAP_ID, 5000, TransferType::qpiTransfer);   // e.g. a QSwap dividend or refund for something else
    EXPECT_EQ(h.GetInfo({}).pendingFees, 5000);
    h.s->pipeInProgress = 1;
    h.incoming(id(14, 0, 0, 0), 700, TransferType::qpiTransfer);  // another contract during a pipe: still fees
    EXPECT_EQ(h.GetInfo({}).pendingFees, 5700);
    h.incoming(MOCK_QSWAP_ID, 300, TransferType::qpiTransfer);    // QSwap during a pipe: handed back by the pipe itself
    EXPECT_EQ(h.GetInfo({}).pendingFees, 5700);
}

// ------------------------------------------------------------------ randomized stress test (fuzzing)
// Thousands of random actions: offers and buy requests with many partial fills, reservations, payments
// (right, wrong, replayed), oracle failures, expiries, cancellations by owners and strangers, market moves,
// stale prices, price guards, the QSwap pipe failing in different ways, plain transfers and epoch changes.
// After every action the rules that must never break are checked. QPIPE_FUZZ_RUNS / QPIPE_FUZZ_STEPS /
// QPIPE_FUZZ_SEED override the size; a failure prints the seed and the last actions so it can be replayed.
#include <random>
#include <deque>
#include <set>
#include <sstream>

static bool gov(H& h, uint64 variable, sint64 value)
{
    QPIPE::ApplyGovernanceChange_input in{}; in.variable = variable; in.value = value;
    QPIPE::ApplyGovernanceChange_output out{};
    QpiCtx q{NULL_ID, 0}; auto* l = (QPIPE::ApplyGovernanceChange_locals*)calloc(1, sizeof(QPIPE::ApplyGovernanceChange_locals));
    QPIPE::ApplyGovernanceChange(q, h.cs, in, out, *l); free(l);
    return out.applied;
}
static const id FRONTEND = id(88, 8, 8, 8);

struct Fuzz
{
    H h;
    std::mt19937_64 rng;
    std::deque<std::string> trail;
    std::map<uint64, std::pair<sint64, uint64>> pending;   // reservation -> (transfer query, txn)
    std::map<uint64, Array<uint8, 32>> nonceOfTxn;          // the trade nonce each settled payment carried
    std::vector<uint64> settledTxns;
    std::set<std::pair<uint64, uint64>> settledKeys;   // (txn, chain id): what makes a payment unique
    uint64 nextTxn = 1000;
    uint32 lastMarketTick = 0;
    sint64 settles = 0, failures = 0, expiries = 0, pipes = 0, replaysBlocked = 0, confirms = 0;
    std::vector<id> sellers, buyers;
    std::vector<Word> sellerEvm, buyerEvm;

    explicit Fuzz(uint64 seed) : rng(seed)
    {
        h.setupTokens();
        h.forceRouterToken(USDT_ROUTED, ROUTER_EVM, OI::EvmLogRead::ChainId::ethereum, 6);   // token 2: router payments
        for (int i = 0; i < 4; i++) { sellers.push_back(id(100 + i, 1, 1, 1)); sellerEvm.push_back(evm(0x10 + i)); }
        for (int i = 0; i < 4; i++) { buyers.push_back(id(200 + i, 2, 2, 2)); buyerEvm.push_back(evm(0x20 + i)); }
        chain().pools.push_back({ASSET_ISSUER, ASSET_NAME, 2000000});
        h.setMarket(740000); lastMarketTick = chain().tick;
    }
    uint64 r(uint64 n) { return n ? rng() % n : 0; }
    bool coin(int pct) { return (int)r(100) < pct; }
    void note(const std::string& s) { trail.push_back(std::to_string(chain().tick) + " " + s); if (trail.size() > 25) trail.pop_front(); }
    template <typename M> std::vector<uint64> keys(const M& m) { std::vector<uint64> k; for (sint64 i = m.nextElementIndex(NULL_INDEX); i != NULL_INDEX; i = m.nextElementIndex(i)) k.push_back(m.key(i)); return k; }
    template <typename T> uint64 pick(const std::vector<T>& v) { return v.empty() ? 0 : v[r(v.size())]; }
    uint64 amount() { static const uint64 sizes[] = {1000000, 3000000, 10000000, 25000000, 50000000, 120000000, 400000000, 1500000000}; return sizes[r(8)] + (coin(30) ? r(1000000) : 0); }

    void step()
    {
        switch (r(17))
        {
        case 0: case 1: {   // create an offer (fixed or market-priced, maybe guarded)
            int si = (int)r(4); QPIPE::CreateOffer_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.sellerAddr = sellerEvm[si];
            { static const uint16 masks[] = {1, 1, 1, 3, 4, 5, 7}; in.tokenMask = masks[r(7)]; } in.windowTicks = 300 + (uint32)r(3000);
            in.minFill = coin(70) ? 1000000 : amount(); in.maxFill = coin(60) ? 100000000000ULL : amount() * 2;
            if (coin(50)) { in.priceMode = QPIPE_PRICE_FIXED; in.price = 600000 + r(300000); }
            else { in.priceMode = QPIPE_PRICE_FLOATING; in.marginBps = (sint64)r(1001) - 500; in.price = coin(50) ? 650000 + r(150000) : 0; }
            if (coin(25)) in.guardHigh = 600000 + r(300000);
            if (coin(20)) in.guardLow = 500000 + r(200000);
            uint64 lock = amount() * (1 + r(4));
            auto o = h.CreateOffer(in, sellers[si], (sint64)lock);
            note("CreateOffer s" + std::to_string(si) + " lock " + std::to_string(lock) + " -> rc " + std::to_string(o.returnCode));
            break; }
        case 2: case 3: {   // reserve part of an offer, sometimes piped
            uint64 off = pick(keys(h.s->offers)); if (!off) break;
            QPIPE::Offer o; h.s->offers.get(off, o);
            int bi = (int)r(4); uint64 qu = coin(70) && o.quAvailable ? 1 + r(o.quAvailable) : amount();
            if (coin(15)) qu = o.quAvailable;   // take the rest
            QPIPE::Reserve_output out;
            if (coin(20)) { out = h.reservePipe(buyers[bi], buyerEvm[bi], off, qu, ASSET_ISSUER, ASSET_NAME, coin(70) ? 1 : (sint64)(qu * 3)); pipes++; }
            else if (coin(25))
            {   // through a frontend that takes a fee (sometimes an invalid one)
                QPIPE::Reserve_input in{}; in.buyerAddr = buyerEvm[bi]; in.offerId = off; in.quAmount = qu; in.tokenIndex = 0;
                in.frontend = coin(90) ? FRONTEND : NULL_ID; in.frontendFeeBps = r(QPIPE_MAX_FRONTEND_FEE_BPS + 5);
                sint64 bond = (sint64)(qu / 100); if (bond < 100000) bond = 100000;
                out = h.Reserve(in, buyers[bi], bond);
            }
            else out = h.reserve(buyers[bi], buyerEvm[bi], off, qu, (uint8)(coin(60) ? 0 : (coin(50) ? 2 : 1)), coin(10) ? 1 : -1);
            note("Reserve b" + std::to_string(bi) + " offer " + std::to_string(off) + " qu " + std::to_string(qu) + " -> rc " + std::to_string(out.returnCode));
            break; }
        case 4: {   // create a buy request
            int bi = (int)r(4); QPIPE::CreateBuyRequest_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = buyerEvm[bi];
            in.quWanted = amount() * (1 + r(3)); in.minFill = coin(70) ? 1000000 : amount(); in.maxFill = coin(60) ? in.quWanted : amount();
            in.windowTicks = 300 + (uint32)r(3000); in.tokenMask = 1;
            if (coin(60)) { in.priceMode = QPIPE_PRICE_FIXED; in.price = 600000 + r(300000); }
            else { in.priceMode = QPIPE_PRICE_FLOATING; in.marginBps = (sint64)r(1001) - 500; in.price = coin(50) ? 800000 + r(200000) : 0; }
            if (coin(20)) in.guardLow = 500000 + r(250000);
            if (coin(15)) { in.swapAssetIssuer = ASSET_ISSUER; in.swapAssetName = ASSET_NAME; in.swapMinPerMillion = 1 + r(2000000); if (in.minFill < QPIPE_MIN_PIPE_QU) in.minFill = QPIPE_MIN_PIPE_QU; }
            sint64 bond = (sint64)(in.quWanted / 100) + (coin(50) ? (sint64)r(1000000) : 0);
            auto o = h.CreateBuyRequest(in, buyers[bi], bond);
            note("CreateBuyRequest b" + std::to_string(bi) + " " + std::to_string(in.quWanted) + " -> rc " + std::to_string(o.returnCode));
            break; }
        case 5: {   // a seller fills part of a buy request
            uint64 rq = pick(keys(h.s->requests)); if (!rq) break;
            QPIPE::BuyRequest b; h.s->requests.get(rq, b);
            int si = (int)r(4); uint64 qu = coin(70) && b.quRemaining ? 1 + r(b.quRemaining) : amount();
            if (coin(15)) qu = b.quRemaining;
            QPIPE::FillBuyRequest_input f{}; f.sellerAddr = sellerEvm[si]; f.requestId = rq; f.quAmount = qu; f.tokenIndex = 0;
            if (coin(30)) { f.frontend = FRONTEND; f.frontendFeeBps = r(QPIPE_MAX_FRONTEND_FEE_BPS + 1); }
            sint64 pay = (sint64)(qu + qu * 30 / 10000 + qu * f.frontendFeeBps / 10000) + (coin(20) ? (sint64)r(5000) - 2500 : 0);
            auto o = h.FillBuyRequest(f, sellers[si], pay < 0 ? 0 : pay);
            note("Fill s" + std::to_string(si) + " req " + std::to_string(rq) + " qu " + std::to_string(qu) + " -> rc " + std::to_string(o.returnCode));
            break; }
        case 6: case 7: {   // pay: submit a proof (fresh, or a replay of an already settled payment)
            uint64 rid = pick(keys(h.s->reservations)); if (!rid) break;
            QPIPE::Reservation res; h.s->reservations.get(rid, res);
            bool replay = coin(15) && !settledTxns.empty();
            uint64 txn = replay ? pick(settledTxns) : nextTxn++;
            id who = coin(90) ? res.buyer : buyers[r(4)];
            auto sp = h.submit(who, rid, txn);
            if (sp.returnCode == QPIPE_OK) pending[rid] = {sp.queryId, txn};
            else if (replay) replaysBlocked++;
            note(std::string(replay ? "Submit REPLAY" : "Submit") + " res " + std::to_string(rid) + " txn " + std::to_string(txn) + " -> rc " + std::to_string(sp.returnCode));
            break; }
        case 8: case 9: {   // the oracle answers a pending proof
            if (pending.empty()) break;
            auto it = pending.begin(); std::advance(it, r(pending.size()));
            uint64 rid = it->first; sint64 qid = it->second.first; uint64 txn = it->second.second; pending.erase(it);
            QPIPE::Reservation res; if (!h.s->reservations.get(rid, res)) break;
            QPIPE::Token t = h.s->tokens.get(res.tokenIndex);
            int kind = (int)r(10);
            uint64 micro = res.requiredMicro; Word to = res.sellerAddr; uint8 st = ORACLE_QUERY_STATUS_SUCCESS;
            if (kind == 6) micro -= 1; if (kind == 7) micro += 1; if (kind == 8) to = evm(0x99); if (kind == 9) st = coin(50) ? ORACLE_QUERY_STATUS_TIMEOUT : ORACLE_QUERY_STATUS_UNRESOLVABLE;
            bool wasSettled = settledKeys.count({txn, t.chainId}) > 0;
            uint64 trades0 = h.s->totalTrades;
            sint64 buyer0 = bal(res.buyer);
            if (nonceOfTxn.count(txn) && h.s->reservations.get(rid, res) && res.authQueryId >= 0 && res.authVerdict == QPIPE_VERDICT_PENDING)
            {
                // a replayed payment carries the nonce (or order reference) it was made with, not this reservation's
                if (t.proof == QPIPE_PROOF_ROUTER)
                    h.notifyRaw(res.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, paidLog(t.router, nonceOfTxn[txn], res.buyerAddr, t.address, res.sellerAddr, res.requiredMicro, t.decimals));
                else
                    h.notifyRaw(res.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(t.address, res.buyerAddr, nonceOfTxn[txn]));
            }
            h.notify(qid, st, transferLog(t.address, res.buyerAddr, to, micro, t.decimals));
            bool settled = h.s->totalTrades > trades0;
            note("Oracle res " + std::to_string(rid) + " txn " + std::to_string(txn) + " chain " + std::to_string(t.chainId) + " kind " + std::to_string(kind) + (settled ? " SETTLED" : ""));
            if (settled)
            {
                if (wasSettled) fail("a payment settled twice (txn " + std::to_string(txn) + ")");
                if (kind >= 6) fail("a wrong payment or failed oracle answer settled (kind " + std::to_string(kind) + ")");
                if (res.swapAssetName == 0 && bal(res.buyer) - buyer0 != (sint64)(res.quLocked - res.fee - res.frontendFee + res.bond))
                    fail("buyer received " + std::to_string(bal(res.buyer) - buyer0) + " QU, expected " + std::to_string(res.quLocked - res.fee - res.frontendFee + res.bond));
                settledTxns.push_back(txn); settledKeys.insert({txn, t.chainId}); nonceOfTxn[txn] = res.authNonce; settles++;
            }
            else if (wasSettled) replaysBlocked++;
            else if (kind >= 6) failures++;
            break; }
        case 10: {   // time passes; reservations may expire
            chain().tick += (uint32)(coin(70) ? r(400) : r(5000));
            note("tick +"); break; }
        case 11: {   // anyone tries to expire a reservation
            uint64 rid = pick(keys(h.s->reservations)); if (!rid) break;
            auto o = h.ExpireReservation({rid}, coin(50) ? KEEPER : buyers[r(4)], 0);
            if (o.returnCode == QPIPE_OK) { expiries++; pending.erase(rid); }
            note("Expire res " + std::to_string(rid) + " -> rc " + std::to_string(o.returnCode));
            break; }
        case 12: {   // cancel by the owner, or a stranger trying
            if (coin(50)) { uint64 off = pick(keys(h.s->offers)); if (!off) break; QPIPE::Offer o; h.s->offers.get(off, o);
                auto c = h.CancelOffer({off}, coin(80) ? o.seller : ATTACKER, 0); note("CancelOffer " + std::to_string(off) + " -> rc " + std::to_string(c.returnCode)); }
            else { uint64 rq = pick(keys(h.s->requests)); if (!rq) break; QPIPE::BuyRequest b; h.s->requests.get(rq, b);
                auto c = h.CancelBuyRequest({rq}, coin(80) ? b.buyer : ATTACKER, 0); note("CancelRequest " + std::to_string(rq) + " -> rc " + std::to_string(c.returnCode)); }
            break; }
        case 13: {   // the market moves (or the feed goes quiet: no update)
            if (coin(80)) { uint64 p = 550000 + r(450000); h.setMarket(p); lastMarketTick = chain().tick; note("market " + std::to_string(p)); }
            break; }
        case 14: {   // QSwap misbehaves, or someone sends QU straight to the contract
            int k = (int)r(6);
            if (k == 0) chain().qswapInactive = !chain().qswapInactive;
            if (k == 1) chain().qswapMoveFailsTimes = (int)r(3);
            if (k == 2) chain().pools[0].assetPerMillionQu = 500000 + (sint64)r(3000000);
            if (k == 3) chain().qswapFeeReserve = coin(50) ? 0 : 1000000;
            if (k == 4) h.incoming(ATTACKER, 1 + (sint64)r(5000000), TransferType::standardTransaction);
            if (k == 5) h.incoming(id(14, 0, 0, 0), 1 + (sint64)r(50000), TransferType::qpiTransfer);
            note("env " + std::to_string(k)); break; }
        case 16: {   // the seller confirms a payment without a proof (or someone else tries to)
            uint64 rid = pick(keys(h.s->reservations)); if (!rid) break;
            QPIPE::Reservation res; h.s->reservations.get(rid, res);
            bool bySeller = coin(80);
            id who = bySeller ? res.seller : (coin(50) ? res.buyer : ATTACKER);
            uint64 trades0 = h.s->totalTrades; sint64 buyer0 = bal(res.buyer);
            auto o = h.confirm(who, rid, (sint64)r(1000));
            note("Confirm res " + std::to_string(rid) + (bySeller ? " by seller" : " by other") + " -> rc " + std::to_string(o.returnCode));
            if (!bySeller && who != res.seller)
            {
                if (o.returnCode != QPIPE_ERR_NOT_AUTHORIZED || h.s->totalTrades != trades0) fail("someone other than the seller confirmed");
                break;
            }
            if (o.returnCode != QPIPE_OK || h.s->totalTrades != trades0 + 1 || h.s->reservations.contains(rid)) fail("seller confirmation did not settle");
            if (res.swapAssetName == 0 && who != res.buyer && bal(res.buyer) - buyer0 != (sint64)(res.quLocked - res.fee - res.frontendFee + res.bond))
                fail("confirmed buyer received the wrong QU");
            pending.erase(rid); confirms++;
            break; }
        case 15: {   // epoch change: fees burned and paid out, old records pruned, feed dropped; or a stranded retry
            if (coin(30))
            {
                if (coin(30)) { bool a = gov(h, QPIPE_GOV_ACTION_FEE, (sint64)r(3000)); note(std::string("gov actionFee ") + (a ? "applied" : "rejected")); }
                if (coin(30)) { bool a = gov(h, QPIPE_GOV_BOND_BURN_PERCENT, (sint64)r(60)); note(std::string("gov bondBurn ") + (a ? "applied" : "rejected")); }
                if (coin(30)) { bool a = gov(h, QPIPE_GOV_RESERVE_TARGET, coin(50) ? 0 : (sint64)r(1000000000000LL)); note(std::string("gov reserveTarget ") + (a ? "applied" : "rejected")); }
                if (coin(20)) chain().selfReserve = (sint64)r(2000000000ULL);
                h.endEpoch(); h.beginEpoch(); note("epoch");
            }
            else { uint64 sid = pick(keys(h.s->stranded)); if (sid) { auto o = h.RetryPipeDelivery({sid}, KEEPER, (sint64)r(300)); note("retry stranded -> rc " + std::to_string(o.returnCode)); } }
            break; }
        }
        check();
    }

    [[noreturn]] void fail(const std::string& why)
    {
        std::ostringstream o; o << "INVARIANT BROKEN: " << why << "\nlast actions:\n"; for (auto& t : trail) o << "  " << t << "\n";
        ADD_FAILURE() << o.str(); throw std::runtime_error("fuzz");
    }

    void check()
    {
        // 1. every QU the contract holds is owed to someone: open offers, bonds, locked fills, fees
        sint64 owed = h.s->pendingFees;
        std::map<uint64, uint64> reservedByOffer; std::map<uint64, uint32> fillsByRequest;
        for (uint64 k : keys(h.s->offers)) { QPIPE::Offer o; h.s->offers.get(k, o); owed += (sint64)(o.quAvailable + o.quReserved); if (o.open && o.quAvailable == 0 && o.quReserved == 0) fail("empty offer left open"); }
        for (uint64 k : keys(h.s->requests)) { QPIPE::BuyRequest b; h.s->requests.get(k, b); owed += (sint64)b.bondRemaining; if (b.quRemaining == 0 && b.activeFills == 0) fail("empty request left in the table"); }
        for (uint64 k : keys(h.s->reservations))
        {
            QPIPE::Reservation x; h.s->reservations.get(k, x);
            owed += (sint64)x.bond + (x.sourceType == QPIPE_SRC_REQUEST ? (sint64)x.quLocked : 0);
            if (x.fee > x.quLocked) fail("fee larger than the locked QU");
            if (x.sourceType == QPIPE_SRC_OFFER) { reservedByOffer[x.sourceId] += x.quLocked; if (!h.s->offers.contains(x.sourceId)) fail("reservation outlived its offer"); }
            else { fillsByRequest[x.sourceId]++; if (!h.s->requests.contains(x.sourceId)) fail("fill outlived its request"); }
        }
        if (bal(MOCK_CONTRACT_ID) != owed) fail("contract holds " + std::to_string(bal(MOCK_CONTRACT_ID)) + " QU but owes " + std::to_string(owed));
        // 2. each offer's reserved QU is exactly what its live reservations hold; each request counts its fills
        for (uint64 k : keys(h.s->offers)) { QPIPE::Offer o; h.s->offers.get(k, o); if (o.quReserved != reservedByOffer[k]) fail("offer " + std::to_string(k) + " reserved " + std::to_string(o.quReserved) + " != " + std::to_string(reservedByOffer[k])); }
        for (uint64 k : keys(h.s->requests)) { QPIPE::BuyRequest b; h.s->requests.get(k, b); if (b.activeFills != fillsByRequest[k]) fail("request fill count mismatch"); }
        // 3. one pair lock per live reservation
        if (h.s->activePairs.population() != h.s->reservations.population()) fail("pair locks out of step with reservations");
        // 4. no QU created or destroyed anywhere
        sint64 total = chain().burned + chain().dividends + chain().oracleFeesBurned;
        for (auto& [who, b] : chain().balances) total += b;
        if (total != 0) fail("QU not conserved: off by " + std::to_string(total));
        // 5. QPipe never keeps an asset except a recorded stranded delivery
        sint64 strandedUnits = 0; for (uint64 k : keys(h.s->stranded)) { QPIPE::StrandedAsset a; h.s->stranded.get(k, a); strandedUnits += a.amount; }
        if (assetUnits(MOCK_CONTRACT_ID, ASSET_ISSUER, ASSET_NAME) != strandedUnits) fail("contract holds unrecorded asset units");
        if (bal(MOCK_QSWAP_ID) < 0) fail("QSwap balance negative");
        // 6. every settled trade is on the tape
        if (h.s->tradeHistoryCount != h.s->totalTrades) fail("trade tape out of step with settlements");
    }
};

static uint64 envOr(const char* k, uint64 d) { const char* v = getenv(k); return v ? strtoull(v, nullptr, 10) : d; }

TEST(QPIPE, FuzzManyPartialTradesKeepsEveryInvariant)
{
    uint64 runs = envOr("QPIPE_FUZZ_RUNS", 60), steps = envOr("QPIPE_FUZZ_STEPS", 400), seed0 = envOr("QPIPE_FUZZ_SEED", 1);
    sint64 settles = 0, failures = 0, expiries = 0, replays = 0, pipes = 0, partialOffers = 0;
    for (uint64 run = 0; run < runs; run++)
    {
        uint64 seed = seed0 + run;
        Fuzz z(seed);
        try { for (uint64 i = 0; i < steps; i++) z.step(); }
        catch (const std::runtime_error&) { FAIL() << "seed " << seed << " (rerun with QPIPE_FUZZ_SEED=" << seed << " QPIPE_FUZZ_RUNS=1)"; }
        settles += z.settles + z.confirms; failures += z.failures; expiries += z.expiries; replays += z.replaysBlocked; pipes += z.pipes;
        for (uint64 k : z.keys(z.h.s->offers)) { QPIPE::Offer o; z.h.s->offers.get(k, o); if (o.quReserved || o.quAvailable) partialOffers++; }
    }
    printf("[ fuzz ] %llu runs x %llu steps: %lld settled, %lld wrong payments rejected, %lld replays blocked, %lld expiries, %lld piped reservations attempted\n",
        (unsigned long long)runs, (unsigned long long)steps, (long long)settles, (long long)failures, (long long)replays, (long long)expiries, (long long)pipes);
    EXPECT_GT(settles, 0);
}

// Found by the fuzz test: a sold-out offer and an emptied buy request must leave the tables
TEST(QPIPE, OfferThatSellsOutIsRemoved)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 30000000ULL);
    auto r1 = h.reserve(BUYER, BUYER_EVM, off, 10000000ULL); ASSERT_EQ(r1.returnCode, QPIPE_OK);
    auto r2 = h.reserve(SELLER2, ATTACKER_EVM, off, 20000000ULL); ASSERT_EQ(r2.returnCode, QPIPE_OK);   // the rest
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, r1.reservationId, r1.requiredMicro, 1);
    EXPECT_TRUE(h.GetOffer({off}).found);                     // still waiting on the second fill
    h.settle(SELLER2, ATTACKER_EVM, SELLER_EVM, r2.reservationId, r2.requiredMicro, 2);
    EXPECT_FALSE(h.GetOffer({off}).found);                    // sold out: slot freed
    EXPECT_EQ(h.s->offers.population(), 0u);
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), h.GetInfo({}).pendingFees);
}

TEST(QPIPE, BuyRequestEmptiedByAnUnpaidFillIsClosed)
{
    H h; h.setupTokens();
    QPIPE::CreateBuyRequest_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = BUYER_EVM; in.price = 742000; in.quWanted = 20000000ULL;
    in.minFill = 1000000ULL; in.maxFill = 20000000ULL; in.windowTicks = 1800; in.tokenMask = 1;
    auto cr = h.CreateBuyRequest(in, BUYER, 200000); ASSERT_EQ(cr.returnCode, QPIPE_OK);
    QPIPE::FillBuyRequest_input f{}; f.sellerAddr = SELLER_EVM; f.requestId = cr.requestId; f.quAmount = 20000000ULL; f.tokenIndex = 0;
    auto fr = h.FillBuyRequest(f, SELLER, 20060000); ASSERT_EQ(fr.returnCode, QPIPE_OK);
    sint64 s0 = bal(SELLER);
    chain().tick += 100000;                                   // the buyer never pays
    ASSERT_EQ(h.ExpireReservation({fr.reservationId}, KEEPER).returnCode, QPIPE_OK);
    EXPECT_GE(bal(SELLER) - s0, 20060000);                    // seller's QU back, plus the forfeited bond share
    EXPECT_FALSE(h.GetBuyRequest({cr.requestId}).found);      // nothing left to fill: closed
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), 0);
}

TEST(QPIPE, FindReservationByAddressPair)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::FindReservation_input f{}; f.buyerAddr = BUYER_EVM; f.sellerAddr = SELLER_EVM;
    EXPECT_FALSE(h.FindReservation(f).found);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL); ASSERT_EQ(r.returnCode, QPIPE_OK);
    auto o = h.FindReservation(f);
    EXPECT_TRUE(o.found); EXPECT_EQ(o.reservationId, r.reservationId);
    QPIPE::FindReservation_input g{}; g.buyerAddr = SELLER_EVM; g.sellerAddr = BUYER_EVM;   // the other way round
    EXPECT_FALSE(h.FindReservation(g).found);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, r.reservationId, r.requiredMicro, 1);
    EXPECT_FALSE(h.FindReservation(f).found);                                               // gone once settled
}

// ------------------------------------------------------------------ on-chain market data

TEST(QPIPE, PriceHistorySamplesAboutEveryFifteenMinutes)
{
    H h;
    h.setMarket(300000);                                            // first update is always kept
    chain().tick += 100; h.setMarket(301000);                       // too soon: not sampled
    chain().tick += QPIPE_PRICE_HISTORY_EVERY_TICKS; h.setMarket(302000);
    auto o = h.GetPriceHistory({});
    ASSERT_EQ(o.count, 2u);
    EXPECT_EQ(o.points.get(0).price, 300000u);
    EXPECT_EQ(o.points.get(1).price, 302000u);
    EXPECT_EQ(o.points.get(1).tick - o.points.get(0).tick, 100u + QPIPE_PRICE_HISTORY_EVERY_TICKS);
    h.priceReply(0, 1);                                             // invalid replies are never sampled
    chain().tick += QPIPE_PRICE_HISTORY_EVERY_TICKS; h.priceReply(5, 0);
    EXPECT_EQ(h.GetPriceHistory({}).count, 2u);
    for (uint64 i = 0; i < QPIPE_PRICE_HISTORY + 3; i++) { chain().tick += QPIPE_PRICE_HISTORY_EVERY_TICKS; h.setMarket(400000 + i); }
    o = h.GetPriceHistory({});
    EXPECT_EQ(o.count, QPIPE_PRICE_HISTORY + 5);                    // the ring wraps: newest overwrites oldest
    EXPECT_EQ(o.points.get((o.count - 1) % QPIPE_PRICE_HISTORY).price, 400000u + QPIPE_PRICE_HISTORY + 2);
}

TEST(QPIPE, RecentTradesRecordEverySettlementAndNothingElse)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL, 742000);
    auto r1 = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL); ASSERT_EQ(r1.returnCode, QPIPE_OK);
    auto r2 = h.reserve(SELLER2, ATTACKER_EVM, off, 20000000ULL, 1); ASSERT_EQ(r2.returnCode, QPIPE_OK);
    EXPECT_EQ(h.res(r1.reservationId).price, 742000u);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, r1.reservationId, r1.requiredMicro, 1);
    chain().tick += 100000; ASSERT_EQ(h.ExpireReservation({r2.reservationId}, KEEPER).returnCode, QPIPE_OK);   // unpaid: not a trade
    auto t = h.GetRecentTrades({});
    ASSERT_EQ(t.count, 1u);
    EXPECT_EQ(t.trades.get(0).price, 742000u); EXPECT_EQ(t.trades.get(0).qu, 50000000u);
    EXPECT_EQ(t.trades.get(0).tokenIndex, 0); EXPECT_EQ(t.trades.get(0).sourceType, QPIPE_SRC_OFFER);
    // a filled buy request is recorded with its own price and side
    QPIPE::CreateBuyRequest_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = BUYER_EVM; in.price = 750000; in.quWanted = 20000000ULL;
    in.minFill = 1000000ULL; in.maxFill = 20000000ULL; in.windowTicks = 1800; in.tokenMask = 1;
    auto cr = h.CreateBuyRequest(in, BUYER, 200000); ASSERT_EQ(cr.returnCode, QPIPE_OK);
    QPIPE::FillBuyRequest_input f{}; f.sellerAddr = SELLER2_EVM; f.requestId = cr.requestId; f.quAmount = 20000000ULL; f.tokenIndex = 0;
    auto fr = h.FillBuyRequest(f, SELLER2, 20060000); ASSERT_EQ(fr.returnCode, QPIPE_OK);
    h.settle(BUYER, BUYER_EVM, SELLER2_EVM, fr.reservationId, fr.requiredMicro, 2);
    t = h.GetRecentTrades({});
    ASSERT_EQ(t.count, 2u);
    EXPECT_EQ(t.trades.get(1).price, 750000u); EXPECT_EQ(t.trades.get(1).qu, 20000000u); EXPECT_EQ(t.trades.get(1).sourceType, QPIPE_SRC_REQUEST);
    EXPECT_GE(t.trades.get(1).tick, t.trades.get(0).tick);
}

// ================================================================== router payments (QPipeRouter)

static uint64 routedOffer(H& h, uint16 mask)
{
    QPIPE::CreateOffer_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.sellerAddr = SELLER_EVM; in.price = 740000; in.minFill = 1000000;
    in.maxFill = 100000000000ULL; in.windowTicks = 1800; in.tokenMask = mask;
    auto o = h.CreateOffer(in, SELLER, 500000000); EXPECT_EQ(o.returnCode, QPIPE_OK); return o.offerId;
}

// A USDT payment through QPipeRouter: Transfer at log k, Paid right after it.
TEST(QPIPE, RouterPaymentSettles)
{
    H h; h.setupTokens(); h.autoAuth = false;
    uint8 t = h.forceRouterToken(USDT_ROUTED, ROUTER_EVM, OI::EvmLogRead::ChainId::ethereum, 6);
    uint64 off = routedOffer(h, (uint16)(1u << t));
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL, t);
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    QPIPE::Reservation rs = h.res(r.reservationId);

    auto sp = h.submit(BUYER, r.reservationId, 41, 0);                     // the Transfer can be log 0: Paid follows it
    ASSERT_EQ(sp.returnCode, QPIPE_OK);
    ASSERT_GE(chain().queries.size(), 2u);
    EXPECT_EQ(chain().queries[chain().queries.size() - 2].query.logIndex, 1u);   // companion: Paid, right after
    EXPECT_EQ(chain().queries.back().query.logIndex, 0u);                        // the Transfer
    EXPECT_EQ(chain().queries.back().query.chainId, OI::EvmLogRead::ChainId::ethereum);

    sint64 b0 = bal(BUYER);
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, paidLog(ROUTER_EVM, rs.authNonce, BUYER_EVM, USDT_ROUTED, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_TRUE(h.resExists(r.reservationId));                             // waits for the other half
    h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ROUTED, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(h.resExists(r.reservationId));
    uint64 fee = 50000000ULL * 30 / 10000;
    EXPECT_EQ(bal(BUYER) - b0, (sint64)(50000000ULL - fee + 500000));
    QPIPE::IsPaymentUsed_input u{}; u.paymentRef = ref64(hash32(41)); u.chainId = OI::EvmLogRead::ChainId::ethereum; u.paymentIndex = 0; u.rail = QPIPE_RAIL_EVM_LOG;
    EXPECT_TRUE(h.IsPaymentUsed(u).used);
}

TEST(QPIPE, RouterPaymentWith18DecimalToken)
{
    H h; h.setupTokens();
    uint8 t = h.forceRouterToken(evm(0x93), ROUTER_EVM, OI::EvmLogRead::ChainId::bsc, 18);
    uint64 off = routedOffer(h, (uint16)(1u << t));
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL, t);
    auto sp = h.submit(BUYER, r.reservationId, 42, 7);
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(evm(0x93), BUYER_EVM, SELLER_EVM, r.requiredMicro, 18));
    EXPECT_FALSE(h.resExists(r.reservationId));
}

// Every field of Paid is checked; any mismatch is the buyer's failure, and nothing settles.
TEST(QPIPE, RouterPaidEveryCheckRejects)
{
    H h; h.setupTokens(); h.autoAuth = false;
    uint8 t = h.forceRouterToken(USDT_ROUTED, ROUTER_EVM, OI::EvmLogRead::ChainId::ethereum, 6);
    uint8 other = h.forceRouterToken(evm(0x94), evm(0x95), OI::EvmLogRead::ChainId::ethereum, 6);   // another token with its own router
    uint64 off = routedOffer(h, (uint16)((1u << t) | (1u << other)));
    auto r = h.reserve(BUYER, BUYER_EVM, off, 20000000ULL, t);
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    QPIPE::Reservation rs = h.res(r.reservationId);
    const uint64 m = r.requiredMicro;
    const OI::EvmLogRead::OracleReply good = paidLog(ROUTER_EVM, rs.authNonce, BUYER_EVM, USDT_ROUTED, SELLER_EVM, m, 6);

    std::vector<std::pair<const char*, OI::EvmLogRead::OracleReply>> bad;
    bad.push_back({"emitted by the token, not the router", paidLog(USDT_ROUTED, rs.authNonce, BUYER_EVM, USDT_ROUTED, SELLER_EVM, m, 6)});
    bad.push_back({"emitted by another token's router", paidLog(evm(0x95), rs.authNonce, BUYER_EVM, USDT_ROUTED, SELLER_EVM, m, 6)});
    bad.push_back({"another order's reference", paidLog(ROUTER_EVM, nonceBytes(7), BUYER_EVM, USDT_ROUTED, SELLER_EVM, m, 6)});
    bad.push_back({"paid by someone else", paidLog(ROUTER_EVM, rs.authNonce, ATTACKER_EVM, USDT_ROUTED, SELLER_EVM, m, 6)});
    bad.push_back({"another token", paidLog(ROUTER_EVM, rs.authNonce, BUYER_EVM, evm(0x94), SELLER_EVM, m, 6)});
    bad.push_back({"to another seller", paidLog(ROUTER_EVM, rs.authNonce, BUYER_EVM, USDT_ROUTED, SELLER2_EVM, m, 6)});
    bad.push_back({"one micro short", paidLog(ROUTER_EVM, rs.authNonce, BUYER_EVM, USDT_ROUTED, SELLER_EVM, m - 1, 6)});
    bad.push_back({"one micro over", paidLog(ROUTER_EVM, rs.authNonce, BUYER_EVM, USDT_ROUTED, SELLER_EVM, m + 1, 6)});
    { auto x = good; x.topics.set(0, 0x07); bad.push_back({"wrong event signature", x}); }
    { auto x = good; x.topics.set(31, 0x00); bad.push_back({"event signature, last byte", x}); }
    { auto x = good; x.topicCount = 3; bad.push_back({"three topics", x}); }
    { auto x = good; x.dataLen = 32; bad.push_back({"one data word", x}); }
    { auto x = good; x.data.set(40, 1); bad.push_back({"amount above 64 bits", x}); }
    { auto x = good; x.code = OI::EvmLogRead::RESULT_TX_NOT_FINALIZED; bad.push_back({"not finalized", x}); }
    bad.push_back({"an EIP-3009 authorization instead", authLog(USDT_ROUTED, BUYER_EVM, rs.authNonce)});

    uint8 failures = 0;
    for (auto& [what, reply] : bad)
    {
        auto sp = h.submit(BUYER, r.reservationId, 100 + failures, 2);
        ASSERT_EQ(sp.returnCode, QPIPE_OK) << what;
        h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, reply);
        h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ROUTED, BUYER_EVM, SELLER_EVM, m, 6));
        ASSERT_TRUE(h.resExists(r.reservationId)) << what;
        EXPECT_EQ(h.res(r.reservationId).buyerFailures, ++failures) << what;
        h.s->params.maxBuyerFailures = 20;
    }
    // and the good one settles
    auto sp = h.submit(BUYER, r.reservationId, 200, 2);
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, good);
    h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ROUTED, BUYER_EVM, SELLER_EVM, m, 6));
    EXPECT_FALSE(h.resExists(r.reservationId));
}

// The token's own Transfer is still required: a Paid log alone (e.g. from a buggy router) settles nothing,
// and a fee-on-transfer token that delivers less than Paid says is rejected.
TEST(QPIPE, RouterTransferStillChecked)
{
    H h; h.setupTokens(); h.autoAuth = false;
    uint8 t = h.forceRouterToken(USDT_ROUTED, ROUTER_EVM, OI::EvmLogRead::ChainId::ethereum, 6);
    uint64 off = routedOffer(h, (uint16)(1u << t));
    auto r = h.reserve(BUYER, BUYER_EVM, off, 20000000ULL, t);
    QPIPE::Reservation rs = h.res(r.reservationId);
    auto paid = paidLog(ROUTER_EVM, rs.authNonce, BUYER_EVM, USDT_ROUTED, SELLER_EVM, r.requiredMicro, 6);

    auto sp = h.submit(BUYER, r.reservationId, 1, 3);
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, paid);
    h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, codeOnly(OI::EvmLogRead::RESULT_LOG_INDEX_OUT_OF_RANGE));
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, 1);

    sp = h.submit(BUYER, r.reservationId, 2, 3);
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, paid);
    h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ROUTED, BUYER_EVM, SELLER_EVM, r.requiredMicro - r.requiredMicro / 1000, 6));
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, 2);                    // 0.1% fee taken in transit
    EXPECT_TRUE(h.resExists(r.reservationId));
}

// The old-payment attack on a router token: an old routed payment to the seller, from the victim's address,
// with the right amount, still carries another order's reference.
TEST(QPIPE, RouterOldPaymentCannotBeClaimed)
{
    H h; h.setupTokens(); h.autoAuth = false;
    uint8 t = h.forceRouterToken(USDT_ROUTED, ROUTER_EVM, OI::EvmLogRead::ChainId::ethereum, 6);
    uint64 off = routedOffer(h, (uint16)(1u << t));
    auto r = h.reserve(ATTACKER, BUYER_EVM, off, 20000000ULL, t);             // names the victim's address
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    auto sp = h.submit(ATTACKER, r.reservationId, 9, 4);
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, paidLog(ROUTER_EVM, nonceBytes(0x33), BUYER_EVM, USDT_ROUTED, SELLER_EVM, r.requiredMicro, 6));
    h.notifyRaw(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ROUTED, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_TRUE(h.resExists(r.reservationId));
    EXPECT_EQ(h.res(r.reservationId).buyerFailures, 1);
    EXPECT_EQ(h.GetInfo({}).totalTrades, 0u);
}

// Log index bounds differ by proof: EIP-3009 needs room before the Transfer, router payments after it.
TEST(QPIPE, LogIndexBoundsByProof)
{
    H h; h.setupTokens();
    uint8 t = h.forceRouterToken(USDT_ROUTED, ROUTER_EVM, OI::EvmLogRead::ChainId::ethereum, 6);
    uint64 off = routedOffer(h, (uint16)(1u | (1u << t)));
    auto r3009 = h.reserve(BUYER, BUYER_EVM, off, 20000000ULL, 0);
    auto rRouted = h.reserve(SELLER2, ATTACKER_EVM, off, 20000000ULL, t);
    ASSERT_EQ(r3009.returnCode, QPIPE_OK); ASSERT_EQ(rRouted.returnCode, QPIPE_OK);
    EXPECT_EQ(h.submit(BUYER, r3009.reservationId, 1, 0).returnCode, QPIPE_ERR_INVALID_INPUT);
    EXPECT_EQ(h.submit(SELLER2, rRouted.reservationId, 2, QPIPE_MAX_LOG_INDEX).returnCode, QPIPE_ERR_INVALID_INPUT);
    EXPECT_EQ(h.submit(SELLER2, rRouted.reservationId, 3, 0xFFFFFFFFFFFFFFFFULL).returnCode, QPIPE_ERR_INVALID_INPUT);
    EXPECT_EQ(h.submit(SELLER2, rRouted.reservationId, 4, QPIPE_MAX_LOG_INDEX - 1).returnCode, QPIPE_OK);
    EXPECT_EQ(chain().queries[chain().queries.size() - 2].query.logIndex, QPIPE_MAX_LOG_INDEX);
}

// One offer can accept an EIP-3009 token and a router token of the same currency; each reservation is
// proven the way its token requires.
TEST(QPIPE, OneOfferBothProofKinds)
{
    H h; h.setupTokens();
    uint8 t = h.forceRouterToken(USDT_ROUTED, ROUTER_EVM, OI::EvmLogRead::ChainId::ethereum, 6);
    uint64 off = routedOffer(h, (uint16)(1u | (1u << t)));
    auto a = h.reserve(BUYER, BUYER_EVM, off, 20000000ULL, 0);
    auto b = h.reserve(SELLER2, ATTACKER_EVM, off, 30000000ULL, t);
    ASSERT_EQ(a.returnCode, QPIPE_OK); ASSERT_EQ(b.returnCode, QPIPE_OK);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, a.reservationId, a.requiredMicro, 1);
    auto sp = h.submit(SELLER2, b.reservationId, 2, 5);
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ROUTED, ATTACKER_EVM, SELLER_EVM, b.requiredMicro, 6));
    EXPECT_FALSE(h.resExists(a.reservationId));
    EXPECT_FALSE(h.resExists(b.reservationId));
    EXPECT_EQ(h.GetInfo({}).totalTrades, 2u);
}

// Router candidates: the router address is part of the candidate and is validated; EIP-3009 candidates name none.
TEST(QPIPE, RouterCandidateValidation)
{
    H h(true); giveShares();
    QPIPE::RegisterTokenCandidate_input t{}; t.rail = QPIPE_RAIL_EVM_LOG; t.address = evm(0xA1); t.chainId = OI::EvmLogRead::ChainId::arbitrum;
    t.decimals = 6; t.currency = QPIPE_CURRENCY_USD; t.proof = QPIPE_PROOF_ROUTER;
    sint64 before = bal(SELLER);
    t.router = evm(0); t.router.setAll(0);
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);   // no router
    t.router = evm(0xA2); t.router.set(0, 1);
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);   // not an EVM address
    t.router = evm(0xA1);
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);   // the token itself
    t.proof = QPIPE_PROOF_COUNT; t.router = evm(0xA2);
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);   // unknown proof kind
    t.proof = QPIPE_PROOF_EIP3009;
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);   // EIP-3009 names no router
    t.proof = QPIPE_PROOF_COUNT; t.router.setAll(0);
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_INVALID_INPUT);   // unknown proof kind, no router either
    t.router = evm(0xA2);
    EXPECT_EQ(bal(SELLER), before - 600);                                                                                  // all refunded
    t.proof = QPIPE_PROOF_ROUTER;
    auto r = h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE);
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    auto c = h.GetTokenCandidates({}).candidates.get(0);
    EXPECT_EQ(c.token.proof, QPIPE_PROOF_ROUTER);
    EXPECT_TRUE(sameWord(c.token.router, evm(0xA2)));
    // the same token can't be registered again under the other proof kind
    t.address = evm(0xA1); t.proof = QPIPE_PROOF_EIP3009; t.router.setAll(0);
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_TOKEN);
    // activated by vote, it keeps its proof and router and trades
    uint16 idx = h.propose(SH_A, QPIPE_GOV_ACTIVATE_CANDIDATE, (sint64)r.candidateId);
    ASSERT_TRUE(h.vote(SH_A, idx, 1)); ASSERT_TRUE(h.vote(SH_B, idx, 1));
    h.endEpoch();
    auto tk = h.GetTokens({});
    ASSERT_EQ(tk.tokenCount, 10u);
    EXPECT_EQ(tk.tokens.get(9).proof, QPIPE_PROOF_ROUTER);
    EXPECT_TRUE(sameWord(tk.tokens.get(9).router, evm(0xA2)));
    for (int i = 0; i < 9; i++) EXPECT_EQ(tk.tokens.get(i).proof, QPIPE_PROOF_EIP3009) << i;   // launch tokens: EIP-3009
}

// ================================================================== seller confirmation

TEST(QPIPE, SellerConfirmsWithoutProof)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    size_t q0 = chain().queries.size();
    sint64 b0 = bal(BUYER), a0 = bal(ATTACKER);
    EXPECT_EQ(h.confirm(BUYER, r.reservationId, 5).returnCode, QPIPE_ERR_NOT_AUTHORIZED);     // not the buyer
    EXPECT_EQ(h.confirm(ATTACKER, r.reservationId, 7).returnCode, QPIPE_ERR_NOT_AUTHORIZED);  // nor anyone else
    EXPECT_EQ(bal(BUYER), b0 - 5); EXPECT_EQ(bal(ATTACKER), a0 - 7);                          // under the action fee: all kept
    EXPECT_EQ(h.confirm(SELLER, 999999).returnCode, QPIPE_ERR_NOT_FOUND);
    EXPECT_TRUE(h.resExists(r.reservationId));

    sint64 s0 = bal(SELLER);
    EXPECT_EQ(h.confirm(SELLER, r.reservationId, 3).returnCode, QPIPE_OK);
    EXPECT_EQ(bal(SELLER), s0 - 3);                                                          // the 3 QU sent counts toward the action fee
    EXPECT_FALSE(h.resExists(r.reservationId));
    uint64 fee = 50000000ULL * 30 / 10000;
    EXPECT_EQ(bal(BUYER) - b0, (sint64)(50000000ULL - fee + 500000) - 5);                    // as if proven (less the 5 QU it sent above)
    EXPECT_EQ(h.GetInfo({}).pendingFees, (sint64)fee);
    EXPECT_EQ(h.GetInfo({}).totalTrades, 1u);
    EXPECT_EQ(h.GetOffer({off}).offer.quReserved, 0u);
    EXPECT_EQ(chain().queries.size(), q0);                                                   // no oracle involved
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), (sint64)(450000000ULL + fee));
    EXPECT_EQ(h.confirm(SELLER, r.reservationId).returnCode, QPIPE_ERR_NOT_FOUND);           // only once
}

// Confirming while a proof is being checked settles once; the late oracle replies change nothing, and the
// submitted payment reference is not marked used.
TEST(QPIPE, SellerConfirmsWhileVerifying)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    auto sp = h.submit(BUYER, r.reservationId, 77, 3);
    ASSERT_EQ(h.res(r.reservationId).status, QPIPE_RES_VERIFYING);
    sint64 b0 = bal(BUYER);
    EXPECT_EQ(h.s->queryToReservation.population(), 2u);
    EXPECT_EQ(h.confirm(SELLER, r.reservationId).returnCode, QPIPE_OK);
    EXPECT_EQ(h.s->queryToReservation.population(), 0u);                       // the pending queries are forgotten
    sint64 b1 = bal(BUYER);
    EXPECT_GT(b1, b0);
    h.notify(sp.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    h.notifyRaw(sp.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, nonceBytes(1)));
    EXPECT_EQ(bal(BUYER), b1);
    EXPECT_EQ(h.GetInfo({}).totalTrades, 1u);
    QPIPE::IsPaymentUsed_input u{}; u.paymentRef = ref64(hash32(77)); u.chainId = OI::EvmLogRead::ChainId::arbitrum; u.paymentIndex = 3; u.rail = QPIPE_RAIL_EVM_LOG;
    EXPECT_FALSE(h.IsPaymentUsed(u).used);
}

// After the deadline the seller can still confirm, until someone expires the reservation.
TEST(QPIPE, SellerConfirmsAfterDeadlineUntilExpired)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto a = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL);
    auto b = h.reserve(SELLER2, ATTACKER_EVM, off, 20000000ULL, 1);
    chain().tick += 100000;
    EXPECT_EQ(h.confirm(SELLER, a.reservationId).returnCode, QPIPE_OK);
    ASSERT_EQ(h.ExpireReservation({b.reservationId}, KEEPER).returnCode, QPIPE_OK);
    EXPECT_EQ(h.confirm(SELLER, b.reservationId).returnCode, QPIPE_ERR_NOT_FOUND);
    EXPECT_EQ(h.GetInfo({}).totalTrades, 1u);
}

// On a buy request the seller is whoever filled it; the request's books close as on a proven payment.
TEST(QPIPE, SellerConfirmsBuyRequestFill)
{
    H h; h.setupTokens();
    QPIPE::CreateBuyRequest_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = BUYER_EVM; in.price = 742000; in.quWanted = 100000000ULL;
    in.minFill = 10000000ULL; in.maxFill = 100000000ULL; in.windowTicks = 1800; in.tokenMask = 1;
    auto cr = h.CreateBuyRequest(in, BUYER, 1000000); ASSERT_EQ(cr.returnCode, QPIPE_OK);
    QPIPE::FillBuyRequest_input f{}; f.sellerAddr = SELLER_EVM; f.requestId = cr.requestId; f.quAmount = 100000000ULL;
    auto fr = h.FillBuyRequest(f, SELLER, 100300000); ASSERT_EQ(fr.returnCode, QPIPE_OK);
    EXPECT_EQ(h.confirm(BUYER, fr.reservationId).returnCode, QPIPE_ERR_NOT_AUTHORIZED);     // the requester isn't the seller
    sint64 b0 = bal(BUYER);
    EXPECT_EQ(h.confirm(SELLER, fr.reservationId).returnCode, QPIPE_OK);
    EXPECT_EQ(bal(BUYER) - b0, 100000000 + 1000000);                                         // QU + the whole bond back
    EXPECT_FALSE(h.GetBuyRequest({cr.requestId}).found);                                     // fully filled: closed
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), 300000);                                                // only the fee stays
}

// Seller confirmation also settles a QSwap-piped reservation through the pipe.
TEST(QPIPE, SellerConfirmsPipedReservation)
{
    H h; h.setupTokens();
    chain().pools.push_back({ASSET_ISSUER, ASSET_NAME, 2000000});
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    uint64 fee = 50000000ULL * 30 / 10000;
    sint64 expectOut = poolOut((sint64)(50000000ULL - fee) - 100);
    auto r = h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME, expectOut - 1000);
    ASSERT_EQ(r.returnCode, QPIPE_OK);
    EXPECT_EQ(h.confirm(SELLER, r.reservationId).returnCode, QPIPE_OK);
    EXPECT_FALSE(h.resExists(r.reservationId));
    EXPECT_EQ(assetUnits(BUYER, ASSET_ISSUER, ASSET_NAME), expectOut);
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), (sint64)(450000000ULL + fee));
}

// ============================================================ frontend fee, action fee, reserve target, exhaustion


// An offer taker's frontend is paid on settlement only, out of the QU the buyer receives.
TEST(QPIPE, FrontendFeeOnOfferIsPaidOnSettlementOnly)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_input in{}; in.buyerAddr = BUYER_EVM; in.offerId = off; in.quAmount = 50000000ULL; in.tokenIndex = 0;
    in.frontend = FRONTEND; in.frontendFeeBps = 50;
    auto r = h.Reserve(in, BUYER, 500000); ASSERT_EQ(r.returnCode, QPIPE_OK);
    EXPECT_EQ(h.res(r.reservationId).frontendFee, 250000u);
    sint64 b0 = bal(BUYER);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, r.reservationId, r.requiredMicro, 1);
    EXPECT_EQ(bal(FRONTEND), 250000);                                               // 0.5% of 50M
    EXPECT_EQ(bal(BUYER) - b0, 50000000 - 150000 - 250000 + 500000 - 2100);         // QU less both fees, bond back
    EXPECT_EQ(h.GetInfo({}).totalFrontendFees, 250000);
    EXPECT_EQ(h.GetInfo({}).pendingFees, 150000);                                   // the contract's own fee is unchanged

    // an unpaid reservation pays the frontend nothing
    auto r2 = h.Reserve(in, BUYER, 500000); ASSERT_EQ(r2.returnCode, QPIPE_OK);
    chain().tick += 1801;
    EXPECT_EQ(h.ExpireReservation({r2.reservationId}, KEEPER).returnCode, QPIPE_OK);
    EXPECT_EQ(bal(FRONTEND), 250000);
    EXPECT_EQ(h.GetOffer({off}).offer.quAvailable, 450000000u);                     // all QU back in the offer
}

// A filling seller pays its frontend's fee on top, like the taker fee; the buyer still gets the whole fill.
TEST(QPIPE, FrontendFeeOnFillIsPaidBySellerOnTop)
{
    H h; h.setupTokens();
    QPIPE::CreateBuyRequest_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = BUYER_EVM; in.price = 742000; in.quWanted = 100000000ULL;
    in.minFill = 10000000ULL; in.maxFill = 100000000ULL; in.windowTicks = 1800; in.tokenMask = 1;
    auto cr = h.CreateBuyRequest(in, BUYER, 1000000); ASSERT_EQ(cr.returnCode, QPIPE_OK);
    QPIPE::FillBuyRequest_input f{}; f.sellerAddr = SELLER_EVM; f.requestId = cr.requestId; f.quAmount = 100000000ULL;
    f.frontend = FRONTEND; f.frontendFeeBps = 50;
    sint64 s0 = bal(SELLER);
    EXPECT_EQ(h.FillBuyRequest(f, SELLER, 100300000).returnCode, QPIPE_ERR_FEE);           // the frontend fee is missing
    EXPECT_EQ(bal(SELLER), s0 - 100);
    auto fr = h.FillBuyRequest(f, SELLER, 100800000); ASSERT_EQ(fr.returnCode, QPIPE_OK);
    sint64 b0 = bal(BUYER);
    EXPECT_EQ(h.confirm(SELLER, fr.reservationId).returnCode, QPIPE_OK);
    EXPECT_EQ(bal(FRONTEND), 500000);
    EXPECT_EQ(bal(BUYER) - b0, 100000000 + 1000000);
    EXPECT_EQ(bal(MOCK_CONTRACT_ID), 300000);                                                // only the taker fee stays
}

TEST(QPIPE, FrontendFeeIsCappedAndNeedsAPayee)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_input in{}; in.buyerAddr = BUYER_EVM; in.offerId = off; in.quAmount = 50000000ULL;
    in.frontend = FRONTEND; in.frontendFeeBps = QPIPE_MAX_FRONTEND_FEE_BPS + 1;
    EXPECT_EQ(h.Reserve(in, BUYER, 500000).returnCode, QPIPE_ERR_INVALID_INPUT);
    in.frontend = NULL_ID; in.frontendFeeBps = 10;
    EXPECT_EQ(h.Reserve(in, BUYER, 500000).returnCode, QPIPE_ERR_INVALID_INPUT);            // a rate with nobody to pay
    in.frontend = FRONTEND; in.frontendFeeBps = 0;
    EXPECT_EQ(h.Reserve(in, BUYER, 500000).returnCode, QPIPE_OK);                           // a named frontend that charges nothing
    // no vote can raise the cap: it isn't a governance variable
    EXPECT_FALSE(gov(h, QPIPE_GOV_VARIABLE_COUNT, 100));
}

// The frontend fee counts when checking that a piped trade still delivers the pipe minimum.
TEST(QPIPE, FrontendFeeCountsAgainstThePipeMinimum)
{
    H h; h.setupTokens();
    chain().pools.push_back({ASSET_ISSUER, ASSET_NAME, 2000000});
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_input in{}; in.buyerAddr = BUYER_EVM; in.offerId = off; in.quAmount = 10040000ULL;   // 10,009,880 after the taker fee
    in.swapAssetIssuer = ASSET_ISSUER; in.swapAssetName = ASSET_NAME; in.swapMinOut = 1;
    in.frontend = FRONTEND; in.frontendFeeBps = 50;                                                       // ...9,959,680 after both
    EXPECT_EQ(h.Reserve(in, BUYER, 100400).returnCode, QPIPE_ERR_SWAP);
    in.frontendFeeBps = 0;
    EXPECT_EQ(h.Reserve(in, BUYER, 100400).returnCode, QPIPE_OK);
}

// Refusals, cancels and proofs pay a small voted fee into the execution fee reserve.
TEST(QPIPE, ActionFeeIsVotedWithinBoundsAndBurned)
{
    H h; h.setupTokens();
    EXPECT_FALSE(gov(h, QPIPE_GOV_ACTION_FEE, (sint64)QPIPE_MAX_ACTION_FEE + 1));
    EXPECT_TRUE(gov(h, QPIPE_GOV_ACTION_FEE, 1000));
    sint64 reserve0 = chain().selfReserve;
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    sint64 s0 = bal(SELLER);
    EXPECT_EQ(h.CancelOffer({off}, SELLER).returnCode, QPIPE_OK);                    // nothing sent: taken from the QU returned
    EXPECT_EQ(bal(SELLER) - s0, 500000000 - 1000);
    EXPECT_EQ(h.GetInfo({}).totalActionFees, 1000);
    EXPECT_EQ(chain().selfReserve - reserve0, 1000);                                 // burned into the reserve
    off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    s0 = bal(SELLER);
    EXPECT_EQ(h.CancelOffer({off}, SELLER, 5000).returnCode, QPIPE_OK);              // sent more: the rest comes back
    EXPECT_EQ(bal(SELLER) - s0, 500000000 - 1000);
    sint64 a0 = bal(ATTACKER);
    EXPECT_EQ(h.CancelOffer({off}, ATTACKER, 400).returnCode, QPIPE_ERR_NOT_FOUND);  // under the fee: all kept
    EXPECT_EQ(bal(ATTACKER), a0 - 400);
    EXPECT_EQ(h.CancelOffer({off}, ATTACKER).returnCode, QPIPE_ERR_NOT_FOUND);       // nothing sent, nothing to keep
    EXPECT_EQ(bal(ATTACKER), a0 - 400);
    EXPECT_TRUE(gov(h, QPIPE_GOV_ACTION_FEE, 0));                                    // the vote can turn it off
    off = h.offer(SELLER, SELLER_EVM, 1000000ULL);
    s0 = bal(SELLER);
    EXPECT_EQ(h.CancelOffer({off}, SELLER).returnCode, QPIPE_OK);
    EXPECT_EQ(bal(SELLER) - s0, 1000000);
}

// Below the reserve target, END_EPOCH burns as much of the fees as needed (up to all of them) before dividends.
TEST(QPIPE, ReserveTargetBurnsMoreWhileTheReserveIsLow)
{
    H h; h.setupTokens();
    EXPECT_FALSE(gov(h, QPIPE_GOV_RESERVE_TARGET, (sint64)QPIPE_MAX_RESERVE_TARGET + 1));
    uint64 off = h.offer(SELLER, SELLER_EVM, 5000000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 500000000ULL); ASSERT_EQ(r.returnCode, QPIPE_OK);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, r.reservationId, r.requiredMicro, 1);     // 1.5M QU in fees
    chain().selfReserve = 0;
    h.endEpoch();
    auto info = h.GetInfo({});
    EXPECT_EQ(info.totalBurned - info.totalActionFees, 1500000);                     // all of it, far below the target
    EXPECT_EQ(info.totalDividends, 0);
    EXPECT_EQ(info.feeReserve, 1500000);                                             // the reserve now holds it

    auto r2 = h.reserve(BUYER, BUYER_EVM, off, 500000000ULL); ASSERT_EQ(r2.returnCode, QPIPE_OK);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, r2.reservationId, r2.requiredMicro, 2);
    chain().selfReserve = (sint64)QPIPE_DEFAULT_RESERVE_TARGET - 500000;            // 500k short: more than 20% (300k)
    sint64 burned0 = h.GetInfo({}).totalBurned - h.GetInfo({}).totalActionFees;
    h.endEpoch();
    info = h.GetInfo({});
    EXPECT_EQ(info.totalBurned - info.totalActionFees - burned0, 500000);
    chain().selfReserve = (sint64)QPIPE_DEFAULT_RESERVE_TARGET * 2;                  // above target: the usual 20%
    auto r3 = h.reserve(BUYER, BUYER_EVM, off, 500000000ULL); ASSERT_EQ(r3.returnCode, QPIPE_OK);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, r3.reservationId, r3.requiredMicro, 3);
    burned0 = h.GetInfo({}).totalBurned - h.GetInfo({}).totalActionFees;
    sint64 pending = h.GetInfo({}).pendingFees;                                      // 1.5M plus last epoch's dividend remainder
    h.endEpoch();
    info = h.GetInfo({});
    EXPECT_EQ(info.totalBurned - info.totalActionFees - burned0, pending * 20 / 100);
}

TEST(QPIPE, BondBurnShareIsVotedWithinBounds)
{
    H h;
    EXPECT_FALSE(gov(h, QPIPE_GOV_BOND_BURN_PERCENT, (sint64)QPIPE_MIN_BOND_BURN_PERCENT - 1));   // self-dealing must cost something
    EXPECT_FALSE(gov(h, QPIPE_GOV_BOND_BURN_PERCENT, (sint64)QPIPE_MAX_BOND_BURN_PERCENT + 1));
    EXPECT_TRUE(gov(h, QPIPE_GOV_BOND_BURN_PERCENT, 50));
    EXPECT_TRUE(gov(h, QPIPE_GOV_KEEPER_PERCENT, 50));                                // 50 + 50 = the whole bond: allowed
    EXPECT_EQ(h.GetInfo({}).params.bondBurnPercent, 50u);
}

// Occupying reservation slots by reserving your own offer (from a second identity; the seller's own is refused)
// and letting it lapse costs a quarter of every bond, even when you also run the keeper.
TEST(QPIPE, SelfDealingReservationsBurnPartOfTheBond)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 5000000000ULL);
    EXPECT_EQ(h.reserve(SELLER, BUYER_EVM, off, 10000000ULL).returnCode, QPIPE_ERR_INVALID_INPUT);
    sint64 s0 = bal(SELLER) + bal(SELLER2);                                               // one person, two identities
    for (int i = 0; i < 10; i++)
    {
        auto r = h.reserve(SELLER2, evm((uint8)(0x80 + i)), off, 10000000ULL); ASSERT_EQ(r.returnCode, QPIPE_OK);   // bond 100,000
    }
    chain().tick += 1801;
    for (uint64 id = 1; id <= 10; id++) EXPECT_EQ(h.ExpireReservation({id}, SELLER2).returnCode, QPIPE_OK);   // keeper share back to themselves
    EXPECT_EQ(s0 - (bal(SELLER) + bal(SELLER2)), 10 * 25000);                           // 25% of each bond burned
    EXPECT_EQ(h.GetInfo({}).totalBondsBurned, 250000);
}

// Exhaustion: a full used-payments table never turns a valid payment into a buyer failure.
TEST(QPIPE, UsedPaymentsTableFullStillSettlesValidPayments)
{
    H h; h.setupTokens();
    for (uint64 i = 0; i < QPIPE_MAX_USED_PAYMENTS; i++)
        if (h.s->usedPayments.set(id(i + 1, 9, 9, 9), (uint16)chain().epoch) == NULL_INDEX) break;
    ASSERT_GE(h.s->usedPayments.population(), QPIPE_MAX_USED_PAYMENTS - 1);
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL); ASSERT_EQ(r.returnCode, QPIPE_OK);
    sint64 b0 = bal(BUYER);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, r.reservationId, r.requiredMicro, 1);
    EXPECT_FALSE(h.resExists(r.reservationId));
    EXPECT_EQ(bal(BUYER) - b0, 50000000 - 150000 + 500000 - 2100);
    // and the same payment still can't settle another reservation: its proof names the first one
    auto r2 = h.reserve(BUYER, BUYER_EVM, off, 50000000ULL); ASSERT_EQ(r2.returnCode, QPIPE_OK);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, r2.reservationId, r.requiredMicro, 1);
    EXPECT_TRUE(h.resExists(r2.reservationId));
    // old records are pruned at the epoch end once the table is half full
    for (int e = 0; e < (int)QPIPE_USED_PAYMENT_KEEP_EPOCHS + 2; e++) h.endEpoch();
    EXPECT_LT(h.s->usedPayments.population(), QPIPE_MAX_USED_PAYMENTS / 2);
}

// Exhaustion: with no room to record a stranded asset, the pipe isn't attempted and the buyer gets QU.
TEST(QPIPE, StrandedTableFullDeliversQuInstead)
{
    H h; h.setupTokens();
    chain().pools.push_back({ASSET_ISSUER, ASSET_NAME, 2000000});
    QPIPE::StrandedAsset st{}; st.owner = KEEPER; st.assetIssuer = ASSET_ISSUER; st.assetName = ASSET_NAME; st.amount = 1;
    for (uint64 i = 1; i <= QPIPE_MAX_STRANDED; i++) if (h.s->stranded.set(1000 + i, st) == NULL_INDEX) break;
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    auto r = h.reservePipe(BUYER, BUYER_EVM, off, 50000000ULL, ASSET_ISSUER, ASSET_NAME, 1); ASSERT_EQ(r.returnCode, QPIPE_OK);
    chain().qswapMoveFailsTimes = 5;                                      // would strand, if it were tried
    sint64 b0 = bal(BUYER);
    h.settle(BUYER, BUYER_EVM, SELLER_EVM, r.reservationId, r.requiredMicro, 1);
    EXPECT_EQ(assetUnits(BUYER, ASSET_ISSUER, ASSET_NAME), 0);
    EXPECT_EQ(assetUnits(MOCK_CONTRACT_ID, ASSET_ISSUER, ASSET_NAME), 0);   // nothing bought, nothing lost
    EXPECT_EQ(bal(BUYER) - b0, 50000000 - 150000 + 500000 - 2100);
}

// Exhaustion: a full offer table evicts its smallest idle offer for a larger one; reserved offers are never evicted.
TEST(QPIPE, OfferTableFullEvictsTheSmallestIdleOffer)
{
    H h; h.setupTokens();
    uint64 first = h.offer(ATTACKER, ATTACKER_EVM, 1000000ULL);
    auto r = h.reserve(BUYER, BUYER_EVM, first, 1000000ULL); ASSERT_EQ(r.returnCode, QPIPE_OK);   // the smallest, but reserved
    for (uint64 i = 1; i < QPIPE_MAX_OFFERS; i++) h.offer(ATTACKER, ATTACKER_EVM, 1000000ULL + i);
    ASSERT_EQ(h.s->offers.population(), QPIPE_MAX_OFFERS);
    sint64 a0 = bal(ATTACKER), s0 = bal(SELLER);
    QPIPE::CreateOffer_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.sellerAddr = SELLER_EVM; in.price = 740000; in.minFill = 1000000; in.maxFill = 100000000000ULL; in.windowTicks = 1800; in.tokenMask = 3;
    EXPECT_EQ(h.CreateOffer(in, SELLER, 1000000).returnCode, QPIPE_ERR_CAPACITY);          // not larger than the smallest idle one
    EXPECT_EQ(bal(SELLER), s0 - 100);
    auto o = h.CreateOffer(in, SELLER, 500000000); ASSERT_EQ(o.returnCode, QPIPE_OK);
    EXPECT_EQ(bal(ATTACKER) - a0, 1000001);                                                // the evicted offer's QU, in full
    EXPECT_FALSE(h.GetOffer({first + 1}).found);
    EXPECT_TRUE(h.GetOffer({first}).found);                                                // reserved: kept
    EXPECT_EQ(h.GetInfo({}).totalEvicted, 1u);
    EXPECT_EQ(h.s->offers.population(), QPIPE_MAX_OFFERS);
}

// Exhaustion: a full request table evicts the idle request with the smallest bond for one with a larger bond.
TEST(QPIPE, RequestTableFullEvictsTheSmallestIdleRequest)
{
    H h; h.setupTokens();
    QPIPE::CreateBuyRequest_input in{}; in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = ATTACKER_EVM; in.price = 742000; in.quWanted = 10000000ULL;
    in.minFill = 10000000ULL; in.maxFill = 10000000ULL; in.windowTicks = 1800; in.tokenMask = 1;
    for (uint64 i = 0; i < QPIPE_MAX_REQUESTS; i++) ASSERT_EQ(h.CreateBuyRequest(in, ATTACKER, 100000).returnCode, QPIPE_OK);   // minimum bond each
    sint64 a0 = bal(ATTACKER), b0 = bal(BUYER);
    in.buyerAddr = BUYER_EVM;
    EXPECT_EQ(h.CreateBuyRequest(in, BUYER, 100000).returnCode, QPIPE_ERR_CAPACITY);       // same bond: no eviction
    EXPECT_EQ(bal(BUYER), b0 - 100);
    in.quWanted = 100000000ULL; in.maxFill = 100000000ULL;
    auto cr = h.CreateBuyRequest(in, BUYER, 1000000); ASSERT_EQ(cr.returnCode, QPIPE_OK);
    EXPECT_EQ(bal(ATTACKER) - a0, 100000);                                                 // its bond back, in full
    EXPECT_EQ(h.GetInfo({}).totalEvicted, 1u);
}

// Exhaustion: a full reservation table refuses new reservations (less the action fee) and recovers as they close.
TEST(QPIPE, ReservationTableFullRefusesUntilOneCloses)
{
    H h; h.setupTokens();
    uint64 off = h.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reservation dummy{}; dummy.status = QPIPE_RES_RESERVED;
    for (uint64 i = 0; i < QPIPE_MAX_RESERVATIONS; i++) if (h.s->reservations.set(1000000 + i, dummy) == NULL_INDEX) break;
    sint64 b0 = bal(BUYER);
    EXPECT_EQ(h.reserve(BUYER, BUYER_EVM, off, 50000000ULL).returnCode, QPIPE_ERR_CAPACITY);
    EXPECT_EQ(bal(BUYER), b0 - 100);
    h.s->reservations.removeByKey(1000000);
    EXPECT_EQ(h.reserve(BUYER, BUYER_EVM, off, 50000000ULL).returnCode, QPIPE_OK);
}

// Exhaustion: candidate slots cost 1B QU each and recycle after they lapse.
TEST(QPIPE, CandidateSlotsAreBoundedAndExpensive)
{
    H h;
    for (uint64 i = 0; i < QPIPE_MAX_CANDIDATES; i++)
    {
        QPIPE::RegisterTokenCandidate_input t{}; t.address = evm((uint8)(0x90 + i)); t.chainId = OI::EvmLogRead::ChainId::arbitrum;
        t.decimals = 6; t.rail = QPIPE_RAIL_EVM_LOG; t.proof = QPIPE_PROOF_EIP3009;
        ASSERT_EQ(h.RegisterTokenCandidate(t, ATTACKER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_OK);
    }
    QPIPE::RegisterTokenCandidate_input t{}; t.address = evm(0xEE); t.chainId = OI::EvmLogRead::ChainId::arbitrum;
    t.decimals = 6; t.rail = QPIPE_RAIL_EVM_LOG; t.proof = QPIPE_PROOF_EIP3009;
    sint64 s0 = bal(SELLER);
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_ERR_CAPACITY);
    EXPECT_EQ(bal(SELLER), s0 - 100);
    EXPECT_GE(chain().burned, (sint64)(QPIPE_MAX_CANDIDATES * QPIPE_DEFAULT_CANDIDATE_FEE));   // filling them burned 16B QU
    for (uint64 e = 0; e <= QPIPE_CANDIDATE_KEEP_EPOCHS; e++) h.endEpoch();
    EXPECT_EQ(h.RegisterTokenCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, QPIPE_OK);
}

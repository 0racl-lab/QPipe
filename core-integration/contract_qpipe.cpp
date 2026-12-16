#define NO_UEFI

#include "contract_testing.h"
#include "oracle_testing.h"

// Tests for QPIPE: peer-to-peer QU <-> stablecoin trades, settled when the EvmLogRead oracle
// (interface 3) proves the exact ERC-20 Transfer. Oracle replies are delivered by calling the
// contract's notification procedure directly, as qubic.cpp does after a reply reveal (same
// approach as contract_qpayhub.cpp); the outgoing query itself goes through the real oracle engine.

typedef Array<uint8, 32> Word;
typedef Array<uint8, QPIPE_PAYMENT_REF_SIZE> PaymentRef;

static const id QPIPE_CONTRACT_ID(QPIPE_CONTRACT_INDEX, 0, 0, 0);

static const id SELLER(1001, 1, 1, 1);
static const id SELLER2(1002, 2, 2, 2);
static const id BUYER(2001, 1, 1, 1);
static const id ATTACKER(3001, 1, 1, 1);
static const id KEEPER(4001, 1, 1, 1);
static const id SH_A(5001, 1, 1, 1);
static const id SH_B(5002, 2, 2, 2);
static const id SH_C(5003, 3, 3, 3);
static const id LATECOMER(5004, 4, 4, 4);
static const id FRONTEND(6001, 1, 1, 1);
static const id ASSET_ISSUER(6001, 1, 1, 1);

static const sint64 START_BALANCE = 10000000000000LL;
static const sint64 ORACLE_FEE = 1000;
static const sint64 PROOF_FEE = 2 * ORACLE_FEE + (sint64)QPIPE_DEFAULT_ACTION_FEE;   // two log queries per proof, plus the action fee

// ------------------------------------------------------------------ byte helpers

static uint8 hexNibble(char c)
{
    if (c >= '0' && c <= '9') return (uint8)(c - '0');
    if (c >= 'a' && c <= 'f') return (uint8)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (uint8)(c - 'A' + 10);
    ADD_FAILURE() << "bad hex digit";
    return 0;
}

// 64 hex chars -> 32-byte word
static Word wordFromHex(const char* hex)
{
    Word w;
    for (int i = 0; i < 32; i++)
        w.set(i, (uint8)((hexNibble(hex[2 * i]) << 4) | hexNibble(hex[2 * i + 1])));
    return w;
}

// "0x" + 40 hex chars -> EVM address right-aligned in a 32-byte word
static Word wordFromAddress(const char* hex40)
{
    Word w;
    w.setAll(0);
    for (int i = 0; i < 20; i++)
        w.set(12 + i, (uint8)((hexNibble(hex40[2 + 2 * i]) << 4) | hexNibble(hex40[3 + 2 * i])));
    return w;
}

// synthetic EVM address: 20 non-zero bytes, upper 12 bytes zero
static Word evmAddress(uint8 tag)
{
    Word w;
    w.setAll(0);
    for (int i = 12; i < 32; i++)
        w.set(i, (uint8)(tag + i));
    return w;
}

// synthetic EVM tx hash
static Word txHash(uint64 n)
{
    Word w;
    w.setAll(0);
    w.set(0, 0xAB);
    for (int i = 0; i < 8; i++)
        w.set(31 - i, (uint8)(n >> (8 * i)));
    return w;
}

static PaymentRef paymentRef(const Word& hash)
{
    PaymentRef r;
    r.setAll(0);
    for (int i = 0; i < 32; i++)
        r.set(i, hash.get(i));
    return r;
}

static bool sameWord(const Word& a, const Word& b)
{
    for (int i = 0; i < 32; i++)
        if (a.get(i) != b.get(i))
            return false;
    return true;
}

static const Word USDT_ARB = evmAddress(0x10);
static const Word USDT_BSC = evmAddress(0x20);
static const Word SELLER_EVM = evmAddress(0x40);
static const Word BUYER_EVM = evmAddress(0x50);
static const Word ATTACKER_EVM = evmAddress(0x60);
static const Word SELLER2_EVM = evmAddress(0x70);

// ERC-20 Transfer(from, to, amount) log as EvmLogRead returns it. micro is the amount at 6 decimals;
// it is scaled to the token's decimals as a 256-bit big-endian word.
static OI::EvmLogRead::OracleReply transferLog(const Word& token, const Word& from, const Word& to, uint64 micro, uint8 decimals)
{
    static const char* transferTopic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
    OI::EvmLogRead::OracleReply r;
    setMemory(r, 0);
    r.code = OI::EvmLogRead::RESULT_SUCCESS;
    r.address = token;
    r.topicCount = 3;
    const Word sig = wordFromHex(transferTopic);
    for (int i = 0; i < 32; i++)
    {
        r.topics.set(i, sig.get(i));
        r.topics.set(32 + i, from.get(i));
        r.topics.set(64 + i, to.get(i));
    }
    uint8 value[32] = { 0 };
    for (int i = 0; i < 8; i++)
        value[31 - i] = (uint8)(micro >> (8 * i));
    for (int d = 6; d < decimals; d++)
    {
        unsigned int carry = 0;
        for (int i = 31; i >= 0; i--)
        {
            unsigned int v = value[i] * 10u + carry;
            value[i] = (uint8)(v & 0xFF);
            carry = v >> 8;
        }
    }
    r.dataLen = 32;
    for (int i = 0; i < 32; i++)
        r.data.set(i, value[i]);
    return r;
}

static OI::EvmLogRead::OracleReply codeOnlyReply(uint64 code)
{
    OI::EvmLogRead::OracleReply r;
    setMemory(r, 0);
    r.code = code;
    return r;
}

// The real mainnet replies below were plain transfers, not EIP-3009 payments. Here they serve as the
// Transfer half of a proof (submitted at log index 1, or the real index) with a synthetic
// AuthorizationUsed half delivered by the harness: they check the Transfer decoding against real bytes.
// Real successful EvmLogRead reply from mainnet: query 197432403134775296 (tick 91,936,627),
// Arbitrum tx 0xe53585c6...0fa2ff log 0, USDT0 Transfer of 8,432.681356 from 0xf17719d0...b4cd
// to 0x2e69797d...898d (cross-checked on Arbiscan and Qfront).
static const char* REAL_TX = "e53585c69c62e6fc48acf7bfdc57d5537c0f786bdd031bf3566c4f9bfe0fa2ff";
static const Word REAL_USDT0 = wordFromAddress("0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9");
static const Word REAL_FROM = wordFromAddress("0xf17719d0a31afce4d88d57c83c4b2265f6a6b4cd");
static const Word REAL_TO = wordFromAddress("0x2e69797d37e888d62974a1ffa20816a5f55f898d");

static OI::EvmLogRead::OracleReply realUsdt0Reply()
{
    OI::EvmLogRead::OracleReply r;
    setMemory(r, 0);
    r.code = 0;
    r.address = REAL_USDT0;
    r.topicCount = 3;
    const Word t0 = wordFromHex("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");
    for (int i = 0; i < 32; i++)
    {
        r.topics.set(i, t0.get(i));
        r.topics.set(32 + i, REAL_FROM.get(i));
        r.topics.set(64 + i, REAL_TO.get(i));
    }
    r.dataLen = 32;
    const Word amount = wordFromHex("00000000000000000000000000000000000000000000000000000001f6a0818c");
    for (int i = 0; i < 32; i++)
        r.data.set(i, amount.get(i));
    return r;
}

// Real mainnet reply that is not an ERC-20 Transfer (1 topic): query 170524548989452288.
static OI::EvmLogRead::OracleReply realNonTransferReply()
{
    OI::EvmLogRead::OracleReply r;
    setMemory(r, 0);
    r.code = 0;
    r.address = wordFromHex("0000000000000000000000007dcf71a9f45be4b0c028e3bfb78bdbce8c682e57");
    r.topicCount = 1;
    const Word t0 = wordFromHex("cb8241adb0c3fdb35b70c24ce35c5eb0c17af7431c99f827d44a445ca624176a");
    for (int i = 0; i < 32; i++)
        r.topics.set(i, t0.get(i));
    r.dataLen = 32;
    const Word amount = wordFromHex("00000000000000000000000000000000000000000000003a8c02c5ea2de00000");
    for (int i = 0; i < 32; i++)
        r.data.set(i, amount.get(i));
    return r;
}

// ------------------------------------------------------------------ test harness

// EIP-3009 AuthorizationUsed(authorizer, nonce) log as EvmLogRead returns it
static OI::EvmLogRead::OracleReply authLog(const Word& token, const Word& authorizer, const Word& nonce)
{
    OI::EvmLogRead::OracleReply r;
    setMemory(r, 0);
    r.code = OI::EvmLogRead::RESULT_SUCCESS;
    r.address = token;
    r.topicCount = 3;
    const Word sig = wordFromHex("98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5");
    for (int i = 0; i < 32; i++)
    {
        r.topics.set(i, sig.get(i));
        r.topics.set(32 + i, authorizer.get(i));
        r.topics.set(64 + i, nonce.get(i));
    }
    r.dataLen = 0;
    return r;
}

// QPipeRouter Paid(orderRef, payer, token, seller, amount) log as EvmLogRead returns it (evm/src/QPipeRouter.sol)
static OI::EvmLogRead::OracleReply paidLog(const Word& router, const Word& orderRef, const Word& payer, const Word& token,
                                           const Word& seller, uint64 micro, uint8 decimals)
{
    OI::EvmLogRead::OracleReply r;
    setMemory(r, 0);
    r.code = OI::EvmLogRead::RESULT_SUCCESS;
    r.address = router;
    r.topicCount = 4;
    const Word sig = wordFromHex("060bb954af967ecb7aa08a0072a7f8fe308ceee2f5d15f4a9d4a5275a5fe79e9");
    for (int i = 0; i < 32; i++)
    {
        r.topics.set(i, sig.get(i));
        r.topics.set(32 + i, orderRef.get(i));
        r.topics.set(64 + i, payer.get(i));
        r.topics.set(96 + i, token.get(i));
        r.data.set(i, seller.get(i));
    }
    // amount word: the same encoding as transferLog's data
    const OI::EvmLogRead::OracleReply amount = transferLog(token, payer, seller, micro, decimals);
    r.dataLen = 64;
    for (int i = 0; i < 32; i++)
        r.data.set(32 + i, amount.data.get(i));
    return r;
}

static const Word ROUTER_EVM = evmAddress(0x91);
static const Word USDT_ROUTED = evmAddress(0x92);

class QPipeChecker : public QPIPE, public QPIPE::StateData
{
public:
    static unsigned int notifyEvmLogProcId()
    {
        return __id_NotifyEvmLog;
    }
    static unsigned int notifyPriceFeedProcId()
    {
        return __id_NotifyPriceFeed;
    }
};

class ContractTestingQPipe : protected ContractTesting
{
public:
    QX::Fees_output qxFees;

    // launchTokens = keep the whitelist set in INITIALIZE; otherwise start with no tokens
    explicit ContractTestingQPipe(bool launchTokens = false)
    {
        initEmptySpectrum();
        initEmptyUniverse();

        INIT_CONTRACT(QX);
        callSystemProcedure(QX_CONTRACT_INDEX, INITIALIZE);
        INIT_CONTRACT(QSWAP);
        callSystemProcedure(QSWAP_CONTRACT_INDEX, INITIALIZE);
        callSystemProcedure(QSWAP_CONTRACT_INDEX, BEGIN_EPOCH);   // caches QX's fees (transfer fee)
        INIT_CONTRACT(QPIPE);
        callSystemProcedure(QPIPE_CONTRACT_INDEX, INITIALIZE);

        system.epoch = 200;
        system.tick = 123456783;
        // oracle query timeouts are absolute timestamps, so the tick needs a valid date
        etalonTick.year = 26;
        etalonTick.month = 11;
        etalonTick.day = 19;
        etalonTick.hour = 12;
        etalonTick.minute = 0;
        etalonTick.second = 0;

        for (unsigned int i = 0; i < NUMBER_OF_COMPUTORS; ++i)
        {
            broadcastedComputors.computors.publicKeys[i] = m256i(i * 2, 42, 13, 1337);
        }
        EXPECT_TRUE(oracleEngine.init(broadcastedComputors.computors.publicKeys));
        EXPECT_TRUE(OI::initOracleInterfaces());
        EXPECT_TRUE(ts.init());
        ts.beginEpoch((unsigned int)system.tick);

        checkContractExecCleanup();
        callFunction(QX_CONTRACT_INDEX, 1, QX::Fees_input(), qxFees);

        for (const id& user : { SELLER, SELLER2, BUYER, ATTACKER, KEEPER, SH_A, SH_B, SH_C, LATECOMER, ASSET_ISSUER })
            increaseEnergy(user, START_BALANCE);

        if (!launchTokens)
        {
            setMemory(state()->tokens, 0);
            state()->tokenCount = 0;
        }
    }

    ~ContractTestingQPipe()
    {
        oracleEngine.deinit();
        ts.deinit();
        checkContractExecCleanup();
    }

    QPipeChecker* state()
    {
        return (QPipeChecker*)contractStates[QPIPE_CONTRACT_INDEX];
    }

    // balance change helpers
    sint64 balance(const id& user) const { return getBalance(user); }
    sint64 contractBalance() const { return getBalance(QPIPE_CONTRACT_ID); }

    // ---- user procedures
    QPIPE::CreateOffer_output createOffer(const QPIPE::CreateOffer_input& in, const id& user, sint64 amount)
    {
        QPIPE::CreateOffer_output out;
        EXPECT_TRUE(invokeUserProcedure(QPIPE_CONTRACT_INDEX, 1, in, out, user, amount));
        return out;
    }
    QPIPE::CancelOffer_output cancelOffer(uint64 offerId, const id& user)
    {
        QPIPE::CancelOffer_input in{ offerId };
        QPIPE::CancelOffer_output out;
        EXPECT_TRUE(invokeUserProcedure(QPIPE_CONTRACT_INDEX, 2, in, out, user, 0));
        return out;
    }
    QPIPE::Reserve_output reserveRaw(const QPIPE::Reserve_input& in, const id& user, sint64 amount)
    {
        QPIPE::Reserve_output out;
        EXPECT_TRUE(invokeUserProcedure(QPIPE_CONTRACT_INDEX, 3, in, out, user, amount));
        return out;
    }
    QPIPE::CreateBuyRequest_output createBuyRequest(const QPIPE::CreateBuyRequest_input& in, const id& user, sint64 amount)
    {
        QPIPE::CreateBuyRequest_output out;
        EXPECT_TRUE(invokeUserProcedure(QPIPE_CONTRACT_INDEX, 4, in, out, user, amount));
        return out;
    }
    QPIPE::CancelBuyRequest_output cancelBuyRequest(uint64 requestId, const id& user)
    {
        QPIPE::CancelBuyRequest_input in{ requestId };
        QPIPE::CancelBuyRequest_output out;
        EXPECT_TRUE(invokeUserProcedure(QPIPE_CONTRACT_INDEX, 5, in, out, user, 0));
        return out;
    }
    QPIPE::FillBuyRequest_output fillBuyRequest(const QPIPE::FillBuyRequest_input& in, const id& user, sint64 amount)
    {
        QPIPE::FillBuyRequest_output out;
        EXPECT_TRUE(invokeUserProcedure(QPIPE_CONTRACT_INDEX, 6, in, out, user, amount));
        return out;
    }
    QPIPE::SubmitPayment_output submitPaymentRaw(const QPIPE::SubmitPayment_input& in, const id& user, sint64 amount)
    {
        QPIPE::SubmitPayment_output out;
        EXPECT_TRUE(invokeUserProcedure(QPIPE_CONTRACT_INDEX, 7, in, out, user, amount));
        return out;
    }
    QPIPE::ExpireReservation_output expire(uint64 reservationId, const id& user)
    {
        QPIPE::ExpireReservation_input in{ reservationId };
        QPIPE::ExpireReservation_output out;
        EXPECT_TRUE(invokeUserProcedure(QPIPE_CONTRACT_INDEX, 8, in, out, user, 0));
        return out;
    }
    QPIPE::RegisterTokenCandidate_output registerCandidate(const QPIPE::RegisterTokenCandidate_input& in, const id& user, sint64 amount)
    {
        QPIPE::RegisterTokenCandidate_output out;
        EXPECT_TRUE(invokeUserProcedure(QPIPE_CONTRACT_INDEX, 9, in, out, user, amount));
        return out;
    }

    QPIPE::ConfirmPayment_output confirmPayment(uint64 reservationId, const id& user, sint64 amount = 0)
    {
        QPIPE::ConfirmPayment_input in{ reservationId };
        QPIPE::ConfirmPayment_output out;
        EXPECT_TRUE(invokeUserProcedure(QPIPE_CONTRACT_INDEX, 12, in, out, user, amount));
        return out;
    }

    // ---- functions
    QPIPE::GetOffer_output getOffer(uint64 offerId)
    {
        QPIPE::GetOffer_input in{ offerId };
        QPIPE::GetOffer_output out;
        callFunction(QPIPE_CONTRACT_INDEX, 1, in, out);
        return out;
    }
    QPIPE::GetBuyRequest_output getBuyRequest(uint64 requestId)
    {
        QPIPE::GetBuyRequest_input in{ requestId };
        QPIPE::GetBuyRequest_output out;
        callFunction(QPIPE_CONTRACT_INDEX, 2, in, out);
        return out;
    }
    QPIPE::GetReservation_output getReservation(uint64 reservationId)
    {
        QPIPE::GetReservation_input in{ reservationId };
        QPIPE::GetReservation_output out;
        callFunction(QPIPE_CONTRACT_INDEX, 3, in, out);
        return out;
    }
    QPIPE::GetTokens_output getTokens()
    {
        QPIPE::GetTokens_input in;
        QPIPE::GetTokens_output out;
        callFunction(QPIPE_CONTRACT_INDEX, 4, in, out);
        return out;
    }
    QPIPE::SubscribePriceFeed_output subscribePriceFeed(const id& user, sint64 amount)
    {
        QPIPE::SubscribePriceFeed_input in;
        QPIPE::SubscribePriceFeed_output out;
        EXPECT_TRUE(invokeUserProcedure(QPIPE_CONTRACT_INDEX, 10, in, out, user, amount));
        return out;
    }
    QPIPE::FindReservation_output findReservation(const Word& buyerAddr, const Word& sellerAddr)
    {
        QPIPE::FindReservation_input in;
        in.buyerAddr = buyerAddr;
        in.sellerAddr = sellerAddr;
        QPIPE::FindReservation_output out;
        callFunction(QPIPE_CONTRACT_INDEX, 12, in, out);
        return out;
    }
    QPIPE::GetRecentTrades_output getRecentTrades()
    {
        QPIPE::GetRecentTrades_input in;
        QPIPE::GetRecentTrades_output out;
        callFunction(QPIPE_CONTRACT_INDEX, 14, in, out);
        return out;
    }
    QPIPE::GetMarketPrice_output getMarketPrice()
    {
        QPIPE::GetMarketPrice_input in;
        QPIPE::GetMarketPrice_output out;
        callFunction(QPIPE_CONTRACT_INDEX, 10, in, out);
        return out;
    }
    // a Price subscription update, delivered the way the core calls a notification procedure
    void priceReply(sint64 numerator, sint64 denominator, uint8 status = ORACLE_QUERY_STATUS_SUCCESS, sint64 subscriptionId = -2)
    {
        QPIPE::NotifyPriceFeed_input in;
        setMemory(in, 0);
        in.queryId = 777;
        in.subscriptionId = (sint32)(subscriptionId == -2 ? state()->priceSubscriptionId : subscriptionId);
        in.status = status;
        in.reply.numerator = numerator;
        in.reply.denominator = denominator;
        const UserProcedureRegistry::UserProcedureData* procData = userProcedureRegistry->get(QPipeChecker::notifyPriceFeedProcId());
        ASSERT_NE(procData, nullptr);
        QpiContextUserProcedureNotificationCall qpiContext(*procData);
        qpiContext.call(&in);
        checkContractExecCleanup();
    }
    // market price in micro-USDT per 1M QU, through the real subscription and notification path
    void setMarket(uint64 price)
    {
        if (state()->priceSubscriptionId < 0)
        {
            const id payer(66, 6, 6, 6);
            increaseEnergy(payer, 100000);
            EXPECT_EQ((int)subscribePriceFeed(payer, 10000).returnCode, (int)QPIPE_OK);
        }
        priceReply((sint64)price, 1000000000000LL);
        EXPECT_EQ(state()->marketPrice, price);
    }
    void beginEpoch()
    {
        callSystemProcedure(QPIPE_CONTRACT_INDEX, BEGIN_EPOCH);
    }

    QPIPE::GetInfo_output getInfo()
    {
        QPIPE::GetInfo_input in;
        QPIPE::GetInfo_output out;
        callFunction(QPIPE_CONTRACT_INDEX, 5, in, out);
        return out;
    }
    bool isPaymentUsed(const Word& hash, uint64 chainId, uint64 logIndex, uint8 rail = QPIPE_RAIL_EVM_LOG)
    {
        QPIPE::IsPaymentUsed_input in;
        setMemory(in, 0);
        in.paymentRef = paymentRef(hash);
        in.chainId = chainId;
        in.paymentIndex = logIndex;
        in.rail = rail;
        QPIPE::IsPaymentUsed_output out;
        callFunction(QPIPE_CONTRACT_INDEX, 6, in, out);
        return out.used;
    }
    QPIPE::ListOffers_output listOffers(sint64 startIndex)
    {
        QPIPE::ListOffers_input in{ startIndex };
        QPIPE::ListOffers_output out;
        callFunction(QPIPE_CONTRACT_INDEX, 7, in, out);
        return out;
    }
    QPIPE::GetTokenCandidates_output getCandidates()
    {
        QPIPE::GetTokenCandidates_input in;
        QPIPE::GetTokenCandidates_output out;
        callFunction(QPIPE_CONTRACT_INDEX, 9, in, out);
        return out;
    }

    // ---- QSwap (the real contract) for the pipe
    // Issue an asset through QSwap and open a pool holding quInPool QU and assetInPool units.
    void openPool(uint64 assetName, sint64 quInPool, sint64 assetInPool)
    {
        QSWAP::IssueAsset_input ii{ assetName, assetInPool * 2, 0, 0 };
        QSWAP::IssueAsset_output io;
        EXPECT_TRUE(invokeUserProcedure(QSWAP_CONTRACT_INDEX, 1, ii, io, ASSET_ISSUER, qxFees.assetIssuanceFee));
        EXPECT_EQ(io.issuedNumberOfShares, assetInPool * 2);
        QSWAP::Fees_output fees = qswapFees();
        QSWAP::CreatePool_input ci{ ASSET_ISSUER, assetName };
        QSWAP::CreatePool_output co;
        EXPECT_TRUE(invokeUserProcedure(QSWAP_CONTRACT_INDEX, 3, ci, co, ASSET_ISSUER, fees.poolCreationFee));
        EXPECT_TRUE(co.success);
        QSWAP::AddLiquidity_input ai{ ASSET_ISSUER, assetName, assetInPool, 0, 0 };
        QSWAP::AddLiquidity_output ao;
        EXPECT_TRUE(invokeUserProcedure(QSWAP_CONTRACT_INDEX, 4, ai, ao, ASSET_ISSUER, quInPool + QSWAP_ADDITIONAL_FEE));
        EXPECT_GT(ao.userIncreaseLiquidity, 0);
    }
    QSWAP::Fees_output qswapFees()
    {
        QSWAP::Fees_input in;
        QSWAP::Fees_output out;
        callFunction(QSWAP_CONTRACT_INDEX, 1, in, out);
        return out;
    }
    sint64 quoteSwap(uint64 assetName, sint64 quIn)
    {
        QSWAP::QuoteExactQuInput_input in{ ASSET_ISSUER, assetName, quIn };
        QSWAP::QuoteExactQuInput_output out;
        callFunction(QSWAP_CONTRACT_INDEX, 4, in, out);
        return out.assetAmountOut;
    }
    // someone else buys on QSwap, moving the pool's price
    void swapOnQswap(const id& who, uint64 assetName, sint64 qu)
    {
        QSWAP::SwapExactQuForAsset_input in{ ASSET_ISSUER, assetName, 0 };
        QSWAP::SwapExactQuForAsset_output out;
        EXPECT_TRUE(invokeUserProcedure(QSWAP_CONTRACT_INDEX, 6, in, out, who, qu));
        EXPECT_GT(out.assetAmountOut, 0);
    }
    sint64 assetHeld(uint64 assetName, const id& owner)
    {
        return numberOfPossessedShares(assetName, ASSET_ISSUER, owner, owner, QSWAP_CONTRACT_INDEX, QSWAP_CONTRACT_INDEX);
    }
    QPIPE::Reserve_output reservePipe(const id& who, const Word& buyerAddr, uint64 offerId, uint64 qu, uint64 assetName, sint64 minOut)
    {
        QPIPE::Reserve_input in;
        setMemory(in, 0);
        in.buyerAddr = buyerAddr;
        in.offerId = offerId;
        in.quAmount = qu;
        in.swapAssetIssuer = ASSET_ISSUER;
        in.swapAssetName = assetName;
        in.swapMinOut = minOut;
        return reserveRaw(in, who, (sint64)(qu / 100));
    }

    // ---- oracle
    // Deliver a reply. When it answers a reservation's Transfer query while the AuthorizationUsed half
    // is still pending, a valid authorization reply is delivered first (autoAuth), so tests about the
    // Transfer check read as before. Tests about the authorization turn autoAuth off.
    bool autoAuth = true;
    void notify(sint64 queryId, uint8 status, const OI::EvmLogRead::OracleReply& reply)
    {
        uint64 rid;
        QPIPE::Reservation r;
        if (autoAuth && state()->queryToReservation.get(queryId, rid) && state()->reservations.get(rid, r)
            && r.pendingQueryId == queryId && r.authVerdict == QPIPE_VERDICT_PENDING && r.authQueryId >= 0)
        {
            const QPIPE::Token t = state()->tokens.get(r.tokenIndex);
            if (t.proof == QPIPE_PROOF_ROUTER)
                notifyRaw(r.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, paidLog(t.router, r.authNonce, r.buyerAddr, t.address, r.sellerAddr, r.requiredMicro, t.decimals));
            else
                notifyRaw(r.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(t.address, r.buyerAddr, r.authNonce));
        }
        notifyRaw(queryId, status, reply);
    }

    // Deliver an oracle reply the way the core does after reveal: call the notification procedure.
    void notifyRaw(sint64 queryId, uint8 status, const OI::EvmLogRead::OracleReply& reply)
    {
        QPIPE::NotifyEvmLog_input in;
        setMemory(in, 0);
        in.queryId = queryId;
        in.subscriptionId = -1;
        in.status = status;
        in.reply = reply;
        const UserProcedureRegistry::UserProcedureData* procData = userProcedureRegistry->get(QPipeChecker::notifyEvmLogProcId());
        ASSERT_NE(procData, nullptr);
        QpiContextUserProcedureNotificationCall qpiContext(*procData);
        qpiContext.call(&in);
        checkContractExecCleanup();
    }

    // ---- epochs
    void endEpoch()
    {
        callSystemProcedure(QPIPE_CONTRACT_INDEX, END_EPOCH);
        ++system.epoch;
    }

    // ---- governance
    void giveShares(unsigned int a = 300, unsigned int b = 200, unsigned int c = 176)
    {
        std::vector<std::pair<m256i, unsigned int>> shares{ { SH_A, a }, { SH_B, b }, { SH_C, c } };
        issueContractShares(QPIPE_CONTRACT_INDEX, shares);
    }

    uint16 propose(const id& who, uint64 variable, sint64 value, sint64 fee = QPIPE_DEFAULT_PROPOSAL_FEE, uint16 type = ProposalTypes::VariableYesNo)
    {
        QPIPE::SetShareholderProposal_input in;
        setMemory(in, 0);
        in.epoch = system.epoch;
        in.type = type;
        in.data.variableOptions.variable = variable;
        in.data.variableOptions.value = value;
        QPIPE::SetShareholderProposal_output out;
        EXPECT_TRUE(invokeUserProcedure(QPIPE_CONTRACT_INDEX, 65534, in, out, who, fee));
        return out;
    }

    bool vote(const id& who, uint16 proposalIndex, sint64 option)
    {
        QPIPE::GetShareholderProposal_input gi{ proposalIndex };
        QPIPE::GetShareholderProposal_output proposal;
        callFunction(QPIPE_CONTRACT_INDEX, 65533, gi, proposal);
        ProposalMultiVoteDataV1 in;
        setMemory(in, 0);
        in.proposalIndex = proposalIndex;
        in.proposalType = proposal.proposal.type;
        in.proposalTick = proposal.proposal.tick;
        in.voteValues.set(0, option);
        in.voteCounts.set(0, 0); // 0 = all votes of this voter
        QPIPE::SetShareholderVotes_output out;
        EXPECT_TRUE(invokeUserProcedure(QPIPE_CONTRACT_INDEX, 65535, in, out, who, 0));
        return out;
    }

    void voteYes(uint16 proposalIndex, std::initializer_list<id> voters)
    {
        for (const id& v : voters)
            EXPECT_TRUE(vote(v, proposalIndex, 1));
    }

    sint64 transferQpipeShares(const id& from, const id& to, sint64 numberOfShares)
    {
        QX::TransferShareOwnershipAndPossession_input in;
        in.issuer = NULL_ID;
        in.assetName = QPIPE_CONTRACT_ASSET_NAME;
        in.newOwnerAndPossessor = to;
        in.numberOfShares = numberOfShares;
        QX::TransferShareOwnershipAndPossession_output out;
        invokeUserProcedure(QX_CONTRACT_INDEX, 2, in, out, from, qxFees.transferFee);
        return out.transferredNumberOfShares;
    }

    // ---- scenario helpers
    // A token added directly, standing in for one activated by shareholder vote.
    uint8 forceToken(const Word& address, uint64 chainId, uint8 decimals, uint8 rail = QPIPE_RAIL_EVM_LOG)
    {
        QPIPE::Token t;
        setMemory(t, 0);
        t.address = address;
        t.chainId = chainId;
        t.decimals = decimals;
        t.enabled = 1;
        t.rail = rail;
        const uint8 index = (uint8)state()->tokenCount;
        state()->tokens.set(state()->tokenCount, t);
        state()->tokenCount++;
        return index;
    }

    // A router-proof token (payments through QPipeRouter), added directly like forceToken.
    uint8 forceRouterToken(const Word& address, const Word& router, uint64 chainId, uint8 decimals)
    {
        const uint8 index = forceToken(address, chainId, decimals);
        QPIPE::Token t = state()->tokens.get(index);
        t.router = router;
        t.proof = QPIPE_PROOF_ROUTER;
        state()->tokens.set(index, t);
        return index;
    }

    void setTokenEnabled(uint8 index, bool enabled)
    {
        QPIPE::Token t = state()->tokens.get(index);
        t.enabled = enabled ? 1 : 0;
        state()->tokens.set(index, t);
    }

    void setupTokens()
    {
        forceToken(USDT_ARB, OI::EvmLogRead::ChainId::arbitrum, 6);  // token 0
        forceToken(USDT_BSC, OI::EvmLogRead::ChainId::bsc, 18);      // token 1
    }

    static QPIPE::CreateOffer_input offerInput(const Word& sellerAddr, uint64 price = 740000, uint16 tokenMask = 3)
    {
        QPIPE::CreateOffer_input in;
        setMemory(in, 0);
        in.rail = QPIPE_RAIL_EVM_LOG;
        in.sellerAddr = sellerAddr;
        in.price = price;
        in.minFill = 1000000;
        in.maxFill = 100000000000ULL;
        in.windowTicks = 1800;
        in.tokenMask = tokenMask;
        return in;
    }

    uint64 offer(const id& who, const Word& sellerAddr, uint64 lockQu, uint64 price = 740000, uint16 tokenMask = 3)
    {
        QPIPE::CreateOffer_output out = createOffer(offerInput(sellerAddr, price, tokenMask), who, (sint64)lockQu);
        EXPECT_EQ((int)out.returnCode, (int)QPIPE_OK);
        return out.offerId;
    }

    QPIPE::Reserve_output reserve(const id& who, const Word& buyerAddr, uint64 offerId, uint64 qu, uint8 tokenIndex = 0, sint64 bond = -1)
    {
        QPIPE::Reserve_input in;
        setMemory(in, 0);
        in.buyerAddr = buyerAddr;
        in.offerId = offerId;
        in.quAmount = qu;
        in.tokenIndex = tokenIndex;
        if (bond < 0)
        {
            bond = (sint64)(qu / 100);
            if (bond < 100000)
                bond = 100000;
        }
        return reserveRaw(in, who, bond);
    }

    QPIPE::SubmitPayment_output submit(const id& who, uint64 reservationId, const Word& hash, uint64 logIndex = 1, sint64 fee = PROOF_FEE)
    {
        QPIPE::SubmitPayment_input in;
        setMemory(in, 0);
        in.paymentRef = paymentRef(hash);
        in.reservationId = reservationId;
        in.paymentIndex = logIndex;
        return submitPaymentRaw(in, who, fee);
    }

    QPIPE::SubmitPayment_output submit(const id& who, uint64 reservationId, uint64 txNumber, uint64 logIndex = 1)
    {
        return submit(who, reservationId, txHash(txNumber), logIndex);
    }

    QPIPE::Reservation reservation(uint64 reservationId) { return getReservation(reservationId).reservation; }
    bool reservationExists(uint64 reservationId) { return getReservation(reservationId).found; }

    // USDT0 on Arbitrum at 1 USDT per 1M QU; reserve tradeQu and submit the real mainnet tx as proof.
    uint64 realSetup(const Word& sellerEvm, const Word& buyerEvm, uint64 tradeQu, sint64& queryId, uint64& requiredMicro)
    {
        forceToken(REAL_USDT0, OI::EvmLogRead::ChainId::arbitrum, 6);
        const uint64 offerId = offer(SELLER, sellerEvm, 10000000000ULL, 1000000, 1);
        QPIPE::Reserve_output r = reserve(BUYER, buyerEvm, offerId, tradeQu, 0, (sint64)(tradeQu / 100));
        EXPECT_EQ((int)r.returnCode, (int)QPIPE_OK);
        requiredMicro = r.requiredMicro;
        QPIPE::SubmitPayment_output s = submit(BUYER, r.reservationId, wordFromHex(REAL_TX), 1);
        EXPECT_EQ((int)s.returnCode, (int)QPIPE_OK);
        queryId = s.queryId;
        return r.reservationId;
    }
};

static void expectOracleQuery(sint64 queryId, uint64 chainId, const Word& hash, uint64 logIndex)
{
    OI::EvmLogRead::OracleQuery expected;
    setMemory(expected, 0);
    expected.chainId = chainId;
    expected.txHash = hash;
    expected.logIndex = logIndex;
    checkNetworkMessageOracleMachineQuery<OI::EvmLogRead>(queryId, QPIPE_ORACLE_TIMEOUT_MS, expected);
}

// ------------------------------------------------------------------ registration

TEST(ContractQPipe, RegisteredWithStateThatFits)
{
    ContractTestingQPipe qpipe;
    EXPECT_GE(contractDescriptions[QPIPE_CONTRACT_INDEX].stateSize, sizeof(QPIPE::StateData));
    EXPECT_EQ(*(uint64*)contractDescriptions[QPIPE_CONTRACT_INDEX].assetName, QPIPE_CONTRACT_ASSET_NAME);
    EXPECT_EQ(qpipe.getInfo().params.takerFeeBps, 30ULL);
}

// ------------------------------------------------------------------ trading

TEST(ContractQPipe, SellOfferHappyPath6Decimals)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const sint64 seller0 = qpipe.balance(SELLER);
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);   // 500M QU at 0.74 USDT per 1M
    EXPECT_EQ(qpipe.contractBalance(), 500000000LL);
    EXPECT_EQ(seller0 - qpipe.balance(SELLER), 500000000LL);

    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);   // bond 500,000
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    EXPECT_EQ(r.requiredMicro, 37000000ULL + 1 + (r.reservationId % 9999));   // 37 USDT plus the trade tag
    QPIPE::Offer o = qpipe.getOffer(offerId).offer;
    EXPECT_EQ(o.quAvailable, 450000000ULL);
    EXPECT_EQ(o.quReserved, 50000000ULL);

    const sint64 contractBefore = qpipe.contractBalance();
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1, 3);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    ASSERT_GE(s.queryId, 0);
    expectOracleQuery(s.queryId, OI::EvmLogRead::ChainId::arbitrum, txHash(1), 3);
    EXPECT_EQ(qpipe.contractBalance(), contractBefore);                      // the 2,000 QU went to the two oracle queries
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).status, (int)QPIPE_RES_VERIFYING);

    const sint64 buyer0 = qpipe.balance(BUYER);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
    const sint64 fee = 50000000LL * 30 / 10000;                                 // 150,000 QU
    EXPECT_EQ(qpipe.balance(BUYER) - buyer0, 50000000LL - fee + 500000);        // QU minus fee, bond back
    EXPECT_EQ(qpipe.getInfo().pendingFees, fee);
    EXPECT_EQ(qpipe.getInfo().totalTrades, 1ULL);
    EXPECT_EQ(qpipe.getOffer(offerId).offer.quReserved, 0ULL);
    EXPECT_TRUE(qpipe.isPaymentUsed(txHash(1), OI::EvmLogRead::ChainId::arbitrum, 3));
    EXPECT_EQ(qpipe.contractBalance(), 450000000LL + fee);                      // unreserved offer QU plus fees
}

TEST(ContractQPipe, EighteenDecimalToken)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL, 1);   // BSC, 18 decimals
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);

    // one stray wei: not an exact multiple of 10^12, so it is a buyer-side failure
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 7);
    expectOracleQuery(s.queryId, OI::EvmLogRead::ChainId::bsc, txHash(7), 1);
    OI::EvmLogRead::OracleReply bad = transferLog(USDT_BSC, BUYER_EVM, SELLER_EVM, r.requiredMicro, 18);
    bad.data.set(31, (uint8)(bad.data.get(31) + 1));
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, bad);
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).buyerFailures, 1);

    s = qpipe.submit(BUYER, r.reservationId, 8);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_BSC, BUYER_EVM, SELLER_EVM, r.requiredMicro, 18));
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
}

TEST(ContractQPipe, EveryCheckRejectsBadLogs)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    qpipe.state()->params.maxBuyerFailures = 20;
    const uint64 m = r.requiredMicro;

    std::vector<OI::EvmLogRead::OracleReply> bad;
    bad.push_back(transferLog(USDT_BSC, BUYER_EVM, SELLER_EVM, m, 6));        // wrong token contract
    bad.push_back(transferLog(USDT_ARB, ATTACKER_EVM, SELLER_EVM, m, 6));     // wrong sender
    bad.push_back(transferLog(USDT_ARB, BUYER_EVM, ATTACKER_EVM, m, 6));      // wrong recipient
    bad.push_back(transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, m - 1, 6));    // underpaid
    bad.push_back(transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, m + 1, 6));    // not exact
    OI::EvmLogRead::OracleReply t = transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, m, 6);
    t.topics.set(0, 0x00); bad.push_back(t);                                  // not a Transfer event
    t = transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, m, 6);
    t.topicCount = 2; bad.push_back(t);
    t = transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, m, 6);
    t.dataLen = 64; bad.push_back(t);
    t = transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, m, 6);
    t.data.set(0, 1); bad.push_back(t);                                       // amount above 64 bits
    bad.push_back(codeOnlyReply(OI::EvmLogRead::RESULT_TX_NOT_FOUND));

    uint64 txNumber = 100;
    for (size_t i = 0; i < bad.size(); i++)
    {
        QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, txNumber++);
        ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK) << "case " << i;
        qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, bad[i]);
        ASSERT_TRUE(qpipe.reservationExists(r.reservationId)) << "case " << i << " settled a bad log";
        EXPECT_EQ((int)qpipe.reservation(r.reservationId).status, (int)QPIPE_RES_RESERVED);
        EXPECT_EQ((size_t)qpipe.reservation(r.reservationId).buyerFailures, i + 1);
    }
    EXPECT_EQ(qpipe.getInfo().totalTrades, 0ULL);
}

TEST(ContractQPipe, OracleFailuresNeverCountAgainstBuyer)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_TIMEOUT, codeOnlyReply(0));
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).buyerFailures, 0);
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).status, (int)QPIPE_RES_RESERVED);

    // long after the payment window the reservation is still held for the buyer
    system.tick += 1800 + 3000;
    EXPECT_EQ((int)qpipe.expire(r.reservationId, KEEPER).returnCode, (int)QPIPE_ERR_NOT_EXPIRED);
    s = qpipe.submit(BUYER, r.reservationId, 1);                               // same payment, retried
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_UNRESOLVABLE, codeOnlyReply(0));
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).buyerFailures, 0);
    s = qpipe.submit(BUYER, r.reservationId, 1);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
}

TEST(ContractQPipe, LostQueryAtEpochEnd)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    EXPECT_EQ((int)qpipe.submit(BUYER, r.reservationId, 1).returnCode, (int)QPIPE_ERR_WRONG_STATE);   // still pending

    // the node drops pending queries at the epoch boundary without notifying
    oracleEngine.beginEpoch();
    EXPECT_EQ(oracleEngine.getOracleQueryStatus(s.queryId), ORACLE_QUERY_STATUS_UNKNOWN);
    system.tick += 99999;
    EXPECT_EQ((int)qpipe.expire(r.reservationId, KEEPER).returnCode, (int)QPIPE_INFO_REVERTED);
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).status, (int)QPIPE_RES_RESERVED);

    s = qpipe.submit(BUYER, r.reservationId, 1);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
}

TEST(ContractQPipe, ReplayAndHijackBlocked)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    // hijack: an attacker reserves the same offer claiming the victim's EVM address
    EXPECT_EQ((int)qpipe.reserve(ATTACKER, BUYER_EVM, offerId, 50000000ULL).returnCode, (int)QPIPE_ERR_PAIR_BUSY);
    EXPECT_EQ((int)qpipe.reserve(BUYER, SELLER_EVM, offerId, 50000000ULL).returnCode, (int)QPIPE_ERR_ADDRESS);        // pay yourself
    EXPECT_EQ((int)qpipe.reserve(SELLER, ATTACKER_EVM, offerId, 50000000ULL).returnCode, (int)QPIPE_ERR_INVALID_INPUT); // own offer

    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 42);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    ASSERT_FALSE(qpipe.reservationExists(r.reservationId));

    // replay: the same transfer cannot settle a new reservation
    QPIPE::Reserve_output r2 = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    ASSERT_EQ((int)r2.returnCode, (int)QPIPE_OK);
    EXPECT_NE(r2.requiredMicro, r.requiredMicro);                              // different tag
    const sint64 buyer0 = qpipe.balance(BUYER);
    EXPECT_EQ((int)qpipe.submit(BUYER, r2.reservationId, 42).returnCode, (int)QPIPE_ERR_PAYMENT_USED);
    EXPECT_EQ(qpipe.balance(BUYER), buyer0 - 100);                             // refunded less the action fee
    // only the buyer may submit proof
    EXPECT_EQ((int)qpipe.submit(ATTACKER, r2.reservationId, 43).returnCode, (int)QPIPE_ERR_NOT_AUTHORIZED);
}

TEST(ContractQPipe, ExpiryPaysSellerAndKeeper)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);   // bond 500,000
    EXPECT_EQ((int)qpipe.expire(r.reservationId, KEEPER).returnCode, (int)QPIPE_ERR_NOT_EXPIRED);
    system.tick += 1801;
    EXPECT_EQ((int)qpipe.submit(BUYER, r.reservationId, 1).returnCode, (int)QPIPE_ERR_DEADLINE);   // never submitted in time

    const sint64 seller0 = qpipe.balance(SELLER), keeper0 = qpipe.balance(KEEPER);
    EXPECT_EQ((int)qpipe.expire(r.reservationId, KEEPER).returnCode, (int)QPIPE_OK);
    EXPECT_EQ(qpipe.balance(KEEPER) - keeper0, 50000LL);
    EXPECT_EQ(qpipe.balance(SELLER) - seller0, 325000LL);                                      // 65%: keeper 10%, 25% burned
    EXPECT_EQ(qpipe.getOffer(offerId).offer.quAvailable, 500000000ULL);        // QU back in the offer
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
    EXPECT_EQ(qpipe.contractBalance(), 500000000LL);
    EXPECT_EQ((int)qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL).returnCode, (int)QPIPE_OK);   // pair free again
}

TEST(ContractQPipe, BuyerFailureCapAndGrace)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1);   // in time
    const OI::EvmLogRead::OracleReply notFinal = codeOnlyReply(OI::EvmLogRead::RESULT_TX_NOT_FINALIZED);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, notFinal);
    system.tick += 1801;                                                       // past the window, inside grace
    EXPECT_EQ((int)qpipe.expire(r.reservationId, KEEPER).returnCode, (int)QPIPE_ERR_NOT_EXPIRED);
    for (int i = 0; i < 4; i++)
    {
        s = qpipe.submit(BUYER, r.reservationId, 2 + i);
        ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
        qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, notFinal);
    }
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).buyerFailures, 5);
    EXPECT_EQ((int)qpipe.submit(BUYER, r.reservationId, 9).returnCode, (int)QPIPE_ERR_DEADLINE);   // cap reached
    EXPECT_EQ((int)qpipe.expire(r.reservationId, KEEPER).returnCode, (int)QPIPE_OK);
}

TEST(ContractQPipe, BuyRequestFlow)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    QPIPE::CreateBuyRequest_input in;
    setMemory(in, 0);
    in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = BUYER_EVM; in.price = 742000; in.quWanted = 200000000ULL;
    in.minFill = 20000000ULL; in.maxFill = 200000000ULL; in.windowTicks = 1800; in.tokenMask = 1;
    EXPECT_EQ((int)qpipe.createBuyRequest(in, BUYER, 1000).returnCode, (int)QPIPE_ERR_FEE);   // bond is 2,000,000
    QPIPE::CreateBuyRequest_output cr = qpipe.createBuyRequest(in, BUYER, 2500000);
    ASSERT_EQ((int)cr.returnCode, (int)QPIPE_OK);
    EXPECT_EQ(cr.bond, 2000000ULL);
    EXPECT_EQ(qpipe.contractBalance(), 2000000LL);                             // excess refunded

    QPIPE::FillBuyRequest_input f;
    setMemory(f, 0);
    f.sellerAddr = SELLER_EVM; f.requestId = cr.requestId; f.quAmount = 120000000ULL; f.tokenIndex = 0;
    EXPECT_EQ((int)qpipe.fillBuyRequest(f, BUYER, 120360000).returnCode, (int)QPIPE_ERR_INVALID_INPUT);   // own request
    f.tokenIndex = 1;
    EXPECT_EQ((int)qpipe.fillBuyRequest(f, SELLER, 120360000).returnCode, (int)QPIPE_ERR_TOKEN);          // not in mask
    f.tokenIndex = 0;
    EXPECT_EQ((int)qpipe.fillBuyRequest(f, SELLER, 120000000).returnCode, (int)QPIPE_ERR_FEE);            // fee on top missing
    QPIPE::FillBuyRequest_output fr = qpipe.fillBuyRequest(f, SELLER, 120360000);
    ASSERT_EQ((int)fr.returnCode, (int)QPIPE_OK);
    EXPECT_EQ(fr.requiredMicro, 89040000ULL + 1 + (fr.reservationId % 9999));
    QPIPE::BuyRequest req = qpipe.getBuyRequest(cr.requestId).request;
    EXPECT_EQ(req.quRemaining, 80000000ULL);
    EXPECT_EQ(req.bondRemaining, 800000ULL);
    EXPECT_EQ(req.activeFills, 1u);

    const sint64 buyer0 = qpipe.balance(BUYER);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, fr.reservationId, 5);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, fr.requiredMicro, 6));
    EXPECT_FALSE(qpipe.reservationExists(fr.reservationId));
    EXPECT_EQ(qpipe.balance(BUYER) - buyer0, 120000000LL + 1200000 - PROOF_FEE);    // QU plus bond share, minus oracle fees
    EXPECT_EQ(qpipe.getInfo().pendingFees, 360000LL);

    const sint64 buyer1 = qpipe.balance(BUYER);
    EXPECT_EQ((int)qpipe.cancelBuyRequest(cr.requestId, BUYER).returnCode, (int)QPIPE_OK);
    EXPECT_EQ(qpipe.balance(BUYER) - buyer1, 800000LL - 100);                  // remaining bond back, less the action fee
    EXPECT_FALSE(qpipe.getBuyRequest(cr.requestId).found);
    EXPECT_EQ(qpipe.contractBalance(), 360000LL);
}

TEST(ContractQPipe, BuyRequestUnpaidFill)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    QPIPE::CreateBuyRequest_input in;
    setMemory(in, 0);
    in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = BUYER_EVM; in.price = 742000; in.quWanted = 100000000ULL;
    in.minFill = 10000000ULL; in.maxFill = 100000000ULL; in.windowTicks = 1800; in.tokenMask = 1;
    QPIPE::CreateBuyRequest_output cr = qpipe.createBuyRequest(in, BUYER, 1000000);
    ASSERT_EQ((int)cr.returnCode, (int)QPIPE_OK);
    QPIPE::FillBuyRequest_input f;
    setMemory(f, 0);
    f.sellerAddr = SELLER_EVM; f.requestId = cr.requestId; f.quAmount = 100000000ULL;
    const sint64 seller0 = qpipe.balance(SELLER), keeper0 = qpipe.balance(KEEPER);
    QPIPE::FillBuyRequest_output fr = qpipe.fillBuyRequest(f, SELLER, 100300000);
    ASSERT_EQ((int)fr.returnCode, (int)QPIPE_OK);
    system.tick += 1801;
    EXPECT_EQ((int)qpipe.expire(fr.reservationId, KEEPER).returnCode, (int)QPIPE_OK);
    EXPECT_EQ(qpipe.balance(SELLER) - seller0, 650000LL);                      // QU and fee back, plus 65% of the bond (25% burned)
    EXPECT_EQ(qpipe.balance(KEEPER) - keeper0, 100000LL);
    EXPECT_EQ(qpipe.contractBalance(), 0LL);
}

TEST(ContractQPipe, CancelOfferWhileReserved)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r1 = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    QPIPE::Reserve_output r2 = qpipe.reserve(ATTACKER, ATTACKER_EVM, offerId, 30000000ULL);
    const sint64 seller0 = qpipe.balance(SELLER);
    EXPECT_EQ((int)qpipe.cancelOffer(offerId, BUYER).returnCode, (int)QPIPE_ERR_NOT_AUTHORIZED);
    EXPECT_EQ((int)qpipe.cancelOffer(offerId, SELLER).returnCode, (int)QPIPE_OK);
    EXPECT_EQ(qpipe.balance(SELLER) - seller0, 420000000LL - 100);
    EXPECT_EQ((int)qpipe.reserve(KEEPER, SELLER2_EVM, offerId, 10000000ULL).returnCode, (int)QPIPE_ERR_CLOSED);

    // one settles, one expires: the expired QU goes straight back to the seller
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r1.reservationId, 1);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r1.requiredMicro, 6));
    system.tick += 1801;
    const sint64 seller1 = qpipe.balance(SELLER);
    EXPECT_EQ((int)qpipe.expire(r2.reservationId, KEEPER).returnCode, (int)QPIPE_OK);
    EXPECT_EQ(qpipe.balance(SELLER) - seller1, 30000000LL + 195000);
    EXPECT_FALSE(qpipe.getOffer(offerId).found);                               // fully wound down
    EXPECT_EQ(qpipe.contractBalance(), qpipe.getInfo().pendingFees);
}

TEST(ContractQPipe, OfferRemainderBelowMinFillCanBeTaken)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    QPIPE::CreateOffer_input in = ContractTestingQPipe::offerInput(SELLER_EVM);
    in.minFill = 10000000ULL;                                                  // 10M QU minimum per trade
    QPIPE::CreateOffer_output oo = qpipe.createOffer(in, SELLER, 25000000);    // 25M QU
    ASSERT_EQ((int)oo.returnCode, (int)QPIPE_OK);
    ASSERT_EQ((int)qpipe.reserve(BUYER, BUYER_EVM, oo.offerId, 10000000ULL).returnCode, (int)QPIPE_OK);
    ASSERT_EQ((int)qpipe.reserve(ATTACKER, ATTACKER_EVM, oo.offerId, 10000000ULL).returnCode, (int)QPIPE_OK);
    EXPECT_EQ(qpipe.getOffer(oo.offerId).offer.quAvailable, 5000000ULL);      // 5M left, below the minimum
    EXPECT_EQ((int)qpipe.reserve(KEEPER, SELLER2_EVM, oo.offerId, 4000000ULL).returnCode, (int)QPIPE_ERR_LIMITS);
    EXPECT_EQ((int)qpipe.reserve(KEEPER, SELLER2_EVM, oo.offerId, 0ULL).returnCode, (int)QPIPE_ERR_LIMITS);
    QPIPE::Reserve_output r = qpipe.reserve(KEEPER, SELLER2_EVM, oo.offerId, 5000000ULL);   // exactly the remainder
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    EXPECT_EQ(r.requiredMicro, 3700000ULL + 1 + (r.reservationId % 9999));
    EXPECT_EQ(qpipe.getOffer(oo.offerId).offer.quAvailable, 0ULL);
    QPIPE::SubmitPayment_output s = qpipe.submit(KEEPER, r.reservationId, 9);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, SELLER2_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
}

TEST(ContractQPipe, OfferRemainderStillPaysTheMinimum)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    QPIPE::CreateOffer_input in = ContractTestingQPipe::offerInput(SELLER_EVM);
    in.minFill = 10000000ULL;
    QPIPE::CreateOffer_output oo = qpipe.createOffer(in, SELLER, 10100000);    // 10.1M QU
    ASSERT_EQ((int)oo.returnCode, (int)QPIPE_OK);
    ASSERT_EQ((int)qpipe.reserve(BUYER, BUYER_EVM, oo.offerId, 10000000ULL).returnCode, (int)QPIPE_OK);
    EXPECT_EQ(qpipe.getOffer(oo.offerId).offer.quAvailable, 100000ULL);       // 0.074 USDT, under the 0.10 minimum
    EXPECT_EQ((int)qpipe.reserve(ATTACKER, ATTACKER_EVM, oo.offerId, 100000ULL).returnCode, (int)QPIPE_ERR_LIMITS);
    const sint64 seller0 = qpipe.balance(SELLER);
    EXPECT_EQ((int)qpipe.cancelOffer(oo.offerId, SELLER).returnCode, (int)QPIPE_OK);
    EXPECT_EQ(qpipe.balance(SELLER) - seller0, 100000LL - 100);
}

TEST(ContractQPipe, Limits)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const sint64 seller0 = qpipe.balance(SELLER);
    QPIPE::CreateOffer_input in = ContractTestingQPipe::offerInput(SELLER_EVM);
    EXPECT_EQ((int)qpipe.createOffer(in, SELLER, 2000000000000LL).returnCode, (int)QPIPE_ERR_LIMITS);   // above per-offer cap
    in.minFill = 100000;
    EXPECT_EQ((int)qpipe.createOffer(in, SELLER, 500000000).returnCode, (int)QPIPE_ERR_INVALID_INPUT);
    in.minFill = 1000000; in.tokenMask = 4;
    EXPECT_EQ((int)qpipe.createOffer(in, SELLER, 500000000).returnCode, (int)QPIPE_ERR_TOKEN);           // no token 2
    in.tokenMask = 3; in.windowTicks = 10;
    EXPECT_EQ((int)qpipe.createOffer(in, SELLER, 500000000).returnCode, (int)QPIPE_ERR_INVALID_INPUT);
    in.windowTicks = 1800; in.price = 50000;
    EXPECT_EQ((int)qpipe.createOffer(in, SELLER, 500000000).returnCode, (int)QPIPE_ERR_LIMITS);          // min fill pays < 0.10
    EXPECT_EQ(qpipe.balance(SELLER), seller0 - 500);                                                    // five refusals, 100 QU each

    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000000ULL);
    EXPECT_EQ((int)qpipe.reserve(BUYER, BUYER_EVM, offerId, 200000000000ULL).returnCode, (int)QPIPE_ERR_LIMITS);   // above per-trade cap
    EXPECT_EQ((int)qpipe.reserve(BUYER, BUYER_EVM, offerId, 500000ULL).returnCode, (int)QPIPE_ERR_LIMITS);         // below min fill
    EXPECT_EQ((int)qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL, 0, 10).returnCode, (int)QPIPE_ERR_FEE);   // bond too small
    qpipe.setTokenEnabled(0, false);
    EXPECT_EQ((int)qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL, 0).returnCode, (int)QPIPE_ERR_TOKEN);     // disabled token
}

TEST(ContractQPipe, EndEpochBurnsAndPaysShareholdersAndListsOffers)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    qpipe.giveShares();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    for (int i = 0; i < 10; i++)
        qpipe.offer(SELLER2, SELLER2_EVM, 100000000ULL);
    QPIPE::ListOffers_output p1 = qpipe.listOffers(NULL_INDEX);
    EXPECT_EQ((int)p1.count, 8);
    EXPECT_NE(p1.nextIndex, NULL_INDEX);
    QPIPE::ListOffers_output p2 = qpipe.listOffers(p1.nextIndex);
    EXPECT_EQ((int)p2.count, 3);
    EXPECT_EQ(p2.nextIndex, NULL_INDEX);

    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    const sint64 fee = qpipe.getInfo().pendingFees;
    ASSERT_EQ(fee, 150000LL);

    const sint64 a0 = qpipe.balance(SH_A);
    setContractFeeReserve(QPIPE_CONTRACT_INDEX, 2 * (sint64)QPIPE_DEFAULT_RESERVE_TARGET);   // above the reserve target
    qpipe.endEpoch();
    QPIPE::GetInfo_output info = qpipe.getInfo();
    EXPECT_EQ(info.totalActionFees, 100LL);                                    // the proof's
    EXPECT_EQ(info.totalBurned - info.totalActionFees, 30000LL);               // 20% burned
    const sint64 perShare = 120000 / NUMBER_OF_COMPUTORS;
    EXPECT_EQ(info.totalDividends, perShare * NUMBER_OF_COMPUTORS);
    EXPECT_EQ(qpipe.balance(SH_A) - a0, perShare * 300);
    EXPECT_EQ(info.pendingFees, fee - (info.totalBurned - info.totalActionFees) - info.totalDividends);

    // below the reserve target, END_EPOCH burns as much as needed first: here all of it, and nothing is paid out
    QPIPE::Reserve_output r2 = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    QPIPE::SubmitPayment_output s2 = qpipe.submit(BUYER, r2.reservationId, 2);
    qpipe.notify(s2.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r2.requiredMicro, 6));
    const sint64 pending2 = qpipe.getInfo().pendingFees;
    setContractFeeReserve(QPIPE_CONTRACT_INDEX, 1000);                         // far below the target, but still running
    const sint64 burned1 = info.totalBurned, dividends1 = info.totalDividends;
    qpipe.endEpoch();
    info = qpipe.getInfo();
    EXPECT_EQ(info.totalBurned - burned1, pending2 + 100);                     // every fee, plus the second proof's action fee
    EXPECT_EQ(info.totalDividends, dividends1);
    EXPECT_EQ(info.pendingFees, 0LL);
    EXPECT_EQ(info.feeReserve, 1000 + pending2);                               // burned into this contract's own reserve
}

// ------------------------------------------------------------------ real mainnet replies

TEST(ContractQPipe, RealMainnetReplyNonTransferRejected)
{
    ContractTestingQPipe qpipe;
    const OI::EvmLogRead::OracleReply reply = realNonTransferReply();
    qpipe.forceToken(reply.address, OI::EvmLogRead::ChainId::ethereum, 18);   // whitelist the real emitter as if a token
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL, 740000, 1);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL, 0, 500000);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    const Word realHash = wordFromHex("b421fa7dd5aba6ea91f9c8758018ad1d266386cef3e0dbccb147fbbd403834f7");
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, realHash, 1);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    expectOracleQuery(s.queryId, OI::EvmLogRead::ChainId::ethereum, realHash, 1);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, reply);
    ASSERT_TRUE(qpipe.reservationExists(r.reservationId));
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).buyerFailures, 1);
    EXPECT_EQ(qpipe.getInfo().totalTrades, 0ULL);
}

TEST(ContractQPipe, RealMainnetUsdt0TransferSettles)
{
    ContractTestingQPipe qpipe;
    const uint64 tradeQu = 8432681354ULL;      // base 8,432.681354 USDT0 + tag 0.000002 (first reservation)
    sint64 queryId;
    uint64 required;
    const uint64 reservationId = qpipe.realSetup(REAL_TO, REAL_FROM, tradeQu, queryId, required);
    ASSERT_EQ(required, 8432681356ULL);        // exactly what the real transfer moved
    expectOracleQuery(queryId, OI::EvmLogRead::ChainId::arbitrum, wordFromHex(REAL_TX), 1);

    const sint64 buyer0 = qpipe.balance(BUYER);
    qpipe.notify(queryId, ORACLE_QUERY_STATUS_SUCCESS, realUsdt0Reply());
    EXPECT_FALSE(qpipe.reservationExists(reservationId));
    const sint64 fee = (sint64)(tradeQu * 30 / 10000);
    EXPECT_EQ(qpipe.balance(BUYER) - buyer0, (sint64)tradeQu - fee + (sint64)(tradeQu / 100));
    EXPECT_EQ(qpipe.getInfo().totalTrades, 1ULL);
    EXPECT_TRUE(qpipe.isPaymentUsed(wordFromHex(REAL_TX), OI::EvmLogRead::ChainId::arbitrum, 1));
}

// Second real reply (20 Nov 2026): query 197605196111544320, Base tx 0xf5339ecb...c183a136 log 66
// (receipt-local; Basescan shows 614), native USDC Transfer of 1,850.6259 from 0x416d6865...0086c429
// to 0x6c561b44...a4171372.
static const char* BASE_TX = "f5339ecbb0094c066ecad8dbb02b95a62adbea48996b01ca127e9290c183a136";
static const Word BASE_FROM = wordFromAddress("0x416d6865de48b7110797118a2290639b0086c429");
static const Word BASE_TO = wordFromAddress("0x6c561b446416e1a00e8e93e221854d6ea4171372");

static OI::EvmLogRead::OracleReply realBaseUsdcReply()
{
    OI::EvmLogRead::OracleReply r;
    setMemory(r, 0);
    r.code = 0;
    r.address = wordFromAddress("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913");
    r.topicCount = 3;
    const Word t0 = wordFromHex("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");
    for (int i = 0; i < 32; i++)
    {
        r.topics.set(i, t0.get(i));
        r.topics.set(32 + i, BASE_FROM.get(i));
        r.topics.set(64 + i, BASE_TO.get(i));
    }
    r.dataLen = 32;
    const Word amount = wordFromHex("000000000000000000000000000000000000000000000000000000006e4e4f6c");
    for (int i = 0; i < 32; i++)
        r.data.set(i, amount.get(i));
    return r;
}

TEST(ContractQPipe, RealMainnetBaseUsdcTransferSettles)
{
    ContractTestingQPipe qpipe(true);                                          // launch whitelist: token 2 is USDC on Base
    const uint64 offerId = qpipe.offer(SELLER, BASE_TO, 10000000000ULL, 1000000, (uint16)(1u << 2));
    const uint64 tradeQu = 1850625898ULL;                                      // 1,850.625898 USDC + tag 0.000002
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BASE_FROM, offerId, tradeQu, 2, (sint64)(tradeQu / 100));
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    ASSERT_EQ(r.requiredMicro, 1850625900ULL);                                 // exactly what the real transfer moved
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, wordFromHex(BASE_TX), 66);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    expectOracleQuery(s.queryId, OI::EvmLogRead::ChainId::base, wordFromHex(BASE_TX), 66);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, realBaseUsdcReply());
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
    EXPECT_EQ(qpipe.getInfo().totalTrades, 1ULL);
    EXPECT_TRUE(qpipe.isPaymentUsed(wordFromHex(BASE_TX), OI::EvmLogRead::ChainId::base, 66));
}

TEST(ContractQPipe, RealMainnetUsdt0WrongRecipientAmountOrSenderRejected)
{
    {   // same real payment, but the offer pays a different seller address
        ContractTestingQPipe qpipe;
        sint64 queryId;
        uint64 required;
        const uint64 reservationId = qpipe.realSetup(SELLER_EVM, REAL_FROM, 8432681354ULL, queryId, required);
        qpipe.notify(queryId, ORACLE_QUERY_STATUS_SUCCESS, realUsdt0Reply());
        ASSERT_TRUE(qpipe.reservationExists(reservationId));
        EXPECT_EQ((int)qpipe.reservation(reservationId).buyerFailures, 1);
        EXPECT_EQ(qpipe.getInfo().totalTrades, 0ULL);
    }
    {   // right seller, but the reservation expects one micro-USDT more than was sent
        ContractTestingQPipe qpipe;
        sint64 queryId;
        uint64 required;
        const uint64 reservationId = qpipe.realSetup(REAL_TO, REAL_FROM, 8432681355ULL, queryId, required);
        ASSERT_EQ(required, 8432681357ULL);
        qpipe.notify(queryId, ORACLE_QUERY_STATUS_SUCCESS, realUsdt0Reply());
        ASSERT_TRUE(qpipe.reservationExists(reservationId));
        EXPECT_EQ((int)qpipe.reservation(reservationId).buyerFailures, 1);
    }
    {   // right seller and amount, but reserved for a different buyer address
        ContractTestingQPipe qpipe;
        sint64 queryId;
        uint64 required;
        const uint64 reservationId = qpipe.realSetup(REAL_TO, BUYER_EVM, 8432681354ULL, queryId, required);
        qpipe.notify(queryId, ORACLE_QUERY_STATUS_SUCCESS, realUsdt0Reply());
        ASSERT_TRUE(qpipe.reservationExists(reservationId));
        EXPECT_EQ((int)qpipe.reservation(reservationId).buyerFailures, 1);
    }
}

// ------------------------------------------------------------------ payment rails

TEST(ContractQPipe, RailRequiredOnTokensOffersAndRequests)
{
    ContractTestingQPipe qpipe;
    QPIPE::RegisterTokenCandidate_input t;
    setMemory(t, 0);
    t.address = USDT_ARB; t.chainId = OI::EvmLogRead::ChainId::arbitrum; t.decimals = 6;
    t.rail = 0;
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_INVALID_INPUT);
    t.rail = 2;                                                                // no oracle for rail 2 yet
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_INVALID_INPUT);
    qpipe.forceToken(USDT_ARB, OI::EvmLogRead::ChainId::arbitrum, 6);
    EXPECT_EQ((int)qpipe.getTokens().tokens.get(0).rail, (int)QPIPE_RAIL_EVM_LOG);

    // an offer on an unknown rail has no valid address format; QU refunded
    QPIPE::CreateOffer_input co = ContractTestingQPipe::offerInput(SELLER_EVM, 740000, 1);
    const sint64 seller0 = qpipe.balance(SELLER);
    co.rail = 2;
    EXPECT_EQ((int)qpipe.createOffer(co, SELLER, 500000000).returnCode, (int)QPIPE_ERR_ADDRESS);
    EXPECT_EQ(qpipe.balance(SELLER), seller0 - 100);
    QPIPE::CreateBuyRequest_input br;
    setMemory(br, 0);
    br.buyerAddr = BUYER_EVM; br.price = 740000; br.quWanted = 100000000ULL; br.minFill = 1000000; br.maxFill = 100000000ULL;
    br.windowTicks = 1800; br.tokenMask = 1; br.rail = 0;
    EXPECT_EQ((int)qpipe.createBuyRequest(br, BUYER, 1000000).returnCode, (int)QPIPE_ERR_ADDRESS);

    // offers and reservations record their rail
    co.rail = QPIPE_RAIL_EVM_LOG;
    QPIPE::CreateOffer_output oo = qpipe.createOffer(co, SELLER, 500000000);
    ASSERT_EQ((int)oo.returnCode, (int)QPIPE_OK);
    EXPECT_EQ((int)qpipe.getOffer(oo.offerId).offer.rail, (int)QPIPE_RAIL_EVM_LOG);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, oo.offerId, 50000000ULL);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).rail, (int)QPIPE_RAIL_EVM_LOG);
}

TEST(ContractQPipe, TokenMaskMustMatchRail)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();                                                       // tokens 0, 1: EVM rail
    qpipe.forceToken(evmAddress(0x99), 1, 6, 2);                               // token 2: a future rail

    QPIPE::CreateOffer_input co = ContractTestingQPipe::offerInput(SELLER_EVM, 740000, 7);
    EXPECT_EQ((int)qpipe.createOffer(co, SELLER, 500000000).returnCode, (int)QPIPE_ERR_TOKEN);   // mixes rails
    co.tokenMask = 4;
    EXPECT_EQ((int)qpipe.createOffer(co, SELLER, 500000000).returnCode, (int)QPIPE_ERR_TOKEN);   // other rail only
    co.tokenMask = 3;
    QPIPE::CreateOffer_output oo = qpipe.createOffer(co, SELLER, 500000000);
    ASSERT_EQ((int)oo.returnCode, (int)QPIPE_OK);

    // even if an offer's mask somehow covered it, a reservation cannot pick a token of another rail
    QPIPE::Offer o;
    ASSERT_TRUE(qpipe.state()->offers.get(oo.offerId, o));
    o.tokenMask = 7;
    qpipe.state()->offers.set(oo.offerId, o);
    EXPECT_EQ((int)qpipe.reserve(BUYER, BUYER_EVM, oo.offerId, 50000000ULL, 2).returnCode, (int)QPIPE_ERR_TOKEN);
    EXPECT_EQ((int)qpipe.reserve(BUYER, BUYER_EVM, oo.offerId, 50000000ULL, 0).returnCode, (int)QPIPE_OK);
}

TEST(ContractQPipe, EvmPaymentRefMustBeZeroPadded)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    QPIPE::SubmitPayment_input in;
    setMemory(in, 0);
    in.paymentRef = paymentRef(txHash(1));
    in.reservationId = r.reservationId;
    in.paymentIndex = 1;
    in.paymentRef.set(40, 1);           // junk after the 32-byte hash would give the same payment a second key
    const sint64 buyer0 = qpipe.balance(BUYER);
    QPIPE::SubmitPayment_output s = qpipe.submitPaymentRaw(in, BUYER, PROOF_FEE);
    EXPECT_EQ((int)s.returnCode, (int)QPIPE_ERR_INVALID_INPUT);
    EXPECT_EQ(s.queryId, (sint64)NULL_INDEX);
    EXPECT_EQ(qpipe.balance(BUYER), buyer0 - 100);                             // refunded less the action fee, no query sent
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).status, (int)QPIPE_RES_RESERVED);
    in.paymentRef.set(40, 0);
    EXPECT_EQ((int)qpipe.submitPaymentRaw(in, BUYER, PROOF_FEE).returnCode, (int)QPIPE_OK);
}

TEST(ContractQPipe, ReplayKeyIncludesRailAndChain)
{
    ContractTestingQPipe qpipe;
    sint64 queryId;
    uint64 required;
    qpipe.realSetup(REAL_TO, REAL_FROM, 8432681354ULL, queryId, required);
    qpipe.notify(queryId, ORACLE_QUERY_STATUS_SUCCESS, realUsdt0Reply());
    const Word hash = wordFromHex(REAL_TX);
    EXPECT_TRUE(qpipe.isPaymentUsed(hash, OI::EvmLogRead::ChainId::arbitrum, 1));
    EXPECT_FALSE(qpipe.isPaymentUsed(hash, OI::EvmLogRead::ChainId::arbitrum, 1, 2));   // same bytes, other rail
    EXPECT_FALSE(qpipe.isPaymentUsed(hash, OI::EvmLogRead::ChainId::base, 1));         // same bytes, other chain
    EXPECT_FALSE(qpipe.isPaymentUsed(hash, OI::EvmLogRead::ChainId::arbitrum, 2));     // other log in the same tx
}

// Second replay layer: a payment recorded as used after SubmitPayment but before the oracle answers
// must not settle again.
TEST(ContractQPipe, ReplayCheckedAgainWhenOracleAnswers)
{
    ContractTestingQPipe qpipe;
    sint64 queryId;
    uint64 required;
    const uint64 reservationId = qpipe.realSetup(REAL_TO, REAL_FROM, 8432681354ULL, queryId, required);
    QPIPE::PaymentKeyData key;
    setMemory(key, 0);
    key.paymentRef = paymentRef(wordFromHex(REAL_TX));
    key.rail = QPIPE_RAIL_EVM_LOG;
    key.chainId = OI::EvmLogRead::ChainId::arbitrum;
    key.paymentIndex = 1;
    id digest;
    KangarooTwelve(&key, sizeof(key), &digest, sizeof(digest));
    qpipe.state()->usedPayments.set(digest, (uint16)system.epoch);           // settled elsewhere meanwhile
    qpipe.notify(queryId, ORACLE_QUERY_STATUS_SUCCESS, realUsdt0Reply());
    ASSERT_TRUE(qpipe.reservationExists(reservationId));
    EXPECT_EQ((int)qpipe.reservation(reservationId).buyerFailures, 1);
    EXPECT_EQ(qpipe.getInfo().totalTrades, 0ULL);
}

// ------------------------------------------------------------------ governance (no admin)

// ------------------------------------------------------------------ EIP-3009 payment binding

static Word filledWord(uint8 fill)
{
    Word w;
    for (int i = 0; i < 32; i++)
        w.set(i, (uint8)(fill + i));
    return w;
}

// Regression for the old-payment attack: claim someone else's address, size the trade so the required
// amount equals an old unrelated transfer from that address to the seller, submit the old transaction.
TEST(ContractQPipe, OldUnrelatedTransferCannotBeClaimed)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    qpipe.autoAuth = false;
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    const uint64 oldAmount = 25123456ULL;
    const uint64 tag = 1 + (1 % 9999);
    const uint64 qu = ((oldAmount - tag) * 1000000ULL + 739999ULL) / 740000ULL;
    QPIPE::Reserve_output r = qpipe.reserve(ATTACKER, BUYER_EVM, offerId, qu, 0, 1000000);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    ASSERT_EQ(r.requiredMicro, oldAmount);
    const sint64 attacker0 = qpipe.balance(ATTACKER);
    QPIPE::SubmitPayment_output s = qpipe.submit(ATTACKER, r.reservationId, 777, 5);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    qpipe.notifyRaw(s.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, SELLER2_EVM, SELLER_EVM, 1000000, 6));
    qpipe.notifyRaw(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, oldAmount, 6));
    ASSERT_TRUE(qpipe.reservationExists(r.reservationId));
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).buyerFailures, 1);
    EXPECT_EQ(qpipe.balance(ATTACKER), attacker0 - PROOF_FEE);                // no QU, just the proof fee
    EXPECT_EQ(qpipe.getInfo().totalTrades, 0ULL);
}

// Real signed USDC payment on Base (20 Nov 2026), read through Qubic's oracle: tx 0xb9f11147...34c2a.
// Log 0 AuthorizationUsed (query 197617372343828480), log 1 Transfer of 0.10 USDC (query 197617572059807744).
static const char* SIGNED_TX = "b9f11147bef1ffcf967af648030879aef6aa521c05a0cc5f9d40aeb741734c2a";
static const Word SIGNED_USDC = wordFromAddress("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913");
static const Word SIGNED_FROM = wordFromAddress("0x25fc5b245e163c57a4985759205b0dd12569dff6");
static const Word SIGNED_TO = wordFromAddress("0x76601fbb6b6f4aed9f2cd1406cf79d0c119e2ce8");
static const Word SIGNED_NONCE = wordFromHex("3ca7e09163b916c0c39353aceb072c8ad0e6e9971cff42162439d067587b9de4");

static uint64 realSignedReservation(ContractTestingQPipe& qpipe, const id& buyer, bool useSignedNonce)
{
    const uint64 offerId = qpipe.offer(SELLER, SIGNED_TO, 10000000000ULL, 1000000, (uint16)(1u << 2));
    QPIPE::Reserve_output r = qpipe.reserve(buyer, SIGNED_FROM, offerId, 1000000ULL, 2, 100000);
    EXPECT_EQ((int)r.returnCode, (int)QPIPE_OK);
    QPIPE::Reservation res;
    EXPECT_TRUE(qpipe.state()->reservations.get(r.reservationId, res));
    res.requiredMicro = 100000;                                                // the amount the payment was made for
    if (useSignedNonce)
        res.authNonce = SIGNED_NONCE;                                          // the nonce it was signed with
    qpipe.state()->reservations.set(r.reservationId, res);
    return r.reservationId;
}

// The real payment was signed before any reservation existed, so the reservation's nonce and amount are set
// to the ones it was signed with; everything else is the real oracle bytes on the real contract path.
TEST(ContractQPipe, RealSignedUsdcPaymentSettles)
{
    ContractTestingQPipe qpipe(true);
    qpipe.autoAuth = false;
    const uint64 reservationId = realSignedReservation(qpipe, BUYER, true);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, reservationId, wordFromHex(SIGNED_TX), 1);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    expectOracleQuery(s.queryId, OI::EvmLogRead::ChainId::base, wordFromHex(SIGNED_TX), 1);
    qpipe.notifyRaw(s.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(SIGNED_USDC, SIGNED_FROM, SIGNED_NONCE));
    qpipe.notifyRaw(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(SIGNED_USDC, SIGNED_FROM, SIGNED_TO, 100000, 6));
    EXPECT_FALSE(qpipe.reservationExists(reservationId));
    EXPECT_EQ(qpipe.getInfo().totalTrades, 1ULL);
}

// The same real payment against a reservation that keeps its own contract-generated nonce: refused.
TEST(ContractQPipe, RealSignedPaymentForAnotherReservationIsRefused)
{
    ContractTestingQPipe qpipe(true);
    qpipe.autoAuth = false;
    const uint64 reservationId = realSignedReservation(qpipe, ATTACKER, false);
    QPIPE::SubmitPayment_output s = qpipe.submit(ATTACKER, reservationId, wordFromHex(SIGNED_TX), 1);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    qpipe.notifyRaw(s.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(SIGNED_USDC, SIGNED_FROM, SIGNED_NONCE));
    qpipe.notifyRaw(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(SIGNED_USDC, SIGNED_FROM, SIGNED_TO, 100000, 6));
    ASSERT_TRUE(qpipe.reservationExists(reservationId));
    EXPECT_EQ((int)qpipe.reservation(reservationId).buyerFailures, 1);
    EXPECT_EQ(qpipe.getInfo().totalTrades, 0ULL);
}

TEST(ContractQPipe, AuthorizationMustCarryThisReservationsNonceSignerAndToken)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    qpipe.autoAuth = false;
    qpipe.state()->params.maxBuyerFailures = 20;
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    const Word nonce = qpipe.reservation(r.reservationId).authNonce;
    const OI::EvmLogRead::OracleReply good = transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6);
    OI::EvmLogRead::OracleReply bad[7] = {
        authLog(USDT_ARB, BUYER_EVM, filledWord(0x11)),      // an old EIP-3009 payment with another nonce
        authLog(USDT_ARB, ATTACKER_EVM, nonce),              // signed by someone else
        authLog(evmAddress(0x99), BUYER_EVM, nonce),         // emitted by a fake token contract
        authLog(USDT_BSC, BUYER_EVM, nonce),                 // emitted by another whitelisted token
        authLog(USDT_ARB, BUYER_EVM, nonce),                 // wrong event signature (below)
        authLog(USDT_ARB, BUYER_EVM, nonce),                 // carries data (below)
        authLog(USDT_ARB, BUYER_EVM, nonce),                 // wrong topic count (below)
    };
    bad[4].topics.set(0, 0x00);
    bad[5].dataLen = 32;
    bad[6].topicCount = 2;
    for (int i = 0; i < 7; i++)
    {
        QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 300 + i, 2);
        ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK) << "case " << i;
        qpipe.notifyRaw(s.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, bad[i]);
        qpipe.notifyRaw(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, good);
        ASSERT_TRUE(qpipe.reservationExists(r.reservationId)) << "case " << i << " settled";
        EXPECT_EQ((int)qpipe.reservation(r.reservationId).buyerFailures, i + 1) << "case " << i;
    }
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 400, 2);
    qpipe.notifyRaw(s.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, nonce));
    qpipe.notifyRaw(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, good);
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));                    // the genuine payment settles
}

TEST(ContractQPipe, BothHalvesNeededInEitherOrder)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    qpipe.autoAuth = false;
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    const Word nonce = qpipe.reservation(r.reservationId).authNonce;
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1, 4);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    ASSERT_GE(s.authQueryId, 0);
    expectOracleQuery(s.queryId, OI::EvmLogRead::ChainId::arbitrum, txHash(1), 4);   // the Transfer query goes last
    qpipe.notifyRaw(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    ASSERT_TRUE(qpipe.reservationExists(r.reservationId));                     // the Transfer alone settles nothing
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).status, (int)QPIPE_RES_VERIFYING);
    EXPECT_EQ((int)qpipe.submit(BUYER, r.reservationId, 2, 4).returnCode, (int)QPIPE_ERR_WRONG_STATE);
    qpipe.notifyRaw(s.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, nonce));
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
    qpipe.notifyRaw(s.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, nonce));   // late duplicate
    EXPECT_EQ(qpipe.getInfo().totalTrades, 1ULL);
}

TEST(ContractQPipe, OracleFailureOnEitherHalfIsNeverCounted)
{
    for (int failAuth = 0; failAuth < 2; failAuth++)
    {
        ContractTestingQPipe qpipe;
        qpipe.setupTokens();
        qpipe.autoAuth = false;
        const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
        QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
        const Word nonce = qpipe.reservation(r.reservationId).authNonce;
        const OI::EvmLogRead::OracleReply good = transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6);
        QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1);
        if (failAuth)
        {
            qpipe.notifyRaw(s.authQueryId, ORACLE_QUERY_STATUS_TIMEOUT, codeOnlyReply(0));
            qpipe.notifyRaw(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, good);
        }
        else
        {
            qpipe.notifyRaw(s.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, nonce));
            qpipe.notifyRaw(s.queryId, ORACLE_QUERY_STATUS_UNRESOLVABLE, codeOnlyReply(0));
        }
        ASSERT_TRUE(qpipe.reservationExists(r.reservationId));
        EXPECT_EQ((int)qpipe.reservation(r.reservationId).buyerFailures, 0) << "failAuth " << failAuth;
        EXPECT_EQ((int)qpipe.reservation(r.reservationId).status, (int)QPIPE_RES_RESERVED);
        system.tick += 1800 + 3000;
        EXPECT_EQ((int)qpipe.expire(r.reservationId, KEEPER).returnCode, (int)QPIPE_ERR_NOT_EXPIRED);
        s = qpipe.submit(BUYER, r.reservationId, 1);
        qpipe.notifyRaw(s.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, nonce));
        qpipe.notifyRaw(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, good);
        EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
    }
}

TEST(ContractQPipe, LostHalfReopensTheReservation)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    qpipe.autoAuth = false;
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    const Word nonce = qpipe.reservation(r.reservationId).authNonce;
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1);
    qpipe.notifyRaw(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    oracleEngine.beginEpoch();                                                 // the authorization query is dropped
    EXPECT_EQ(oracleEngine.getOracleQueryStatus(s.authQueryId), ORACLE_QUERY_STATUS_UNKNOWN);
    system.tick += 99999;
    EXPECT_EQ((int)qpipe.expire(r.reservationId, KEEPER).returnCode, (int)QPIPE_INFO_REVERTED);
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).status, (int)QPIPE_RES_RESERVED);
    EXPECT_EQ((int)qpipe.reservation(r.reservationId).buyerFailures, 0);
    s = qpipe.submit(BUYER, r.reservationId, 1);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    qpipe.notifyRaw(s.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, authLog(USDT_ARB, BUYER_EVM, nonce));
    qpipe.notifyRaw(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
}

TEST(ContractQPipe, ProofRulesAndNonces)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r1 = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    QPIPE::Reserve_output r2 = qpipe.reserve(ATTACKER, ATTACKER_EVM, offerId, 50000000ULL);
    const Word n1 = qpipe.reservation(r1.reservationId).authNonce;
    const Word n2 = qpipe.reservation(r2.reservationId).authNonce;
    Word zero;
    zero.setAll(0);
    EXPECT_FALSE(sameWord(n1, n2));                                            // every reservation has its own nonce
    EXPECT_FALSE(sameWord(n1, zero));
    const sint64 buyer0 = qpipe.balance(BUYER);
    EXPECT_EQ((int)qpipe.submit(BUYER, r1.reservationId, 1, 0).returnCode, (int)QPIPE_ERR_INVALID_INPUT);   // Transfer can't be log 0
    EXPECT_EQ((int)qpipe.submit(BUYER, r1.reservationId, txHash(1), 1, ORACLE_FEE).returnCode, (int)QPIPE_ERR_FEE);   // two queries
    EXPECT_EQ(qpipe.balance(BUYER), buyer0 - 200);
}

// EURC (euro) and USDC (dollar) can't share an offer or buy request: each has one price.
// QU sent to the contract by mistake (a plain transfer, not a procedure call) goes straight back.
// The chain moves the QU before calling the hook, so the test credits the contract first.
TEST(ContractQPipe, PlainTransferToContractIsReturned)
{
    ContractTestingQPipe qpipe(true);
    const id sender = id::randomValue();
    const sint64 c0 = qpipe.contractBalance();
    const sint64 f0 = qpipe.getInfo().pendingFees;
    increaseEnergy(QPIPE_CONTRACT_ID, 5000000000LL);
    notifyContractOfIncomingTransfer(sender, QPIPE_CONTRACT_ID, 5000000000LL, QPI::TransferType::standardTransaction);
    EXPECT_EQ(qpipe.balance(sender), 5000000000LL);                          // all of it back
    EXPECT_EQ(qpipe.contractBalance(), c0);
    EXPECT_EQ(qpipe.getInfo().pendingFees, f0);
    // QU from another contract isn't bounced; it joins the fee pool instead of being stranded
    increaseEnergy(QPIPE_CONTRACT_ID, 1000);
    notifyContractOfIncomingTransfer(sender, QPIPE_CONTRACT_ID, 700, QPI::TransferType::qpiTransfer);
    notifyContractOfIncomingTransfer(sender, QPIPE_CONTRACT_ID, 300, QPI::TransferType::revenueDonation);
    EXPECT_EQ(qpipe.getInfo().pendingFees, f0 + 1000);
    notifyContractOfIncomingTransfer(sender, QPIPE_CONTRACT_ID, 50, QPI::TransferType::procedureTransaction);
    EXPECT_EQ(qpipe.getInfo().pendingFees, f0 + 1000);                       // handled by the procedures
}

TEST(ContractQPipe, OneOfferOneCurrency)
{
    ContractTestingQPipe qpipe(true);
    EXPECT_EQ((int)qpipe.createOffer(qpipe.offerInput(SELLER_EVM, 740000, (uint16)((1u << 2) | (1u << 7))), SELLER, 10000000000LL).returnCode, (int)QPIPE_ERR_TOKEN);
    const uint64 eurOffer = qpipe.offer(SELLER, SELLER_EVM, 10000000000ULL, 740000, (uint16)((1u << 6) | (1u << 7) | (1u << 8)));
    qpipe.offer(SELLER, SELLER_EVM, 10000000000ULL, 740000, (uint16)0x3f);
    QPIPE::CreateBuyRequest_input br;
    setMemory(br, 0);
    br.rail = QPIPE_RAIL_EVM_LOG; br.buyerAddr = BUYER_EVM; br.price = 740000; br.quWanted = 200000000ULL;
    br.minFill = 20000000ULL; br.maxFill = 200000000ULL; br.windowTicks = 1800; br.tokenMask = (uint16)((1u << 0) | (1u << 6));
    EXPECT_EQ((int)qpipe.createBuyRequest(br, BUYER, 2500000).returnCode, (int)QPIPE_ERR_TOKEN);
    br.tokenMask = (uint16)(1u << 6);
    EXPECT_EQ((int)qpipe.createBuyRequest(br, BUYER, 2500000).returnCode, (int)QPIPE_OK);
    // a EURC trade on Base settles exactly like a USDC one
    QPIPE::Reserve_output rs = qpipe.reserve(BUYER, BUYER_EVM, eurOffer, 10000000ULL, 7);
    ASSERT_EQ((int)rs.returnCode, (int)QPIPE_OK);
    const QPIPE::Reservation r = qpipe.reservation(rs.reservationId);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, rs.reservationId, 0xE0);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(wordFromAddress("0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42"), BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(qpipe.reservationExists(rs.reservationId));
}

// A candidate token must say which currency it is pegged to.
// Testnet tokens are free, so a testnet can never be listed, even though the oracle serves Sepolia.
TEST(ContractQPipe, TestnetTokensCanNeverBeListed)
{
    ContractTestingQPipe qpipe(true);
    QPIPE::RegisterTokenCandidate_input t;
    setMemory(t, 0);
    t.rail = QPIPE_RAIL_EVM_LOG; t.address = evmAddress(0x79); t.decimals = 6; t.currency = QPIPE_CURRENCY_USD;
    t.chainId = OI::EvmLogRead::ChainId::sepolia;
    EXPECT_TRUE(OI::EvmLogRead::isSupportedChain(t.chainId));
    const sint64 b0 = qpipe.balance(SELLER);
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_INVALID_INPUT);
    EXPECT_EQ(qpipe.balance(SELLER), b0 - 100);
    t.chainId = QPIPE_TESTNET_BASE_SEPOLIA;
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_INVALID_INPUT);
    t.chainId = OI::EvmLogRead::ChainId::base;
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_OK);
}

TEST(ContractQPipe, CandidateCurrencyMustBeKnown)
{
    ContractTestingQPipe qpipe(true);
    QPIPE::RegisterTokenCandidate_input t;
    setMemory(t, 0);
    t.rail = QPIPE_RAIL_EVM_LOG; t.address = evmAddress(0x78); t.chainId = OI::EvmLogRead::ChainId::base; t.decimals = 6;
    t.currency = QPIPE_CURRENCY_COUNT;
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_INVALID_INPUT);
    t.currency = QPIPE_CURRENCY_EUR;
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_OK);
    EXPECT_EQ((int)qpipe.getCandidates().candidates.get(0).token.currency, (int)QPIPE_CURRENCY_EUR);
}

// ============================================================== market price: floating prices and price guards

static QPIPE::CreateOffer_input mktOffer(uint8 mode, uint64 price, sint64 margin, uint64 lo, uint64 hi, uint16 mask = (uint16)(1u << 2), uint8 addrTag = 0x40)
{
    QPIPE::CreateOffer_input co = ContractTestingQPipe::offerInput(evmAddress(addrTag), 1, mask);
    co.priceMode = mode; co.price = price; co.marginBps = margin; co.guardLow = lo; co.guardHigh = hi;
    return co;
}

// The subscription is paid by the caller (or the fee pool when the caller sends nothing), runs once per
// epoch, and can be renewed after the node drops it at the epoch change.
TEST(ContractQPipe, PriceFeedSubscriptionPaysOncePerEpoch)
{
    ContractTestingQPipe qpipe(true);
    increaseEnergy(KEEPER, 1000000);
    OI::Price::OracleQuery q;
    setMemory(q, 0);
    const sint64 fee = OI::Price::getSubscriptionFee(q, QPIPE_PRICE_FEED_PERIOD_MS);
    const sint64 b0 = qpipe.balance(KEEPER);
    EXPECT_EQ((int)qpipe.subscribePriceFeed(KEEPER, fee - 1).returnCode, (int)QPIPE_ERR_FEE);
    EXPECT_EQ(qpipe.balance(KEEPER), b0);
    QPIPE::SubscribePriceFeed_output s = qpipe.subscribePriceFeed(KEEPER, fee + 500);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    EXPECT_GE(s.subscriptionId, 0);
    EXPECT_NE(oracleEngine.getOracleSubscription((sint32)s.subscriptionId), nullptr);
    EXPECT_EQ(qpipe.balance(KEEPER), b0 - fee);
    EXPECT_EQ((int)qpipe.subscribePriceFeed(KEEPER, fee).returnCode, (int)QPIPE_ERR_WRONG_STATE);
    EXPECT_EQ(qpipe.balance(KEEPER), b0 - fee - 100);
    // epoch rollover, in the order the node performs it
    qpipe.endEpoch();
    oracleEngine.beginEpoch();
    qpipe.beginEpoch();
    EXPECT_EQ(qpipe.getMarketPrice().subscriptionId, -1);
    // no QU attached: paid from the fee pool
    qpipe.state()->pendingFees = fee + 100;
    increaseEnergy(QPIPE_CONTRACT_ID, fee + 100);
    ASSERT_EQ((int)qpipe.subscribePriceFeed(KEEPER, 0).returnCode, (int)QPIPE_OK);
    EXPECT_EQ(qpipe.state()->pendingFees, 100);
}

// The query is exactly QUBIC/USDT from MEXC: a probe subscription built with core's own character ids
// lands on the same subscription, which only happens if the queries match.
TEST(ContractQPipe, PriceFeedSubscribesToQubicUsdt)
{
    ContractTestingQPipe qpipe(true);
    increaseEnergy(KEEPER, 1000000);
    QPIPE::SubscribePriceFeed_output s = qpipe.subscribePriceFeed(KEEPER, 10000);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    OI::Price::OracleQuery expected;
    setMemory(expected, 0);
    expected.oracle = OI::Price::getMexcOracleId();
    expected.timestamp = QPI::DateAndTime::now();
    {
        using namespace QPI::Ch;
        expected.currency1 = id(Q, U, B, I, C);
        expected.currency2 = id(U, S, D, T, null);
    }
    EXPECT_TRUE(expected.currency1 == id(QPIPE_ID_QUBIC, 0, 0, 0));
    EXPECT_TRUE(expected.currency2 == id(QPIPE_ID_USDT, 0, 0, 0));
    const sint32 probe = oracleEngine.startContractSubscription(QX_CONTRACT_INDEX, OI::Price::oracleInterfaceIndex, &expected, sizeof(expected),
        QPIPE_PRICE_FEED_PERIOD_MS, 1, offsetof(OI::Price::OracleQuery, timestamp));
    EXPECT_EQ((sint64)probe, s.subscriptionId);
}

// QUBIC = USDT * numerator / denominator becomes micro-USDT per 1M QU; bad, failed or foreign replies are ignored.
TEST(ContractQPipe, PriceFeedConvertsRepliesAndIgnoresBadOnes)
{
    ContractTestingQPipe qpipe(true);
    increaseEnergy(KEEPER, 1000000);
    ASSERT_EQ((int)qpipe.subscribePriceFeed(KEEPER, 10000).returnCode, (int)QPIPE_OK);
    qpipe.priceReply(3936, 10000000000LL);
    EXPECT_EQ(qpipe.getMarketPrice().price, 393600ULL);
    EXPECT_TRUE(qpipe.getMarketPrice().fresh);
    qpipe.priceReply(0, 5);
    qpipe.priceReply(1, 1);
    qpipe.priceReply(1, 100000000000000000LL);
    qpipe.priceReply(5000, 10000000000LL, ORACLE_QUERY_STATUS_TIMEOUT);
    qpipe.priceReply(5000, 10000000000LL, ORACLE_QUERY_STATUS_SUCCESS, 999);
    EXPECT_EQ(qpipe.getMarketPrice().price, 393600ULL);
    system.tick += (uint32)qpipe.state()->params.maxPriceAgeTicks + 1;
    EXPECT_FALSE(qpipe.getMarketPrice().fresh);
}

// A floating offer sells at market * (1 + margin), recalculated at each reservation, never below its floor;
// without a fresh price it can't be taken at all.
TEST(ContractQPipe, FloatingOfferFollowsTheMarketAboveItsFloor)
{
    ContractTestingQPipe qpipe(true);
    QPIPE::CreateOffer_output o = qpipe.createOffer(mktOffer(QPIPE_PRICE_FLOATING, 0, 500, 0, 0), SELLER, 10000000000LL);
    ASSERT_EQ((int)o.returnCode, (int)QPIPE_OK);
    EXPECT_EQ((int)qpipe.reserve(BUYER, evmAddress(0x81), o.offerId, 1000000000ULL, 2).returnCode, (int)QPIPE_ERR_PRICE_STALE);
    qpipe.setMarket(400000);
    QPIPE::Reserve_output r1 = qpipe.reserve(BUYER, evmAddress(0x81), o.offerId, 1000000000ULL, 2);
    ASSERT_EQ((int)r1.returnCode, (int)QPIPE_OK);
    EXPECT_EQ(r1.price, 420000ULL);
    EXPECT_EQ(r1.requiredMicro, 1000ULL * 420000ULL + 1 + r1.reservationId % QPIPE_TAG_MODULUS);
    QPIPE::CreateOffer_output f = qpipe.createOffer(mktOffer(QPIPE_PRICE_FLOATING, 900000, -1000, 0, 0, (uint16)(1u << 2), 0x70), SELLER2, 10000000000LL);
    ASSERT_EQ((int)f.returnCode, (int)QPIPE_OK);
    EXPECT_EQ(qpipe.reserve(ATTACKER, evmAddress(0x82), f.offerId, 1000000000ULL, 2).price, 900000ULL);   // 360,000 is below the floor
}

// An offer guarded by guardHigh is a stop-loss: it can only be taken once the market falls to that level.
TEST(ContractQPipe, PriceGuardWorksAsStopLoss)
{
    ContractTestingQPipe qpipe(true);
    qpipe.setMarket(400000);
    QPIPE::CreateOffer_output o = qpipe.createOffer(mktOffer(QPIPE_PRICE_FIXED, 300000, 0, 0, 350000), SELLER, 10000000000LL);
    ASSERT_EQ((int)o.returnCode, (int)QPIPE_OK);
    const sint64 b0 = qpipe.balance(BUYER);
    EXPECT_EQ((int)qpipe.reserve(BUYER, evmAddress(0x81), o.offerId, 1000000000ULL, 2).returnCode, (int)QPIPE_ERR_PRICE_GUARD);
    EXPECT_EQ(qpipe.balance(BUYER), b0 - 100);
    qpipe.setMarket(340000);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, evmAddress(0x81), o.offerId, 1000000000ULL, 2);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    EXPECT_EQ(r.price, 300000ULL);
}

// A floating buy request pays market * (1 + margin), never above its ceiling.
TEST(ContractQPipe, FloatingBuyRequestStaysUnderItsCeiling)
{
    ContractTestingQPipe qpipe(true);
    qpipe.setMarket(400000);
    QPIPE::CreateBuyRequest_input br;
    setMemory(br, 0);
    br.rail = QPIPE_RAIL_EVM_LOG; br.buyerAddr = BUYER_EVM; br.priceMode = QPIPE_PRICE_FLOATING; br.marginBps = 200; br.price = 500000;
    br.quWanted = 10000000000ULL; br.minFill = 1000000; br.maxFill = 10000000000ULL; br.windowTicks = 1800; br.tokenMask = (uint16)(1u << 2);
    QPIPE::CreateBuyRequest_output rq = qpipe.createBuyRequest(br, BUYER, 100000000);
    ASSERT_EQ((int)rq.returnCode, (int)QPIPE_OK);
    QPIPE::FillBuyRequest_input fi;
    setMemory(fi, 0);
    fi.requestId = rq.requestId; fi.sellerAddr = evmAddress(0x93); fi.quAmount = 1000000000ULL; fi.tokenIndex = 2;
    QPIPE::FillBuyRequest_output f1 = qpipe.fillBuyRequest(fi, SELLER, 1100000000LL);
    ASSERT_EQ((int)f1.returnCode, (int)QPIPE_OK);
    EXPECT_EQ(f1.price, 408000ULL);
    qpipe.setMarket(600000);
    fi.sellerAddr = evmAddress(0x94);
    QPIPE::FillBuyRequest_output f2 = qpipe.fillBuyRequest(fi, SELLER2, 1100000000LL);
    ASSERT_EQ((int)f2.returnCode, (int)QPIPE_OK);
    EXPECT_EQ(f2.price, 500000ULL);
}

// Pricing settings are checked at creation; market features need USD tokens because the feed is QUBIC/USDT.
TEST(ContractQPipe, MarketPricingSettingsAreValidated)
{
    ContractTestingQPipe qpipe(true);
    EXPECT_EQ((int)qpipe.createOffer(mktOffer(QPIPE_PRICE_FLOATING, 0, 0, 0, 0, (uint16)(1u << 7)), SELLER, 10000000000LL).returnCode, (int)QPIPE_ERR_TOKEN);
    EXPECT_EQ((int)qpipe.createOffer(mktOffer(QPIPE_PRICE_FIXED, 400000, 0, 0, 500000, (uint16)(1u << 7)), SELLER, 10000000000LL).returnCode, (int)QPIPE_ERR_TOKEN);
    EXPECT_EQ((int)qpipe.createOffer(mktOffer(QPIPE_PRICE_FLOATING, 0, QPIPE_MAX_MARGIN_BPS + 1, 0, 0), SELLER, 10000000000LL).returnCode, (int)QPIPE_ERR_INVALID_INPUT);
    EXPECT_EQ((int)qpipe.createOffer(mktOffer(QPIPE_PRICE_FIXED, 400000, 5, 0, 0), SELLER, 10000000000LL).returnCode, (int)QPIPE_ERR_INVALID_INPUT);
    EXPECT_EQ((int)qpipe.createOffer(mktOffer(QPIPE_PRICE_FIXED, 400000, 0, 500000, 400000), SELLER, 10000000000LL).returnCode, (int)QPIPE_ERR_INVALID_INPUT);
    EXPECT_EQ((int)qpipe.createOffer(mktOffer(QPIPE_PRICE_FIXED, 400000, 0, 0, 0, (uint16)(1u << 7)), SELLER, 10000000000LL).returnCode, (int)QPIPE_OK);
}

TEST(ContractQPipe, LaunchWhitelistIsFixedAndCorrect)
{
    ContractTestingQPipe qpipe(true);
    QPIPE::GetTokens_output t = qpipe.getTokens();
    ASSERT_EQ(t.tokenCount, 9ULL);                                             // native USDC and EURC: proofs need EIP-3009
    const uint8 USD = QPIPE_CURRENCY_USD, EUR = QPIPE_CURRENCY_EUR;
    struct Expected { int index; const char* address; uint64 chainId; uint8 decimals; uint8 currency; } expected[] = {
        { 0, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", 1, 6, USD },       // USDC Ethereum
        { 1, "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", 42161, 6, USD },   // USDC Arbitrum
        { 2, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 8453, 6, USD },    // USDC Base
        { 3, "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", 137, 6, USD },     // USDC Polygon
        { 4, "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", 10, 6, USD },      // USDC Optimism
        { 5, "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E", 43114, 6, USD },   // USDC Avalanche
        { 6, "0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c", 1, 6, EUR },       // EURC Ethereum
        { 7, "0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42", 8453, 6, EUR },    // EURC Base
        { 8, "0xC891EB4cbdEFf6e073e859e987815Ed1505c2ACD", 43114, 6, EUR },   // EURC Avalanche
    };
    for (const Expected& e : expected)
    {
        const QPIPE::Token tok = t.tokens.get(e.index);
        EXPECT_TRUE(sameWord(tok.address, wordFromAddress(e.address))) << "token " << e.index;
        EXPECT_EQ(tok.chainId, e.chainId) << "token " << e.index;
        EXPECT_EQ((int)tok.decimals, (int)e.decimals) << "token " << e.index;
        EXPECT_EQ((int)tok.enabled, 1);
        EXPECT_EQ((int)tok.rail, (int)QPIPE_RAIL_EVM_LOG);
        EXPECT_EQ((int)tok.currency, (int)e.currency) << "token " << e.index;
        EXPECT_TRUE(OI::EvmLogRead::isSupportedChain(tok.chainId));
    }
    EXPECT_TRUE(sameWord(t.tokens.get(2).address, wordFromAddress("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913")));   // proven on mainnet
    EXPECT_EQ(qpipe.getInfo().proposalFee, QPIPE_DEFAULT_PROPOSAL_FEE);
}

TEST(ContractQPipe, OnlyShareholdersCanProposeAndBadProposalsRefund)
{
    ContractTestingQPipe qpipe;
    qpipe.giveShares();
    sint64 before = qpipe.balance(ATTACKER);
    EXPECT_EQ(qpipe.propose(ATTACKER, QPIPE_GOV_TAKER_FEE_BPS, 50), (uint16)INVALID_PROPOSAL_INDEX);   // holds no share
    EXPECT_EQ(qpipe.balance(ATTACKER), before);
    before = qpipe.balance(SH_A);
    EXPECT_EQ(qpipe.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 50, QPIPE_DEFAULT_PROPOSAL_FEE - 1), (uint16)INVALID_PROPOSAL_INDEX);   // fee too low
    EXPECT_EQ(qpipe.propose(SH_A, QPIPE_GOV_VARIABLE_COUNT, 1), (uint16)INVALID_PROPOSAL_INDEX);       // unknown variable
    EXPECT_EQ(qpipe.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, -1), (uint16)INVALID_PROPOSAL_INDEX);       // negative value
    EXPECT_EQ(qpipe.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 50, QPIPE_DEFAULT_PROPOSAL_FEE, ProposalTypes::TransferYesNo), (uint16)INVALID_PROPOSAL_INDEX);   // only variable proposals
    EXPECT_EQ(qpipe.balance(SH_A), before);
    const sint64 contract0 = qpipe.contractBalance();
    const uint16 idx = qpipe.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 50, QPIPE_DEFAULT_PROPOSAL_FEE + 5);
    EXPECT_NE(idx, (uint16)INVALID_PROPOSAL_INDEX);
    EXPECT_EQ(before - qpipe.balance(SH_A), QPIPE_DEFAULT_PROPOSAL_FEE);        // fee burned, excess back
    EXPECT_EQ(qpipe.contractBalance(), contract0);
}

TEST(ContractQPipe, AcceptedProposalAppliesAtEpochEndOnly)
{
    ContractTestingQPipe qpipe;
    qpipe.giveShares();
    const uint16 idx = qpipe.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 50);
    qpipe.voteYes(idx, { SH_A, SH_B });                                        // 500 of 676 yes
    EXPECT_EQ(qpipe.getInfo().params.takerFeeBps, 30ULL);                      // nothing changes mid-epoch
    qpipe.endEpoch();
    EXPECT_EQ(qpipe.getInfo().params.takerFeeBps, 50ULL);
}

TEST(ContractQPipe, NoQuorumOrMajorityNoMeansNoChange)
{
    {   // 300 of 676 cast: below quorum
        ContractTestingQPipe qpipe;
        qpipe.giveShares();
        const uint16 idx = qpipe.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 50);
        qpipe.voteYes(idx, { SH_A });
        qpipe.endEpoch();
        EXPECT_EQ(qpipe.getInfo().params.takerFeeBps, 30ULL);
    }
    {   // everyone votes, "no" wins 376 to 300
        ContractTestingQPipe qpipe;
        qpipe.giveShares();
        const uint16 idx = qpipe.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 50);
        EXPECT_TRUE(qpipe.vote(SH_A, idx, 1));
        EXPECT_TRUE(qpipe.vote(SH_B, idx, 0));
        EXPECT_TRUE(qpipe.vote(SH_C, idx, 0));
        qpipe.endEpoch();
        EXPECT_EQ(qpipe.getInfo().params.takerFeeBps, 30ULL);
    }
    {   // a proposal from a past epoch can't be voted on or applied later
        ContractTestingQPipe qpipe;
        qpipe.giveShares();
        const uint16 idx = qpipe.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 50);
        qpipe.endEpoch();
        EXPECT_FALSE(qpipe.vote(SH_A, idx, 1));
        EXPECT_FALSE(qpipe.vote(SH_B, idx, 1));
        qpipe.endEpoch();
        EXPECT_EQ(qpipe.getInfo().params.takerFeeBps, 30ULL);
    }
}

TEST(ContractQPipe, SharesBoughtAfterProposalCannotVote)
{
    ContractTestingQPipe qpipe;
    qpipe.giveShares(100, 100, 476);
    const uint16 idx = qpipe.propose(SH_A, QPIPE_GOV_TAKER_FEE_BPS, 100);
    ASSERT_EQ(qpipe.transferQpipeShares(SH_C, LATECOMER, 476), 476LL);         // whale buys C's shares after the proposal
    EXPECT_FALSE(qpipe.vote(LATECOMER, idx, 1));                               // rights were fixed when the proposal was set
    EXPECT_TRUE(qpipe.vote(SH_C, idx, 0));                                     // the seller keeps this vote
    qpipe.voteYes(idx, { SH_A, SH_B });
    qpipe.endEpoch();
    EXPECT_EQ(qpipe.getInfo().params.takerFeeBps, 30ULL);                      // 200 yes vs 476 no
}

// The candidate fee starts at 1B QU (burned) and shareholders can move it within fixed bounds.
TEST(ContractQPipe, CandidateFeeIsVotedWithinBounds)
{
    ContractTestingQPipe qpipe(true);
    qpipe.giveShares();
    EXPECT_EQ(qpipe.getInfo().params.candidateFee, QPIPE_DEFAULT_CANDIDATE_FEE);
    QPIPE::RegisterTokenCandidate_input t;
    setMemory(t, 0);
    t.rail = QPIPE_RAIL_EVM_LOG; t.address = evmAddress(0x7a); t.chainId = OI::EvmLogRead::ChainId::base; t.decimals = 6; t.currency = QPIPE_CURRENCY_USD;
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE - 1).returnCode, (int)QPIPE_ERR_FEE);
    const uint16 idx = qpipe.propose(SH_A, QPIPE_GOV_CANDIDATE_FEE, 5000000000LL);
    ASSERT_NE(idx, (uint16)INVALID_PROPOSAL_INDEX);
    qpipe.voteYes(idx, { SH_A, SH_B, SH_C });
    qpipe.endEpoch();
    EXPECT_EQ(qpipe.getInfo().params.candidateFee, 5000000000ULL);
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_FEE);
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, 5000000000LL).returnCode, (int)QPIPE_OK);
}

TEST(ContractQPipe, AcceptedButOutOfBoundsChangesNothing)
{
    struct Case { uint64 variable; sint64 value; } cases[] = {
        { QPIPE_GOV_TAKER_FEE_BPS, 101 },                     // above the 1% hard cap
        { QPIPE_GOV_BOND_BPS, 1001 },
        { QPIPE_GOV_BURN_PERCENT, 101 },
        { QPIPE_GOV_KEEPER_PERCENT, 51 },
        { QPIPE_GOV_MAX_TRADE_QU, 999999 },                   // below the minimum fill
        { QPIPE_GOV_MAX_TRADE_QU, 1000000000001LL },          // above the ceiling
        { QPIPE_GOV_MAX_OFFER_QU, 1000 },                     // below maxTradeQu
        { QPIPE_GOV_GRACE_TICKS, 59 },
        { QPIPE_GOV_MAX_BUYER_FAILURES, 0 },
        { QPIPE_GOV_MIN_WINDOW_TICKS, 7201 },                 // above maxWindowTicks
        { QPIPE_GOV_MAX_WINDOW_TICKS, 599 },                  // below minWindowTicks
        { QPIPE_GOV_MIN_BOND, 1000001 },
        { QPIPE_GOV_PROPOSAL_FEE, QPIPE_MAX_PROPOSAL_FEE + 1 },
        { QPIPE_GOV_ENABLE_TOKEN, 99 },                       // no such token
        { QPIPE_GOV_ACTIVATE_CANDIDATE, 12345 },              // no such candidate
        { QPIPE_GOV_CANDIDATE_FEE, (sint64)QPIPE_MIN_CANDIDATE_FEE - 1 },
        { QPIPE_GOV_CANDIDATE_FEE, (sint64)QPIPE_MAX_CANDIDATE_FEE + 1 },
        { QPIPE_GOV_MAX_PRICE_AGE_TICKS, (sint64)QPIPE_MIN_PRICE_AGE_TICKS - 1 },
        { QPIPE_GOV_MAX_PRICE_AGE_TICKS, (sint64)QPIPE_MAX_PRICE_AGE_TICKS + 1 },
        { QPIPE_GOV_PRICE_SOURCE, (sint64)QPIPE_PRICE_SOURCE_COUNT },
    };
    for (const Case& c : cases)
    {
        ContractTestingQPipe qpipe;
        qpipe.giveShares();
        qpipe.setupTokens();
        const QPIPE::Params paramsBefore = qpipe.state()->params;
        const sint64 feeBefore = qpipe.state()->proposalFee;
        const QPIPE::GetTokens_output tokensBefore = qpipe.getTokens();
        const uint16 idx = qpipe.propose(SH_A, c.variable, c.value);
        ASSERT_NE(idx, (uint16)INVALID_PROPOSAL_INDEX);
        qpipe.voteYes(idx, { SH_A, SH_B, SH_C });
        qpipe.endEpoch();
        EXPECT_TRUE(memcmp(&paramsBefore, &qpipe.state()->params, sizeof(paramsBefore)) == 0) << "variable " << c.variable;
        EXPECT_EQ(qpipe.state()->proposalFee, feeBefore);
        const QPIPE::GetTokens_output tokensAfter = qpipe.getTokens();
        EXPECT_TRUE(memcmp(&tokensBefore, &tokensAfter, sizeof(tokensBefore)) == 0) << "variable " << c.variable;
    }
}

TEST(ContractQPipe, OutOfRangeTokenIndexNeverWrapsOntoARealToken)
{
    // Qubic arrays mask indices (18 & 15 == 2): without the bound check this would disable USDC on Base
    ContractTestingQPipe qpipe(true);
    qpipe.giveShares();
    for (sint64 bad : { 16LL, 18LL, 1000002LL })
    {
        const uint16 idx = qpipe.propose(SH_A, QPIPE_GOV_DISABLE_TOKEN, bad);
        qpipe.voteYes(idx, { SH_A, SH_B });
        qpipe.endEpoch();
        const QPIPE::GetTokens_output t = qpipe.getTokens();
        for (int i = 0; i < 6; i++)
            EXPECT_EQ((int)t.tokens.get(i).enabled, 1) << "value " << bad << " token " << i;
    }
}

TEST(ContractQPipe, EveryParamCanBeChangedWithinBounds)
{
    struct Case { uint64 variable; sint64 value; } cases[] = {
        { QPIPE_GOV_TAKER_FEE_BPS, 100 }, { QPIPE_GOV_BOND_BPS, 1000 }, { QPIPE_GOV_MIN_BOND, 0 }, { QPIPE_GOV_BURN_PERCENT, 100 },
        { QPIPE_GOV_KEEPER_PERCENT, 50 }, { QPIPE_GOV_MAX_TRADE_QU, 1000000 }, { QPIPE_GOV_MAX_OFFER_QU, 10000000000000LL },
        { QPIPE_GOV_GRACE_TICKS, 86400 }, { QPIPE_GOV_MAX_BUYER_FAILURES, 20 }, { QPIPE_GOV_MIN_WINDOW_TICKS, 60 },
        { QPIPE_GOV_MAX_WINDOW_TICKS, 86400 }, { QPIPE_GOV_PROPOSAL_FEE, 0 } };
    for (const Case& c : cases)
    {
        ContractTestingQPipe qpipe;
        qpipe.giveShares();
        const uint16 idx = qpipe.propose(SH_A, c.variable, c.value);
        qpipe.voteYes(idx, { SH_A, SH_B });
        qpipe.endEpoch();
        const QPIPE::Params& p = qpipe.state()->params;
        uint64 got = 0;
        switch (c.variable)
        {
        case QPIPE_GOV_TAKER_FEE_BPS: got = p.takerFeeBps; break;
        case QPIPE_GOV_BOND_BPS: got = p.bondBps; break;
        case QPIPE_GOV_MIN_BOND: got = p.minBond; break;
        case QPIPE_GOV_BURN_PERCENT: got = p.burnPercent; break;
        case QPIPE_GOV_KEEPER_PERCENT: got = p.keeperPercent; break;
        case QPIPE_GOV_MAX_TRADE_QU: got = p.maxTradeQu; break;
        case QPIPE_GOV_MAX_OFFER_QU: got = p.maxOfferQu; break;
        case QPIPE_GOV_GRACE_TICKS: got = p.graceTicks; break;
        case QPIPE_GOV_MAX_BUYER_FAILURES: got = p.maxBuyerFailures; break;
        case QPIPE_GOV_MIN_WINDOW_TICKS: got = p.minWindowTicks; break;
        case QPIPE_GOV_MAX_WINDOW_TICKS: got = p.maxWindowTicks; break;
        default: got = (uint64)qpipe.state()->proposalFee; break;
        }
        EXPECT_EQ(got, (uint64)c.value) << "variable " << c.variable;
    }
}

TEST(ContractQPipe, TokenCandidateRegistrationIsValidatedAndImmutable)
{
    ContractTestingQPipe qpipe(true);
    QPIPE::RegisterTokenCandidate_input t;
    setMemory(t, 0);
    t.rail = QPIPE_RAIL_EVM_LOG; t.address = evmAddress(0x77); t.chainId = OI::EvmLogRead::ChainId::base; t.decimals = 6;
    const sint64 seller0 = qpipe.balance(SELLER);
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE - 1).returnCode, (int)QPIPE_ERR_FEE);
    t.chainId = 999;
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_INVALID_INPUT);   // chain the oracle doesn't serve
    t.chainId = OI::EvmLogRead::ChainId::base; t.decimals = 5;
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_INVALID_INPUT);
    t.decimals = 6; t.address.set(0, 1);
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_INVALID_INPUT);   // not right-aligned
    QPIPE::RegisterTokenCandidate_input dup;
    setMemory(dup, 0);
    dup.rail = QPIPE_RAIL_EVM_LOG; dup.address = wordFromAddress("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"); dup.chainId = OI::EvmLogRead::ChainId::base; dup.decimals = 6;
    EXPECT_EQ((int)qpipe.registerCandidate(dup, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_TOKEN);         // already whitelisted
    EXPECT_EQ(qpipe.balance(SELLER), seller0 - 500);                                                                    // five refusals, 100 QU each

    t.address = evmAddress(0x77);
    const sint64 contract0 = qpipe.contractBalance();
    QPIPE::RegisterTokenCandidate_output r = qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE + 7);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    EXPECT_EQ(r.candidateId, 1ULL);
    EXPECT_EQ(seller0 - qpipe.balance(SELLER), QPIPE_DEFAULT_CANDIDATE_FEE + 500);    // fee burned, excess back (plus the refusals above)
    EXPECT_EQ(qpipe.contractBalance(), contract0);
    EXPECT_EQ((int)qpipe.registerCandidate(t, ATTACKER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_TOKEN);   // can't queue twice
    QPIPE::GetTokenCandidates_output c = qpipe.getCandidates();
    EXPECT_EQ(c.candidates.get(0).candidateId, 1ULL);
    EXPECT_EQ((int)c.candidates.get(0).token.enabled, 0);                      // trades nothing until voted in
    EXPECT_EQ(c.candidates.get(0).registrant, SELLER);
    EXPECT_EQ(qpipe.getTokens().tokenCount, 9ULL);
}

TEST(ContractQPipe, CandidateActivatedOnlyByVoteThenTradable)
{
    ContractTestingQPipe qpipe(true);
    qpipe.giveShares();
    QPIPE::RegisterTokenCandidate_input t;
    setMemory(t, 0);
    t.rail = QPIPE_RAIL_EVM_LOG; t.address = evmAddress(0x77); t.chainId = OI::EvmLogRead::ChainId::base; t.decimals = 6;
    QPIPE::RegisterTokenCandidate_output r = qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    const uint16 idx = qpipe.propose(SH_A, QPIPE_GOV_ACTIVATE_CANDIDATE, (sint64)r.candidateId);
    qpipe.voteYes(idx, { SH_A, SH_B });
    qpipe.endEpoch();
    QPIPE::GetTokens_output tk = qpipe.getTokens();
    ASSERT_EQ(tk.tokenCount, 10ULL);
    EXPECT_TRUE(sameWord(tk.tokens.get(9).address, evmAddress(0x77)));
    EXPECT_EQ((int)tk.tokens.get(9).enabled, 1);
    EXPECT_EQ((int)qpipe.getCandidates().candidates.get(0).used, 0);           // slot freed

    // the new token works in an offer
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL, 740000, (uint16)(1u << 9));
    QPIPE::Reserve_output rs = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL, 9);
    EXPECT_EQ((int)rs.returnCode, (int)QPIPE_OK);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, rs.reservationId, 77);
    expectOracleQuery(s.queryId, OI::EvmLogRead::ChainId::base, txHash(77), 1);

    // the same candidate id can't be activated a second time
    const uint16 idx2 = qpipe.propose(SH_A, QPIPE_GOV_ACTIVATE_CANDIDATE, (sint64)r.candidateId);
    qpipe.voteYes(idx2, { SH_A, SH_B });
    qpipe.endEpoch();
    EXPECT_EQ(qpipe.getTokens().tokenCount, 10ULL);
}

TEST(ContractQPipe, ExpiredCandidateCannotBeActivatedAndSlotsRecycle)
{
    ContractTestingQPipe qpipe(true);
    qpipe.giveShares();
    QPIPE::RegisterTokenCandidate_input t;
    setMemory(t, 0);
    t.rail = QPIPE_RAIL_EVM_LOG; t.chainId = OI::EvmLogRead::ChainId::base; t.decimals = 6;
    uint64 firstId = 0;
    for (int i = 0; i < (int)QPIPE_MAX_CANDIDATES; i++)
    {
        t.address = evmAddress((uint8)(0x80 + i));
        QPIPE::RegisterTokenCandidate_output r = qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE);
        ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
        if (i == 0)
            firstId = r.candidateId;
    }
    t.address = evmAddress(0xC0);
    const sint64 seller0 = qpipe.balance(SELLER);
    EXPECT_EQ((int)qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_CAPACITY);
    EXPECT_EQ(qpipe.balance(SELLER), seller0 - 100);
    for (uint64 e = 0; e <= QPIPE_CANDIDATE_KEEP_EPOCHS; e++)
        qpipe.endEpoch();                                                      // candidates age out
    const uint16 idx = qpipe.propose(SH_A, QPIPE_GOV_ACTIVATE_CANDIDATE, (sint64)firstId);
    qpipe.voteYes(idx, { SH_A, SH_B });
    qpipe.endEpoch();
    EXPECT_EQ(qpipe.getTokens().tokenCount, 9ULL);                             // stale candidate refused
    QPIPE::RegisterTokenCandidate_output r = qpipe.registerCandidate(t, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE);
    EXPECT_EQ((int)r.returnCode, (int)QPIPE_OK);                               // its slot is reusable
    EXPECT_GT(r.candidateId, firstId + QPIPE_MAX_CANDIDATES - 1);              // ids are never reused
}

TEST(ContractQPipe, DisableAndEnableTokenByVote)
{
    ContractTestingQPipe qpipe(true);
    qpipe.giveShares();
    uint16 idx = qpipe.propose(SH_A, QPIPE_GOV_DISABLE_TOKEN, 2);             // USDC Base
    qpipe.voteYes(idx, { SH_A, SH_B });
    qpipe.endEpoch();
    EXPECT_EQ((int)qpipe.getTokens().tokens.get(2).enabled, 0);
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL, 740000, 4);
    EXPECT_EQ((int)qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL, 2).returnCode, (int)QPIPE_ERR_TOKEN);
    idx = qpipe.propose(SH_B, QPIPE_GOV_ENABLE_TOKEN, 2);
    qpipe.voteYes(idx, { SH_A, SH_B });
    qpipe.endEpoch();
    EXPECT_EQ((int)qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL, 2).returnCode, (int)QPIPE_OK);
}

TEST(ContractQPipe, ConflictingProposalsInOneEpochKeepParamsConsistent)
{
    ContractTestingQPipe qpipe;
    qpipe.giveShares();
    // raise maxTrade while another proposal lowers maxOffer below it: the later one must not break the cross-rule
    const uint16 a = qpipe.propose(SH_A, QPIPE_GOV_MAX_TRADE_QU, 900000000000LL);
    const uint16 b = qpipe.propose(SH_B, QPIPE_GOV_MAX_OFFER_QU, 200000000000LL);
    qpipe.voteYes(a, { SH_A, SH_B });
    qpipe.voteYes(b, { SH_A, SH_B });
    qpipe.endEpoch();
    const QPIPE::Params& p = qpipe.state()->params;
    EXPECT_GE(p.maxOfferQu, p.maxTradeQu);
    EXPECT_GE(p.maxTradeQu, QPIPE_MIN_FILL_QU);
    EXPECT_LE(p.minWindowTicks, p.maxWindowTicks);
}

// ------------------------------------------------------------------ QSwap pipe (against the real QSwap)

TEST(ContractQPipe, PipeBuysTheAssetOnQswapInTheSameStep)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 name = assetNameFromString("PIPED");
    qpipe.openPool(name, 500000000000LL, 1000000000000LL);              // 2 units per QU
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    const sint64 fee = 50000000LL * 30 / 10000;
    const sint64 transferFee = (sint64)qpipe.qswapFees().transferFee;
    const sint64 expected = qpipe.quoteSwap(name, 50000000LL - fee - transferFee - QSWAP_ADDITIONAL_FEE);
    ASSERT_GT(expected, 0);

    QPIPE::Reserve_output r = qpipe.reservePipe(BUYER, BUYER_EVM, offerId, 50000000ULL, name, expected - expected / 100);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    const sint64 buyer0 = qpipe.balance(BUYER);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));

    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
    EXPECT_EQ(qpipe.assetHeld(name, BUYER), expected);                      // the asset, owned and possessed by the buyer
    EXPECT_EQ(qpipe.assetHeld(name, QPIPE_CONTRACT_ID), 0);                 // QPipe keeps none
    EXPECT_EQ(qpipe.balance(BUYER) - buyer0, 500000);                       // only the bond back, no QU
    EXPECT_EQ(qpipe.getInfo().pendingFees, fee);
    EXPECT_EQ(qpipe.contractBalance(), 450000000LL + fee);
    EXPECT_EQ(qpipe.state()->totalPiped, 1);
}

TEST(ContractQPipe, PipeDeliversQuWhenTheSwapCannotMeetTheMinimum)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 name = assetNameFromString("PIPED");
    qpipe.openPool(name, 500000000000LL, 1000000000000LL);
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    const sint64 fee = 50000000LL * 30 / 10000;
    const sint64 transferFee = (sint64)qpipe.qswapFees().transferFee;
    const sint64 expected = qpipe.quoteSwap(name, 50000000LL - fee - transferFee - QSWAP_ADDITIONAL_FEE);

    // a minimum QSwap can't meet now is refused before the buyer pays
    const sint64 before = qpipe.balance(BUYER);
    EXPECT_EQ((int)qpipe.reservePipe(BUYER, BUYER_EVM, offerId, 50000000ULL, name, expected + 1).returnCode, (int)QPIPE_ERR_SWAP);
    EXPECT_EQ(qpipe.balance(BUYER), before - 100);                          // bond returned, less the action fee

    // exactly the quote is accepted; then someone else buys on QSwap and the price moves past it before settlement
    QPIPE::Reserve_output r = qpipe.reservePipe(BUYER, BUYER_EVM, offerId, 50000000ULL, name, expected);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    qpipe.swapOnQswap(ASSET_ISSUER, name, 5000000000LL);
    EXPECT_LT(qpipe.quoteSwap(name, 50000000LL - fee - transferFee - QSWAP_ADDITIONAL_FEE), expected);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1);
    const sint64 buyer0 = qpipe.balance(BUYER);
    const sint64 qswap0 = qpipe.balance(id(QSWAP_CONTRACT_INDEX, 0, 0, 0));
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));

    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
    EXPECT_EQ(qpipe.assetHeld(name, BUYER), 0);
    EXPECT_EQ(qpipe.balance(BUYER) - buyer0, 50000000LL - fee + 500000);    // the QU, as without a pipe
    EXPECT_EQ(qpipe.balance(id(QSWAP_CONTRACT_INDEX, 0, 0, 0)), qswap0);   // QSwap returned everything
    EXPECT_EQ(qpipe.getInfo().pendingFees, fee);                            // the refund is not counted as fees
    EXPECT_EQ(qpipe.contractBalance(), 450000000LL + fee);
}

TEST(ContractQPipe, PipeTargetMustBeAQswapPool)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    const sint64 buyer0 = qpipe.balance(BUYER);
    EXPECT_EQ((int)qpipe.reservePipe(BUYER, BUYER_EVM, offerId, 50000000ULL, assetNameFromString("NOPOOL"), 1).returnCode, (int)QPIPE_ERR_SWAP);
    EXPECT_EQ(qpipe.balance(BUYER), buyer0 - 100);                          // bond returned, less the action fee
}

// ------------------------------------------------------------------ found by the fuzz test

TEST(ContractQPipe, OfferThatSellsOutIsRemoved)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 30000000ULL);
    QPIPE::Reserve_output r1 = qpipe.reserve(BUYER, BUYER_EVM, offerId, 10000000ULL);
    QPIPE::Reserve_output r2 = qpipe.reserve(SELLER2, ATTACKER_EVM, offerId, 20000000ULL);
    ASSERT_EQ((int)r1.returnCode, (int)QPIPE_OK);
    ASSERT_EQ((int)r2.returnCode, (int)QPIPE_OK);
    QPIPE::SubmitPayment_output s1 = qpipe.submit(BUYER, r1.reservationId, 1);
    qpipe.notify(s1.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r1.requiredMicro, 6));
    EXPECT_TRUE(qpipe.getOffer(offerId).found);
    QPIPE::SubmitPayment_output s2 = qpipe.submit(SELLER2, r2.reservationId, 2);
    qpipe.notify(s2.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, ATTACKER_EVM, SELLER_EVM, r2.requiredMicro, 6));
    EXPECT_FALSE(qpipe.reservationExists(r2.reservationId));
    EXPECT_FALSE(qpipe.getOffer(offerId).found);                           // sold out: slot freed
    EXPECT_EQ(qpipe.contractBalance(), qpipe.getInfo().pendingFees);
}

TEST(ContractQPipe, BuyRequestEmptiedByAnUnpaidFillIsClosed)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    QPIPE::CreateBuyRequest_input in;
    setMemory(in, 0);
    in.rail = QPIPE_RAIL_EVM_LOG; in.buyerAddr = BUYER_EVM; in.price = 742000; in.quWanted = 20000000ULL;
    in.minFill = 1000000ULL; in.maxFill = 20000000ULL; in.windowTicks = 1800; in.tokenMask = 1;
    QPIPE::CreateBuyRequest_output cr = qpipe.createBuyRequest(in, BUYER, 200000);
    ASSERT_EQ((int)cr.returnCode, (int)QPIPE_OK);
    QPIPE::FillBuyRequest_input f;
    setMemory(f, 0);
    f.sellerAddr = SELLER_EVM; f.requestId = cr.requestId; f.quAmount = 20000000ULL; f.tokenIndex = 0;
    QPIPE::FillBuyRequest_output fr = qpipe.fillBuyRequest(f, SELLER, 20060000);
    ASSERT_EQ((int)fr.returnCode, (int)QPIPE_OK);
    system.tick += 99999;                                                  // the buyer never pays
    EXPECT_EQ((int)qpipe.expire(fr.reservationId, KEEPER).returnCode, (int)QPIPE_OK);
    EXPECT_FALSE(qpipe.getBuyRequest(cr.requestId).found);                 // nothing left to fill: closed
    EXPECT_EQ(qpipe.contractBalance(), 0);
}

TEST(ContractQPipe, FindReservationByAddressPair)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    EXPECT_FALSE(qpipe.findReservation(BUYER_EVM, SELLER_EVM).found);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    QPIPE::FindReservation_output f = qpipe.findReservation(BUYER_EVM, SELLER_EVM);
    EXPECT_TRUE(f.found);
    EXPECT_EQ(f.reservationId, r.reservationId);
    EXPECT_FALSE(qpipe.findReservation(SELLER_EVM, BUYER_EVM).found);
}

TEST(ContractQPipe, SettledTradesAppearOnTheTape)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    EXPECT_EQ(qpipe.getRecentTrades().count, 0u);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    QPIPE::GetRecentTrades_output t = qpipe.getRecentTrades();
    ASSERT_EQ(t.count, 1u);
    EXPECT_EQ(t.trades.get(0).price, r.price);
    EXPECT_EQ(t.trades.get(0).qu, 50000000u);
    EXPECT_EQ((int)t.trades.get(0).sourceType, (int)QPIPE_SRC_OFFER);
}

// ------------------------------------------------------------------ router payments (QPipeRouter)

// A USDT payment through QPipeRouter: the token's Transfer at log k, the router's Paid at k + 1.
TEST(ContractQPipe, RouterPaymentSettles)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    qpipe.autoAuth = false;
    const uint8 t = qpipe.forceRouterToken(USDT_ROUTED, ROUTER_EVM, OI::EvmLogRead::ChainId::ethereum, 6);
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL, 740000, (uint16)(1u << t));
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL, t);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    const QPIPE::Reservation res = qpipe.reservation(r.reservationId);

    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 41, 0);   // the Transfer may be log 0
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    ASSERT_GE(s.queryId, 0);
    ASSERT_GE(s.authQueryId, 0);
    expectOracleQuery(s.queryId, OI::EvmLogRead::ChainId::ethereum, txHash(41), 0);

    const sint64 buyer0 = qpipe.balance(BUYER);
    qpipe.notifyRaw(s.authQueryId, ORACLE_QUERY_STATUS_SUCCESS,
        paidLog(ROUTER_EVM, res.authNonce, BUYER_EVM, USDT_ROUTED, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_TRUE(qpipe.reservationExists(r.reservationId));
    qpipe.notifyRaw(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ROUTED, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
    const sint64 fee = 50000000LL * 30 / 10000;
    EXPECT_EQ(qpipe.balance(BUYER) - buyer0, 50000000LL - fee + 500000);
    EXPECT_TRUE(qpipe.isPaymentUsed(txHash(41), OI::EvmLogRead::ChainId::ethereum, 0));
}

// The Paid log must come from this token's router and carry this reservation's reference and parties.
TEST(ContractQPipe, RouterPaidMismatchesRejected)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    qpipe.autoAuth = false;
    const uint8 t = qpipe.forceRouterToken(USDT_ROUTED, ROUTER_EVM, OI::EvmLogRead::ChainId::ethereum, 6);
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL, 740000, (uint16)(1u << t));
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 20000000ULL, t);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    const QPIPE::Reservation res = qpipe.reservation(r.reservationId);
    const uint64 m = r.requiredMicro;
    Word otherRef = res.authNonce;
    otherRef.set(0, (uint8)(otherRef.get(0) ^ 0xFF));
    const OI::EvmLogRead::OracleReply bad[] = {
        paidLog(USDT_ROUTED, res.authNonce, BUYER_EVM, USDT_ROUTED, SELLER_EVM, m, 6),   // emitted by the token
        paidLog(ROUTER_EVM, otherRef, BUYER_EVM, USDT_ROUTED, SELLER_EVM, m, 6),          // another order
        paidLog(ROUTER_EVM, res.authNonce, ATTACKER_EVM, USDT_ROUTED, SELLER_EVM, m, 6),  // another payer
        paidLog(ROUTER_EVM, res.authNonce, BUYER_EVM, USDT_ROUTED, SELLER2_EVM, m, 6),    // another seller
        paidLog(ROUTER_EVM, res.authNonce, BUYER_EVM, USDT_ROUTED, SELLER_EVM, m - 1, 6), // short
        authLog(USDT_ROUTED, BUYER_EVM, res.authNonce),                                   // an EIP-3009 log instead
    };
    for (int i = 0; i < 6; i++)
    {
        QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 100 + i, 2);
        ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
        qpipe.notifyRaw(s.authQueryId, ORACLE_QUERY_STATUS_SUCCESS, bad[i]);
        qpipe.notifyRaw(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ROUTED, BUYER_EVM, SELLER_EVM, m, 6));
        ASSERT_TRUE(qpipe.reservationExists(r.reservationId)) << i;
        EXPECT_EQ((int)qpipe.reservation(r.reservationId).buyerFailures, i + 1) << i;
        qpipe.state()->params.maxBuyerFailures = 20;
    }
    EXPECT_EQ(qpipe.getInfo().totalTrades, 0ULL);
}

// A router candidate carries its router address, validated at registration and kept through activation.
TEST(ContractQPipe, RouterCandidateRegistered)
{
    ContractTestingQPipe qpipe(true);
    QPIPE::RegisterTokenCandidate_input in;
    setMemory(in, 0);
    in.rail = QPIPE_RAIL_EVM_LOG;
    in.address = evmAddress(0xA1);
    in.chainId = OI::EvmLogRead::ChainId::arbitrum;
    in.decimals = 6;
    in.currency = QPIPE_CURRENCY_USD;
    in.proof = QPIPE_PROOF_ROUTER;
    EXPECT_EQ((int)qpipe.registerCandidate(in, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_INVALID_INPUT);   // no router
    in.router = in.address;
    EXPECT_EQ((int)qpipe.registerCandidate(in, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE).returnCode, (int)QPIPE_ERR_INVALID_INPUT);   // the token itself
    in.router = evmAddress(0xA2);
    QPIPE::RegisterTokenCandidate_output out = qpipe.registerCandidate(in, SELLER, QPIPE_DEFAULT_CANDIDATE_FEE);
    ASSERT_EQ((int)out.returnCode, (int)QPIPE_OK);
    qpipe.giveShares();
    const uint16 idx = qpipe.propose(SH_A, QPIPE_GOV_ACTIVATE_CANDIDATE, (sint64)out.candidateId);
    qpipe.voteYes(idx, { SH_A, SH_B });
    qpipe.endEpoch();
    const QPIPE::GetTokens_output tokens = qpipe.getTokens();
    ASSERT_EQ(tokens.tokenCount, 10ULL);
    EXPECT_EQ((int)tokens.tokens.get(9).proof, (int)QPIPE_PROOF_ROUTER);
    for (int i = 0; i < 32; i++)
        EXPECT_EQ(tokens.tokens.get(9).router.get(i), evmAddress(0xA2).get(i));
    for (int i = 0; i < 9; i++)
        EXPECT_EQ((int)tokens.tokens.get(i).proof, (int)QPIPE_PROOF_EIP3009);
}

// ------------------------------------------------------------------ seller confirmation

TEST(ContractQPipe, SellerConfirmsWithoutProof)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    EXPECT_EQ((int)qpipe.confirmPayment(r.reservationId, BUYER).returnCode, (int)QPIPE_ERR_NOT_AUTHORIZED);
    EXPECT_EQ((int)qpipe.confirmPayment(r.reservationId, ATTACKER).returnCode, (int)QPIPE_ERR_NOT_AUTHORIZED);
    EXPECT_TRUE(qpipe.reservationExists(r.reservationId));

    const sint64 buyer0 = qpipe.balance(BUYER);
    EXPECT_EQ((int)qpipe.confirmPayment(r.reservationId, SELLER).returnCode, (int)QPIPE_OK);
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
    const sint64 fee = 50000000LL * 30 / 10000;
    EXPECT_EQ(qpipe.balance(BUYER) - buyer0, 50000000LL - fee + 500000);
    EXPECT_EQ(qpipe.getInfo().totalTrades, 1ULL);
    EXPECT_EQ(qpipe.contractBalance(), 450000000LL + fee);
    EXPECT_EQ((int)qpipe.confirmPayment(r.reservationId, SELLER).returnCode, (int)QPIPE_ERR_NOT_FOUND);
}

// Confirming during verification settles once; late oracle replies change nothing and the proof isn't marked used.
TEST(ContractQPipe, SellerConfirmsWhileVerifying)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 77, 3);
    ASSERT_EQ((int)s.returnCode, (int)QPIPE_OK);
    EXPECT_EQ((int)qpipe.confirmPayment(r.reservationId, SELLER).returnCode, (int)QPIPE_OK);
    const sint64 buyer1 = qpipe.balance(BUYER);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_EQ(qpipe.balance(BUYER), buyer1);
    EXPECT_EQ(qpipe.getInfo().totalTrades, 1ULL);
    EXPECT_FALSE(qpipe.isPaymentUsed(txHash(77), OI::EvmLogRead::ChainId::arbitrum, 3));
}

// ---------------------------------------------------- frontend fee and table exhaustion (real QPI)

// A taker's frontend is paid on settlement only, out of the QU the buyer receives.
TEST(ContractQPipe, FrontendFeeIsPaidOnSettlementOnly)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_input in;
    setMemory(in, 0);
    in.buyerAddr = BUYER_EVM; in.offerId = offerId; in.quAmount = 50000000ULL; in.frontend = FRONTEND; in.frontendFeeBps = 50;
    in.frontendFeeBps = QPIPE_MAX_FRONTEND_FEE_BPS + 1;
    EXPECT_EQ((int)qpipe.reserveRaw(in, BUYER, 500000).returnCode, (int)QPIPE_ERR_INVALID_INPUT);   // over the fixed cap
    in.frontendFeeBps = 50;
    QPIPE::Reserve_output r = qpipe.reserveRaw(in, BUYER, 500000);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1);
    const sint64 buyer0 = qpipe.balance(BUYER), frontend0 = qpipe.balance(FRONTEND);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
    EXPECT_EQ(qpipe.balance(FRONTEND) - frontend0, 250000LL);
    EXPECT_EQ(qpipe.balance(BUYER) - buyer0, 50000000LL - 150000 - 250000 + 500000);
    EXPECT_EQ(qpipe.getInfo().totalFrontendFees, 250000LL);

    QPIPE::Reserve_output r2 = qpipe.reserveRaw(in, BUYER, 500000);                // this one is never paid
    ASSERT_EQ((int)r2.returnCode, (int)QPIPE_OK);
    system.tick += 1801;
    EXPECT_EQ((int)qpipe.expire(r2.reservationId, KEEPER).returnCode, (int)QPIPE_OK);
    EXPECT_EQ(qpipe.balance(FRONTEND) - frontend0, 250000LL);                  // nothing more for an unpaid one
}

// A full used-payments table must never turn a valid payment into a buyer failure.
TEST(ContractQPipe, UsedPaymentsTableFullStillSettles)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    for (uint64 i = 0; i < QPIPE_MAX_USED_PAYMENTS; i++)
    {
        if (qpipe.state()->usedPayments.set(id(i + 1, 9, 9, 9), (uint16)system.epoch) == NULL_INDEX)
            break;
    }
    ASSERT_GE(qpipe.state()->usedPayments.population(), QPIPE_MAX_USED_PAYMENTS - 1);
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reserve(BUYER, BUYER_EVM, offerId, 50000000ULL);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1);
    const sint64 buyer0 = qpipe.balance(BUYER);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
    EXPECT_EQ(qpipe.balance(BUYER) - buyer0, 50000000LL - 150000 + 500000);
}

// With no room to record a stranded asset, the pipe isn't tried: the buyer gets QU and nothing is left in the contract.
TEST(ContractQPipe, StrandedTableFullDeliversQuInstead)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 name = assetNameFromString("PIPED");
    qpipe.openPool(name, 500000000000LL, 1000000000000LL);
    QPIPE::StrandedAsset st;
    setMemory(st, 0);
    st.owner = KEEPER; st.assetIssuer = ASSET_ISSUER; st.assetName = name; st.amount = 1;
    for (uint64 i = 1; i <= QPIPE_MAX_STRANDED; i++)
    {
        if (qpipe.state()->stranded.set(1000 + i, st) == NULL_INDEX)
            break;
    }
    const uint64 offerId = qpipe.offer(SELLER, SELLER_EVM, 500000000ULL);
    QPIPE::Reserve_output r = qpipe.reservePipe(BUYER, BUYER_EVM, offerId, 50000000ULL, name, 1);
    ASSERT_EQ((int)r.returnCode, (int)QPIPE_OK);
    QPIPE::SubmitPayment_output s = qpipe.submit(BUYER, r.reservationId, 1);
    const sint64 buyer0 = qpipe.balance(BUYER);
    qpipe.notify(s.queryId, ORACLE_QUERY_STATUS_SUCCESS, transferLog(USDT_ARB, BUYER_EVM, SELLER_EVM, r.requiredMicro, 6));
    EXPECT_FALSE(qpipe.reservationExists(r.reservationId));
    EXPECT_EQ(qpipe.assetHeld(name, BUYER), 0);
    EXPECT_EQ(qpipe.assetHeld(name, QPIPE_CONTRACT_ID), 0);
    EXPECT_EQ(qpipe.balance(BUYER) - buyer0, 50000000LL - 150000 + 500000);
}

// A full offer table evicts its smallest idle offer (QU returned in full) for a larger one; a reserved offer stays.
TEST(ContractQPipe, OfferTableFullEvictsTheSmallestIdleOffer)
{
    ContractTestingQPipe qpipe;
    qpipe.setupTokens();
    const uint64 first = qpipe.offer(ATTACKER, ATTACKER_EVM, 2000000ULL);
    ASSERT_EQ((int)qpipe.reserve(BUYER, BUYER_EVM, first, 2000000ULL).returnCode, (int)QPIPE_OK);
    for (uint64 i = 1; i < QPIPE_MAX_OFFERS; i++)
        qpipe.offer(ATTACKER, ATTACKER_EVM, 2000000ULL + i);
    ASSERT_EQ(qpipe.state()->offers.population(), QPIPE_MAX_OFFERS);
    const sint64 attacker0 = qpipe.balance(ATTACKER), seller0 = qpipe.balance(SELLER);
    EXPECT_EQ((int)qpipe.createOffer(qpipe.offerInput(SELLER_EVM, 740000, 3), SELLER, 2000000).returnCode, (int)QPIPE_ERR_CAPACITY);
    EXPECT_EQ(qpipe.balance(SELLER), seller0 - 100);
    QPIPE::CreateOffer_output o = qpipe.createOffer(qpipe.offerInput(SELLER_EVM, 740000, 3), SELLER, 500000000);
    ASSERT_EQ((int)o.returnCode, (int)QPIPE_OK);
    EXPECT_EQ(qpipe.balance(ATTACKER) - attacker0, 2000001LL);
    EXPECT_TRUE(qpipe.getOffer(first).found);
    EXPECT_FALSE(qpipe.getOffer(first + 1).found);
    EXPECT_EQ(qpipe.getInfo().totalEvicted, 1ULL);
}

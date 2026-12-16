// Syntax and type check of QPipe.h against core's real QPI, QX, QSWAP and oracle-interface headers (Linux;
// core's own build needs MSVC). Proposal-voting internals are stubbed. Build:
//   g++ -std=c++20 -fsyntax-only -mavx2 -I <qpipe repo> -I <core> -I <core>/src -I <core>/src/contracts \
//       -I <core>/lib/platform_common -I <core>/lib/platform_os core-integration/qpipe_typecheck.cpp
#define NO_UEFI
#include "contract_core/pre_qpi_def.h"
#include "qpi/qpi.h"
namespace QPI
{
    template <uint16 proposalSlotCount, uint64 contractAssetName>
    struct ProposalAndVotingByShareholders { static constexpr uint16 maxProposals = proposalSlotCount; static constexpr uint32 maxVotes = NUMBER_OF_COMPUTORS; };
    template <typename ProposalDataType, uint32 numOfVoters>
    struct ProposalWithAllVoteData { ProposalDataType proposalData; };
}
#include "oracle_core/oracle_interfaces_def.h"
#define QX_CONTRACT_INDEX 1
#define CONTRACT_INDEX QX_CONTRACT_INDEX
#define CONTRACT_STATE_TYPE QX
#define CONTRACT_STATE2_TYPE QX2
#include "contracts/Qx.h"
#undef CONTRACT_INDEX
#undef CONTRACT_STATE_TYPE
#undef CONTRACT_STATE2_TYPE
#define QSWAP_CONTRACT_INDEX 13
#define CONTRACT_INDEX QSWAP_CONTRACT_INDEX
#define CONTRACT_STATE_TYPE QSWAP
#define CONTRACT_STATE2_TYPE QSWAP2
#include "contracts/Qswap.h"
#undef CONTRACT_INDEX
#undef CONTRACT_STATE_TYPE
#undef CONTRACT_STATE2_TYPE
#define QPIPE_CONTRACT_INDEX 32
#define CONTRACT_INDEX QPIPE_CONTRACT_INDEX
#define CONTRACT_STATE_TYPE QPIPE
#define CONTRACT_STATE2_TYPE QPIPE2
#include "QPipe.h"
int main() { return (int)sizeof(QPIPE::StateData) > 0 ? 0 : 1; }

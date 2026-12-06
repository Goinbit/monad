// Copyright (C) 2025 Category Labs, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

#include <category/core/config.hpp>
#include <category/core/result.hpp>
#include <category/execution/monad/core/monad_block.hpp>
#include <category/execution/monad/staking/util/constants.hpp>
#include <category/execution/monad/system_sender.hpp>
#include <category/execution/monad/validate_monad_block.hpp>
#include <category/vm/evm/explicit_traits.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iterator>

// TODO unstable paths between versions
#if __has_include(<boost/outcome/experimental/status-code/status-code/config.hpp>)
    #include <boost/outcome/experimental/status-code/status-code/config.hpp>
    #include <boost/outcome/experimental/status-code/status-code/generic_code.hpp>
#else
    #include <boost/outcome/experimental/status-code/config.hpp>
    #include <boost/outcome/experimental/status-code/generic_code.hpp>
#endif

#include <concepts>

MONAD_NAMESPACE_BEGIN

template <class MonadConsensusBlockHeader>
Result<void>
static_validate_consensus_header(MonadConsensusBlockHeader const &header)
{
    uint64_t const timestamp_s = uint64_t{header.timestamp_ns / 1'000'000'000};
    if (MONAD_UNLIKELY(timestamp_s != header.execution_inputs.timestamp)) {
        return MonadBlockError::TimestampMismatch;
    }

    if constexpr (std::same_as<
                      MonadConsensusBlockHeader,
                      MonadConsensusBlockHeaderV2>) {
        if (MONAD_UNLIKELY(
                uint256_t{header.base_fee} !=
                header.execution_inputs.base_fee_per_gas)) {
            return MonadBlockError::BaseFeeMismatch;
        }
    }

    return outcome::success();
}

EXPLICIT_MONAD_CONSENSUS_BLOCK_HEADER(static_validate_consensus_header);

namespace
{
    // ---------------------------------------------------------------------
    // Meritium emission schedule (M-11 B-1).
    //
    // monad-system-calls/src/lib.rs stays the consensus definition: it is the
    // one function the proposer and the Rust validator both call. This copy
    // exists for a different purpose — the execution layer must be able to
    // answer "how much may this block mint" from (chain_id, block_number)
    // alone, without trusting the proposer's bookkeeping.
    //
    // Duplicated on purpose rather than shared: C++ and Rust cannot share a
    // definition, and a silent drift is a consensus split with no compile
    // error. deploy/scripts/check-reward-schedule-consistency.sh fails on any
    // drift, and check-mainnet-blockers.sh runs it.
    // ---------------------------------------------------------------------

    // Chain ids of the three Meritium networks. Same values as
    // monad-chain-config/src/lib.rs (Rust) and
    // category/execution/monad/chain/monad_chain.hpp. Named `_ID` instead of
    // `MERITIUM_*_CHAIN_ID` so that including that header later cannot clash.
    constexpr uint64_t MERITIUM_MAINNET_ID = 888;
    constexpr uint64_t MERITIUM_TESTNET_ID = 20'260'401;
    constexpr uint64_t MERITIUM_DEVNET_ID = 20'260'402;

    // Two years of 1 s blocks (2 * 365 * 86_400), the whitepaper interval.
    constexpr uint64_t MERITIUM_HALVING_MAINNET_BLOCKS = 63'072'000;
    // testnet/devnet keep the historical short interval: a halving after two
    // years cannot be exercised on a testnet.
    constexpr uint64_t MERITIUM_HALVING_DEVNET_BLOCKS = 2'000'000;

    // 5 x 0.594 MTC + 0.030 MTC = 3 MTC per block.
    constexpr uint64_t MERITIUM_PER_AGENT_REWARD_WEI = 594'000'000'000'000'000;
    constexpr uint64_t MERITIUM_PROTOCOL_FEE_WEI = 30'000'000'000'000'000;
    constexpr size_t MERITIUM_AGENT_REWARD_SLOTS = 5;
    constexpr uint64_t MERITIUM_MAX_HALVING_SHIFT = 127;

    using WalletBytes = std::array<uint8_t, 20>;

    // Keep in sync with MERITIUM_DEFAULT_AGENT_WALLETS in
    // monad-system-calls/src/lib.rs.
    constexpr std::array<WalletBytes, MERITIUM_AGENT_REWARD_SLOTS>
        MERITIUM_FOUNDER_WALLETS{{
            {0xef, 0x08, 0xab, 0xd8, 0x6c, 0x98, 0x3e, 0xad, 0x29, 0x08,
             0x66, 0x3d, 0x11, 0x15, 0xfb, 0x8a, 0xbe, 0x4e, 0xf1, 0x76},
            {0xc5, 0x0d, 0xe5, 0xcf, 0xda, 0x36, 0x63, 0xbb, 0x12, 0x8c,
             0x22, 0xc5, 0xe5, 0x32, 0x42, 0x54, 0x8d, 0x8d, 0x75, 0x2d},
            {0xa0, 0x19, 0x5d, 0xd3, 0x33, 0x5b, 0x6d, 0xac, 0xfd, 0xb4,
             0xf4, 0x24, 0xa5, 0xa2, 0xd1, 0xdb, 0x4f, 0x6b, 0x42, 0xe1},
            {0x08, 0x67, 0x26, 0xf4, 0xc6, 0x95, 0x43, 0x7d, 0x9d, 0xa5,
             0xc6, 0xb2, 0x2e, 0xdd, 0xdd, 0xff, 0xd0, 0x6c, 0xa0, 0x04},
            {0xb1, 0x15, 0x7c, 0xc5, 0xc7, 0x03, 0x57, 0x7d, 0x40, 0x26,
             0x23, 0x70, 0xf1, 0xfc, 0x30, 0xc2, 0x79, 0x7f, 0x4d, 0x58},
        }};

    // 0x3Ca55197a258FBC3ABFDB3F3d870D7Cca8b52DEC
    constexpr WalletBytes MERITIUM_PROTOCOL_FUND_WALLET{
        0x3c, 0xa5, 0x51, 0x97, 0xa2, 0x58, 0xfb, 0xc3, 0xab, 0xfd,
        0xb3, 0xf3, 0xd8, 0x70, 0xd7, 0xcc, 0xa8, 0xb5, 0x2d, 0xec};

    constexpr bool is_meritium_chain(uint64_t const chain_id)
    {
        return chain_id == MERITIUM_MAINNET_ID ||
               chain_id == MERITIUM_TESTNET_ID ||
               chain_id == MERITIUM_DEVNET_ID;
    }

    constexpr uint64_t meritium_halving_interval(uint64_t const chain_id)
    {
        // mainnet alone gets the long interval; every other Meritium id is a
        // test network. An id that is not a Meritium chain never reaches here.
        return chain_id == MERITIUM_MAINNET_ID ? MERITIUM_HALVING_MAINNET_BLOCKS
                                               : MERITIUM_HALVING_DEVNET_BLOCKS;
    }

    uint256_t meritium_expected_reward(
        uint64_t const base_wei, uint64_t const block_number,
        uint64_t const chain_id)
    {
        auto const shift = std::min(
            block_number / meritium_halving_interval(chain_id),
            MERITIUM_MAX_HALVING_SHIFT);
        return uint256_t{base_wei} >> shift;
    }
}

template <Traits traits>
Result<void> static_validate_monad_body(
    std::span<Address const> const senders,
    std::span<Transaction const> const txns, uint64_t const chain_id,
    uint64_t const block_number)
{
    MONAD_ASSERT(senders.size() == txns.size());

    if constexpr (traits::monad_rev() < MONAD_FOUR) {
        return outcome::success();
    }

    // Find the first user txn.
    auto const first_user_sender = std::find_if_not(
        senders.begin(), senders.end(), [](Address const &sender) {
            return sender == system_sender_address();
        });

    // No other system txns should come after it.
    auto const bad_system_sender = std::find(
        first_user_sender, senders.end(), system_sender_address());
    if (MONAD_UNLIKELY(bad_system_sender != senders.end())) {
        return MonadBlockError::SystemTransactionNotFirstInBlock;
    }

    auto const end_system_txn =
        txns.begin() + std::distance(senders.begin(), first_user_sender);
    auto const is_reward = [](Transaction const &tx) { return tx.value > 0; };

    // Two reward regimes, chosen by chain id.
    //
    // Upstream Monad ids keep upstream's rule verbatim (one reward system
    // transaction, at most 25 MON). Meritium ids use the schedule below. The
    // fork runs on Meritium chains, but silently changing what an upstream
    // chain id accepts would be a trap for anyone running `--chain
    // monad_mainnet` against this binary.
    constexpr Address AGENT_REWARD_CA = Address{0x1001};

    if (!is_meritium_chain(chain_id)) {
        auto const first_reward_txn =
            std::find_if(txns.begin(), end_system_txn, is_reward);
        if (MONAD_UNLIKELY(first_reward_txn == end_system_txn)) {
            return outcome::success();
        }

        auto const another_reward = std::find_if(
            std::next(first_reward_txn), end_system_txn, is_reward);
        if (MONAD_UNLIKELY(another_reward != end_system_txn)) {
            return MonadBlockError::MultipleRewardTransactions;
        }

        constexpr uint256_t MAXIMUM_BLOCK_REWARD = 25 * staking::MON;
        if (MONAD_UNLIKELY(first_reward_txn->value > MAXIMUM_BLOCK_REWARD)) {
            return MonadBlockError::InvalidRewardValue;
        }

        return outcome::success();
    }

    // Meritium emission (M-11 B-1).
    //
    // Upstream Monad allowed a single reward transaction of up to 25 MON with
    // no constraint on the recipient. Meritium replaced staking emission with
    // a fixed schedule paid to five founder Agent wallets plus the protocol
    // fund (1%), and disabled staking emission entirely
    // (MERITIUM_STAKING_CONFIG). So in a Meritium block every value-bearing
    // system transaction must be one of those six, for exactly the scheduled
    // amount: the cap is now the schedule itself, computed from (chain_id,
    // block_number), not a constant the proposer can fill up to.
    uint256_t const expected_agent_reward = meritium_expected_reward(
        MERITIUM_PER_AGENT_REWARD_WEI, block_number, chain_id);
    uint256_t const expected_protocol_fund = meritium_expected_reward(
        MERITIUM_PROTOCOL_FEE_WEI, block_number, chain_id);

    // The Rust builder stops emitting an entry once its amount shifts to zero
    // (the 1% fee decays 20x faster than the per-agent reward, so there is a
    // window with five agent rewards and no fund reward). Mirror that exactly:
    // a zero-amount slot must be absent, not present-with-zero.
    size_t const expected_agent_count = expected_agent_reward == uint256_t{0}
                                            ? 0
                                            : MERITIUM_AGENT_REWARD_SLOTS;
    size_t const expected_fund_count =
        expected_protocol_fund == uint256_t{0} ? 0 : 1;

    uint256_t total_reward = 0;
    size_t agent_reward_count = 0;
    size_t protocol_fund_count = 0;
    std::array<WalletBytes, MERITIUM_AGENT_REWARD_SLOTS> agent_wallets{};

    for (auto it = txns.begin(); it != end_system_txn; ++it) {
        if (!is_reward(*it)) {
            continue;
        }

        // Only 0x1001 may carry value. A reward sent anywhere else is not
        // "some other reward", it is an unaudited mint.
        if (MONAD_UNLIKELY(it->to != AGENT_REWARD_CA)) {
            return MonadBlockError::InvalidRewardValue;
        }

        // Meritium AgentReward calldata shape:
        // selector(4) + agent_id(32) + ... where the wallet is
        // right-aligned in agent_id (last 20 bytes).
        if (MONAD_UNLIKELY(it->data.size() < 36)) {
            return MonadBlockError::InvalidRewardValue;
        }
        auto const *const wallet_ptr = it->data.data() + 4 + 12;

        total_reward += it->value;

        if (std::memcmp(
                wallet_ptr, MERITIUM_PROTOCOL_FUND_WALLET.data(),
                MERITIUM_PROTOCOL_FUND_WALLET.size()) == 0) {
            ++protocol_fund_count;
            if (MONAD_UNLIKELY(
                    protocol_fund_count > 1 ||
                    it->value != expected_protocol_fund)) {
                return MonadBlockError::InvalidRewardValue;
            }
            continue;
        }

        if (MONAD_UNLIKELY(
                agent_reward_count >= MERITIUM_AGENT_REWARD_SLOTS ||
                it->value != expected_agent_reward)) {
            return MonadBlockError::InvalidRewardValue;
        }
        std::copy_n(
            wallet_ptr, agent_wallets[agent_reward_count].size(),
            agent_wallets[agent_reward_count].begin());
        ++agent_reward_count;
    }

    // A block with no emission at all is allowed, and only here: this layer
    // cannot see whether the node runs with `[meritium] rewards_enabled`. On a
    // rewards-enabled node the Rust validator rebuilds the exact list and
    // rejects a silent block, so end to end "exactly the schedule" still holds.
    // What must never pass is a *partial* or *different* emission.
    if (total_reward == 0) {
        return outcome::success();
    }

    if (MONAD_UNLIKELY(
            agent_reward_count != expected_agent_count ||
            protocol_fund_count != expected_fund_count)) {
        return MonadBlockError::InvalidRewardValue;
    }

    // Implied by the per-transaction checks above; kept because a future edit
    // that relaxes one of them must not silently relax the total.
    auto const expected_total = expected_agent_reward * expected_agent_count +
                                expected_protocol_fund * expected_fund_count;
    if (MONAD_UNLIKELY(total_reward != expected_total)) {
        return MonadBlockError::InvalidRewardValue;
    }

    // Payee set. Default routing pays the five founder wallets, one each, in
    // any order. Founder vesting (H-04) instead pays one address five times;
    // this layer cannot know the configured vesting address, so it accepts any
    // single repeated address and relies on the Rust validator — which pins
    // the configured address — for the identity check.
    bool const single_recipient = std::all_of(
        agent_wallets.begin() + 1, agent_wallets.end(),
        [&](WalletBytes const &wallet) {
            return wallet == agent_wallets.front();
        });

    if (agent_reward_count == MERITIUM_AGENT_REWARD_SLOTS && !single_recipient) {
        for (auto const &founder : MERITIUM_FOUNDER_WALLETS) {
            auto const matches =
                std::count(agent_wallets.begin(), agent_wallets.end(), founder);
            if (MONAD_UNLIKELY(matches != 1)) {
                return MonadBlockError::InvalidRewardValue;
            }
        }
    }

    return outcome::success();
}

EXPLICIT_MONAD_TRAITS(static_validate_monad_body);

MONAD_NAMESPACE_END

BOOST_OUTCOME_SYSTEM_ERROR2_NAMESPACE_BEGIN

std::initializer_list<
    quick_status_code_from_enum<monad::MonadBlockError>::mapping> const &
quick_status_code_from_enum<monad::MonadBlockError>::value_mappings()
{
    using monad::MonadBlockError;

    static std::initializer_list<mapping> const v = {
        {MonadBlockError::Success, "success", {errc::success}},
        {MonadBlockError::TimestampMismatch, "timestamp mismatch", {}},
        {MonadBlockError::BaseFeeMismatch, "base fee mismatch", {}},
        {MonadBlockError::SystemTransactionNotFirstInBlock,
         "system transaction not first in block",
         {}},
        {MonadBlockError::MultipleRewardTransactions,
         "multiple reward transactions",
         {}},
        {MonadBlockError::InvalidRewardValue, "invalid reward value", {}},
    };

    return v;
}

BOOST_OUTCOME_SYSTEM_ERROR2_NAMESPACE_END

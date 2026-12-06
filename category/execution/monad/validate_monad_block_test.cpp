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

#include <category/core/byte_string.hpp>
#include <category/execution/ethereum/core/address.hpp>
#include <category/execution/ethereum/core/transaction.hpp>
#include <category/execution/monad/staking/util/constants.hpp>
#include <category/execution/monad/system_sender.hpp>
#include <category/execution/monad/validate_monad_block.hpp>
#include <monad/test/traits_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

using namespace monad;

namespace
{
    constexpr Address AGENT_REWARD_CA = Address{0x1001};
    constexpr Address AGENT_AUDIT_CA = Address{0x1002};
    // Upstream Monad mainnet: not a Meritium chain, so the reward rule there is
    // upstream's and unchanged.
    constexpr uint64_t MONAD_MAINNET_CHAIN_ID = 143;

    // Meritium network ids (monad-chain-config/src/lib.rs,
    // category/execution/monad/chain/monad_chain.hpp).
    constexpr uint64_t MERITIUM_MAINNET_ID = 888;
    constexpr uint64_t MERITIUM_TESTNET_ID = 20'260'401;
    constexpr uint64_t MERITIUM_DEVNET_ID = 20'260'402;

    constexpr uint64_t PER_AGENT_REWARD_WEI = 594'000'000'000'000'000;
    constexpr uint64_t PROTOCOL_FEE_WEI = 30'000'000'000'000'000;
    constexpr uint64_t MAINNET_HALVING_BLOCKS = 63'072'000;
    constexpr uint64_t DEVNET_HALVING_BLOCKS = 2'000'000;

    using WalletBytes = std::array<unsigned char, 20>;

    constexpr WalletBytes PROTOCOL_FUND_WALLET = {
        0x3c, 0xa5, 0x51, 0x97, 0xa2, 0x58, 0xfb, 0xc3, 0xab, 0xfd,
        0xb3, 0xf3, 0xd8, 0x70, 0xd7, 0xcc, 0xa8, 0xb5, 0x2d, 0xec};

    // Keep in sync with MERITIUM_DEFAULT_AGENT_WALLETS (Rust) and
    // MERITIUM_FOUNDER_WALLETS (validate_monad_block.cpp);
    // deploy/scripts/check-reward-schedule-consistency.sh enforces it.
    constexpr std::array<WalletBytes, 5> FOUNDER_WALLETS = {{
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

    constexpr WalletBytes UNKNOWN_WALLET = {
        0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55,
        0x66, 0x66, 0x77, 0x77, 0x88, 0x88, 0x99, 0x99, 0xaa, 0xaa};

    uint256_t wei(uint64_t const amount)
    {
        return uint256_t{amount};
    }

    Transaction make_agent_reward_tx(
        uint256_t const value, WalletBytes const &wallet,
        Address const to = AGENT_REWARD_CA)
    {
        Transaction tx{};
        tx.value = value;
        tx.to = to;
        tx.data = byte_string(36, 0x00);
        // selector(4) + agent_id(32), wallet right-aligned in agent_id.
        std::copy_n(wallet.begin(), wallet.size(), tx.data.data() + 16);
        return tx;
    }

    struct RewardBlock
    {
        std::vector<Address> senders;
        std::vector<Transaction> txns;
    };

    // A block with six reward transactions (five agents + protocol fund) and
    // one trailing user transaction, which is the shape the proposer emits.
    RewardBlock make_reward_block(
        uint256_t const per_agent_reward, uint256_t const protocol_fund_reward,
        std::array<WalletBytes, 5> const &wallets = FOUNDER_WALLETS)
    {
        RewardBlock block;
        for (auto const &wallet : wallets) {
            block.senders.push_back(SYSTEM_SENDER);
            block.txns.push_back(
                make_agent_reward_tx(per_agent_reward, wallet));
        }
        block.senders.push_back(SYSTEM_SENDER);
        block.txns.push_back(
            make_agent_reward_tx(protocol_fund_reward, PROTOCOL_FUND_WALLET));
        block.senders.push_back(0xaaaa_address);
        block.txns.emplace_back();
        return block;
    }

    // Revisions below MONAD_FOUR return success before any reward rule runs,
    // exactly like upstream. Every assertion has to tolerate that.
    template <class Trait>
    void expect_valid(Result<void> const &res)
    {
        EXPECT_FALSE(res.has_error());
    }

    template <class Trait>
    void expect_invalid_reward(Result<void> const &res)
    {
        if constexpr (Trait::monad_rev() < MONAD_FOUR) {
            EXPECT_FALSE(res.has_error());
        }
        else {
            ASSERT_TRUE(res.has_error());
            EXPECT_EQ(res.error(), MonadBlockError::InvalidRewardValue);
        }
    }
}

TYPED_TEST(MonadTraitsTest, no_system_txns)
{
    std::vector<Address> senders{
        0xaaaa_address,
        0xbbbb_address,
        0xcccc_address,
    };
    std::vector<Transaction> txns(senders.size());
    auto const res = static_validate_monad_body<typename TestFixture::Trait>(
        senders, txns, MERITIUM_TESTNET_ID, 1);
    EXPECT_FALSE(res.has_error());
}

TYPED_TEST(MonadTraitsTest, multiple_system_txns_without_value_are_ok)
{
    std::vector<Address> senders{
        SYSTEM_SENDER,
        SYSTEM_SENDER,
        0xaaaa_address,
        0xbbbb_address,
    };
    std::vector<Transaction> txns(senders.size());
    auto const res = static_validate_monad_body<typename TestFixture::Trait>(
        senders, txns, MERITIUM_TESTNET_ID, 1);
    EXPECT_FALSE(res.has_error());
}

TYPED_TEST(MonadTraitsTest, system_txn_comes_after_user_txn)
{
    using Trait = typename TestFixture::Trait;

    std::vector<Address> senders{
        0xaaaa_address,
        0xbbbb_address,
        SYSTEM_SENDER,
        0xcccc_address,
    };
    std::vector<Transaction> txns(senders.size());
    auto const res = static_validate_monad_body<Trait>(
        senders, txns, MERITIUM_TESTNET_ID, 1);
    if constexpr (Trait::monad_rev() < MONAD_FOUR) {
        EXPECT_FALSE(res.has_error());
    }
    else {
        ASSERT_TRUE(res.has_error());
        EXPECT_EQ(
            res.error(), MonadBlockError::SystemTransactionNotFirstInBlock);
    }
}

TYPED_TEST(MonadTraitsTest, block_without_rewards_is_allowed)
{
    // A node that runs without `[meritium] rewards_enabled` emits no reward
    // transactions. The execution layer cannot see that flag, so it must not
    // treat "no emission" as an error; on a rewards-enabled node the Rust
    // validator rebuilds the exact list and rejects the silent block instead.
    using Trait = typename TestFixture::Trait;

    std::vector<Address> senders{SYSTEM_SENDER, 0xaaaa_address};
    std::vector<Transaction> txns(senders.size());
    auto const res = static_validate_monad_body<Trait>(
        senders, txns, MERITIUM_TESTNET_ID, 1);
    EXPECT_FALSE(res.has_error());
}

TYPED_TEST(MonadTraitsTest, exact_schedule_is_accepted)
{
    using Trait = typename TestFixture::Trait;

    auto const block =
        make_reward_block(wei(PER_AGENT_REWARD_WEI), wei(PROTOCOL_FEE_WEI));
    expect_valid<Trait>(static_validate_monad_body<Trait>(
        block.senders, block.txns, MERITIUM_TESTNET_ID, 1));
}

TYPED_TEST(MonadTraitsTest, founder_wallet_order_does_not_matter)
{
    using Trait = typename TestFixture::Trait;

    auto wallets = FOUNDER_WALLETS;
    std::reverse(wallets.begin(), wallets.end());
    auto const block = make_reward_block(
        wei(PER_AGENT_REWARD_WEI), wei(PROTOCOL_FEE_WEI), wallets);
    expect_valid<Trait>(static_validate_monad_body<Trait>(
        block.senders, block.txns, MERITIUM_DEVNET_ID, 1));
}

TYPED_TEST(MonadTraitsTest, over_emission_by_one_wei_is_rejected)
{
    using Trait = typename TestFixture::Trait;

    auto block =
        make_reward_block(wei(PER_AGENT_REWARD_WEI), wei(PROTOCOL_FEE_WEI));
    block.txns[0].value += wei(1);
    expect_invalid_reward<Trait>(static_validate_monad_body<Trait>(
        block.senders, block.txns, MERITIUM_TESTNET_ID, 1));
}

TYPED_TEST(MonadTraitsTest, under_emission_by_one_wei_is_rejected)
{
    using Trait = typename TestFixture::Trait;

    auto block =
        make_reward_block(wei(PER_AGENT_REWARD_WEI), wei(PROTOCOL_FEE_WEI));
    block.txns[0].value -= wei(1);
    expect_invalid_reward<Trait>(static_validate_monad_body<Trait>(
        block.senders, block.txns, MERITIUM_TESTNET_ID, 1));
}

TYPED_TEST(MonadTraitsTest, uneven_agent_split_is_rejected)
{
    // Same total (5 x 0.594 MTC), but not the schedule's per-agent amount.
    using Trait = typename TestFixture::Trait;

    auto block =
        make_reward_block(wei(PER_AGENT_REWARD_WEI), wei(PROTOCOL_FEE_WEI));
    block.txns[0].value += wei(1);
    block.txns[1].value -= wei(1);
    expect_invalid_reward<Trait>(static_validate_monad_body<Trait>(
        block.senders, block.txns, MERITIUM_TESTNET_ID, 1));
}

TYPED_TEST(MonadTraitsTest, upstream_25_mon_reward_cap_is_gone_on_meritium_chains)
{
    // 25 MON is the upstream cap and 8.3x the real emission; on a Meritium
    // chain it must be rejected even as a single transaction.
    using Trait = typename TestFixture::Trait;

    std::vector<Address> senders{SYSTEM_SENDER, 0xaaaa_address};
    std::vector<Transaction> txns(senders.size());
    // 25 MON = 2.5e19 wei, which does not fit in uint64_t.
    uint256_t const upstream_cap = 25 * staking::MON;
    txns[0] = make_agent_reward_tx(upstream_cap, FOUNDER_WALLETS[0]);
    expect_invalid_reward<Trait>(static_validate_monad_body<Trait>(
        senders, txns, MERITIUM_TESTNET_ID, 1));
}

TYPED_TEST(MonadTraitsTest, upstream_chain_ids_keep_the_upstream_reward_rule)
{
    // `--chain monad_mainnet` against this binary must behave exactly like
    // upstream: one reward transaction of at most 25 MON, no payee constraint.
    using Trait = typename TestFixture::Trait;

    std::vector<Address> senders{SYSTEM_SENDER, 0xaaaa_address};
    std::vector<Transaction> txns(senders.size());
    uint256_t const upstream_cap = 25 * staking::MON;
    txns[0] = make_agent_reward_tx(upstream_cap, FOUNDER_WALLETS[0]);
    expect_valid<Trait>(static_validate_monad_body<Trait>(
        senders, txns, MONAD_MAINNET_CHAIN_ID, 1));

    auto over_cap = txns;
    over_cap[0].value += wei(1);
    expect_invalid_reward<Trait>(static_validate_monad_body<Trait>(
        senders, over_cap, MONAD_MAINNET_CHAIN_ID, 1));

    std::vector<Address> two_senders{
        SYSTEM_SENDER, SYSTEM_SENDER, 0xaaaa_address};
    std::vector<Transaction> two_txns(two_senders.size());
    two_txns[0] = make_agent_reward_tx(wei(1), FOUNDER_WALLETS[0]);
    two_txns[1] = make_agent_reward_tx(wei(1), FOUNDER_WALLETS[1]);
    auto const two = static_validate_monad_body<Trait>(
        two_senders, two_txns, MONAD_MAINNET_CHAIN_ID, 1);
    if constexpr (Trait::monad_rev() < MONAD_FOUR) {
        EXPECT_FALSE(two.has_error());
    }
    else {
        ASSERT_TRUE(two.has_error());
        EXPECT_EQ(
            two.error(), MonadBlockError::MultipleRewardTransactions);
    }
}

TYPED_TEST(MonadTraitsTest, extra_reward_txn_is_rejected)
{
    using Trait = typename TestFixture::Trait;

    auto block =
        make_reward_block(wei(PER_AGENT_REWARD_WEI), wei(PROTOCOL_FEE_WEI));
    // Insert a seventh reward, still inside the system-txn prefix.
    block.senders.insert(block.senders.begin(), SYSTEM_SENDER);
    block.txns.insert(
        block.txns.begin(),
        make_agent_reward_tx(wei(PER_AGENT_REWARD_WEI), FOUNDER_WALLETS[0]));
    expect_invalid_reward<Trait>(static_validate_monad_body<Trait>(
        block.senders, block.txns, MERITIUM_TESTNET_ID, 1));
}

TYPED_TEST(MonadTraitsTest, missing_protocol_fund_is_rejected)
{
    using Trait = typename TestFixture::Trait;

    std::vector<Address> senders{SYSTEM_SENDER, SYSTEM_SENDER, 0xaaaa_address};
    std::vector<Transaction> txns(senders.size());
    txns[0] =
        make_agent_reward_tx(wei(PER_AGENT_REWARD_WEI), FOUNDER_WALLETS[0]);
    txns[1] =
        make_agent_reward_tx(wei(PER_AGENT_REWARD_WEI), FOUNDER_WALLETS[1]);
    expect_invalid_reward<Trait>(static_validate_monad_body<Trait>(
        senders, txns, MERITIUM_TESTNET_ID, 1));
}

TYPED_TEST(MonadTraitsTest, reward_to_unknown_wallet_is_rejected)
{
    // Five distinct agent wallets, one of which is not a founder: the schedule
    // says exactly which five addresses may be paid.
    using Trait = typename TestFixture::Trait;

    auto wallets = FOUNDER_WALLETS;
    wallets[2] = UNKNOWN_WALLET;
    auto const block = make_reward_block(
        wei(PER_AGENT_REWARD_WEI), wei(PROTOCOL_FEE_WEI), wallets);
    expect_invalid_reward<Trait>(static_validate_monad_body<Trait>(
        block.senders, block.txns, MERITIUM_TESTNET_ID, 1));
}

TYPED_TEST(MonadTraitsTest, founder_vesting_single_recipient_is_accepted)
{
    // H-04 routing pays one vesting address five times. This layer cannot know
    // the configured address, so it accepts a single repeated recipient; the
    // Rust validator pins the identity.
    using Trait = typename TestFixture::Trait;

    std::array<WalletBytes, 5> vesting{};
    vesting.fill(UNKNOWN_WALLET);
    auto const block = make_reward_block(
        wei(PER_AGENT_REWARD_WEI), wei(PROTOCOL_FEE_WEI), vesting);
    expect_valid<Trait>(static_validate_monad_body<Trait>(
        block.senders, block.txns, MERITIUM_TESTNET_ID, 1));
}

TYPED_TEST(MonadTraitsTest, value_on_non_reward_system_contract_is_rejected)
{
    // Upstream Monad paid its block reward to the staking contract; Meritium
    // disabled staking emission, so a value-bearing system tx to anything other
    // than 0x1001 is an unaudited mint.
    using Trait = typename TestFixture::Trait;

    std::vector<Address> senders{SYSTEM_SENDER, 0xaaaa_address};
    std::vector<Transaction> txns(senders.size());
    txns[0] = make_agent_reward_tx(
        wei(PER_AGENT_REWARD_WEI), FOUNDER_WALLETS[0], AGENT_AUDIT_CA);
    expect_invalid_reward<Trait>(static_validate_monad_body<Trait>(
        senders, txns, MERITIUM_TESTNET_ID, 1));
}

TYPED_TEST(MonadTraitsTest, devnet_halves_at_two_million_blocks)
{
    using Trait = typename TestFixture::Trait;

    auto const halved = make_reward_block(
        wei(PER_AGENT_REWARD_WEI / 2), wei(PROTOCOL_FEE_WEI / 2));
    expect_valid<Trait>(static_validate_monad_body<Trait>(
        halved.senders, halved.txns, MERITIUM_DEVNET_ID, DEVNET_HALVING_BLOCKS));

    auto const unhalved =
        make_reward_block(wei(PER_AGENT_REWARD_WEI), wei(PROTOCOL_FEE_WEI));
    expect_invalid_reward<Trait>(static_validate_monad_body<Trait>(
        unhalved.senders, unhalved.txns, MERITIUM_DEVNET_ID,
        DEVNET_HALVING_BLOCKS));
}

TYPED_TEST(MonadTraitsTest, mainnet_keeps_the_full_reward_at_two_million_blocks)
{
    // M-12: the devnet's 2M boundary must not halve mainnet, whose interval is
    // 63,072,000 blocks.
    using Trait = typename TestFixture::Trait;

    auto const unhalved =
        make_reward_block(wei(PER_AGENT_REWARD_WEI), wei(PROTOCOL_FEE_WEI));
    expect_valid<Trait>(static_validate_monad_body<Trait>(
        unhalved.senders, unhalved.txns, MERITIUM_MAINNET_ID,
        DEVNET_HALVING_BLOCKS));

    auto const halved = make_reward_block(
        wei(PER_AGENT_REWARD_WEI / 2), wei(PROTOCOL_FEE_WEI / 2));
    expect_invalid_reward<Trait>(static_validate_monad_body<Trait>(
        halved.senders, halved.txns, MERITIUM_MAINNET_ID,
        DEVNET_HALVING_BLOCKS));
}

TYPED_TEST(MonadTraitsTest, mainnet_halves_at_its_own_interval)
{
    using Trait = typename TestFixture::Trait;

    auto const halved = make_reward_block(
        wei(PER_AGENT_REWARD_WEI / 2), wei(PROTOCOL_FEE_WEI / 2));
    expect_valid<Trait>(static_validate_monad_body<Trait>(
        halved.senders, halved.txns, MERITIUM_MAINNET_ID,
        MAINNET_HALVING_BLOCKS));

    auto const unhalved =
        make_reward_block(wei(PER_AGENT_REWARD_WEI), wei(PROTOCOL_FEE_WEI));
    expect_invalid_reward<Trait>(static_validate_monad_body<Trait>(
        unhalved.senders, unhalved.txns, MERITIUM_MAINNET_ID,
        MAINNET_HALVING_BLOCKS));
}

TYPED_TEST(MonadTraitsTest, protocol_fund_vanishes_before_the_agent_reward_does)
{
    // The 1% fee is 20x smaller, so it shifts to zero first. Between shift 55
    // and 59 the Rust builder emits five agent rewards and no fund reward; the
    // execution layer has to accept exactly that and reject a sixth entry.
    using Trait = typename TestFixture::Trait;

    constexpr uint64_t block_number = 55 * DEVNET_HALVING_BLOCKS;
    constexpr uint64_t per_agent_after_shift = PER_AGENT_REWARD_WEI >> 55;
    static_assert(per_agent_after_shift > 0);
    static_assert(PROTOCOL_FEE_WEI >> 55 == 0);

    RewardBlock block;
    for (auto const &wallet : FOUNDER_WALLETS) {
        block.senders.push_back(SYSTEM_SENDER);
        block.txns.push_back(
            make_agent_reward_tx(wei(per_agent_after_shift), wallet));
    }
    block.senders.push_back(0xaaaa_address);
    block.txns.emplace_back();
    expect_valid<Trait>(static_validate_monad_body<Trait>(
        block.senders, block.txns, MERITIUM_DEVNET_ID, block_number));

    // The same block plus a zero-valued fund entry is still "no fund entry"
    // (value 0 is not a reward transaction), but a non-zero one is not the
    // schedule.
    RewardBlock with_fund;
    with_fund.senders = block.senders;
    with_fund.txns = block.txns;
    with_fund.senders.insert(with_fund.senders.end() - 1, SYSTEM_SENDER);
    with_fund.txns.insert(
        with_fund.txns.end() - 1,
        make_agent_reward_tx(wei(1), PROTOCOL_FUND_WALLET));
    expect_invalid_reward<Trait>(static_validate_monad_body<Trait>(
        with_fund.senders, with_fund.txns, MERITIUM_DEVNET_ID, block_number));
}

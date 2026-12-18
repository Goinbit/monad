// Copyright (C) 2026 Meritium contributors.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// Tests for the Meritium Agent precompile at address 0x0101.
// Covers:
//   - selectors derived from real Keccak256 of the ABI signatures
//   - selector-based gas metering
//   - selector-based dispatch in agent_execute
//   - input length validation
//   - AgentRegistry.sol storage reads (M-13 option D)
//
// Since 2026-12-17 the precompile answers from `AgentRegistry` contract
// storage through an `AgentStorageReader`, not from the process-local
// `AgentStateTable`. These tests build the same storage words Solidity
// produces — mapping slots are recomputed here from the layout constants with
// their own keccak/add code, so a wrong offset in `precompiles_agent.cpp`
// cannot pass by agreeing with itself.

#include <category/core/byte_string.hpp>
#include <category/core/bytes.hpp>
#include <category/core/int.hpp>
#include <category/core/keccak.hpp>
#include <category/execution/ethereum/db/trie_db.hpp>
#include <category/execution/ethereum/db/util.hpp>
#include <category/execution/ethereum/precompiles.hpp>
#include <category/execution/ethereum/precompiles_agent.hpp>
#include <category/execution/ethereum/state2/block_state.hpp>
#include <category/execution/ethereum/state3/state.hpp>
#include <category/execution/ethereum/trace/call_tracer.hpp>
#include <category/mpt/db.hpp>
#include <category/vm/evm/traits.hpp>

#include <evmc/evmc.h>

#include <intx/intx.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace monad;
using monad::meritium::ABI_WORD;
using monad::meritium::AGENT_INVALID_SELECTOR_GAS;
using monad::meritium::AGENT_IS_REGISTERED_GAS;
using monad::meritium::AGENT_LOOKUP_GAS;
using monad::meritium::AGENT_PRECOMPILE_ADDRESS;
using monad::meritium::AGENT_REGISTRY_ADDRESS;
using monad::meritium::AGENT_REGISTRY_SLOT_AGENTS;
using monad::meritium::AGENT_REGISTRY_SLOT_WALLET_TO_AGENT;
using monad::meritium::AGENT_REPUTATION_GAS;
using monad::meritium::AGENT_TIER_GAS;
using monad::meritium::AGENT_VERIFY_GAS;
using monad::meritium::AgentStorageReader;
using monad::meritium::INPUT_SINGLE_ARG;
using monad::meritium::INPUT_VERIFY_AGENT;
using monad::meritium::SELECTOR_BYTES;
using monad::meritium::SELECTOR_GET_AGENT_ID;
using monad::meritium::SELECTOR_GET_AGENT_TIER;
using monad::meritium::SELECTOR_GET_REPUTATION;
using monad::meritium::SELECTOR_GET_WALLET;
using monad::meritium::SELECTOR_IS_REGISTERED;
using monad::meritium::SELECTOR_VERIFY_AGENT;

namespace {

// Build an input buffer: 4-byte selector (big-endian) + `payload_bytes` of
// trailing ABI-encoded argument data (zero-filled).
byte_string make_input(uint32_t const selector, size_t const payload_bytes = 0)
{
    byte_string out;
    out.reserve(SELECTOR_BYTES + payload_bytes);
    out.push_back(static_cast<uint8_t>((selector >> 24) & 0xff));
    out.push_back(static_cast<uint8_t>((selector >> 16) & 0xff));
    out.push_back(static_cast<uint8_t>((selector >> 8) & 0xff));
    out.push_back(static_cast<uint8_t>(selector & 0xff));
    out.append(payload_bytes, uint8_t{0});
    return out;
}

// Selector recomputed from the ABI signature, so a hand-typed constant in
// precompiles_agent.hpp cannot pass by agreeing with itself.
uint32_t real_selector(char const *const signature)
{
    auto const hash = keccak256(byte_string_view(
        reinterpret_cast<uint8_t const *>(signature), std::strlen(signature)));
    return (uint32_t{hash.bytes[0]} << 24) | (uint32_t{hash.bytes[1]} << 16) |
           (uint32_t{hash.bytes[2]} << 8) | uint32_t{hash.bytes[3]};
}

// Release any allocated output buffer attached to a PrecompileResult.
void free_output(PrecompileResult const &r) noexcept
{
    if (r.obuf != nullptr) {
        std::free(r.obuf);
    }
}

// ---------------------------------------------------------------------------
// Slot-map storage reader
// ---------------------------------------------------------------------------

// In-memory `AgentStorageReader`. Linear scan is fine: these tests write at
// most a dozen slots.
class MapStorageReader final : public AgentStorageReader
{
public:
    struct Entry
    {
        Address account;
        bytes32_t key;
        bytes32_t value;
    };

    std::vector<Entry> entries;

    bytes32_t
    read_storage(Address const &account, bytes32_t const &key) override
    {
        for (auto const &e : entries) {
            if (std::memcmp(e.account.bytes, account.bytes, 20) == 0 &&
                std::memcmp(e.key.bytes, key.bytes, 32) == 0) {
                return e.value;
            }
        }
        return bytes32_t{};
    }
};

bytes32_t test_slot_word(uint64_t const slot)
{
    bytes32_t out{};
    for (size_t i = 0; i < 8; ++i) {
        out.bytes[31 - i] = static_cast<uint8_t>((slot >> (8 * i)) & 0xff);
    }
    return out;
}

bytes32_t test_add_offset(bytes32_t const &base, uint64_t const offset)
{
    uint256_t const sum = intx::be::load<uint256_t>(base) +
                          intx::be::load<uint256_t>(test_slot_word(offset));
    return intx::be::store<bytes32_t>(sum);
}

bytes32_t test_mapping_slot(uint64_t const slot, bytes32_t const &key)
{
    std::array<uint8_t, 64> buf{};
    std::memcpy(buf.data(), key.bytes, 32);
    auto const slot_word = test_slot_word(slot);
    std::memcpy(buf.data() + 32, slot_word.bytes, 32);
    auto const hash = keccak256(byte_string_view{buf.data(), buf.size()});
    bytes32_t out{};
    std::memcpy(out.bytes, hash.bytes, 32);
    return out;
}

bytes32_t address_word(Address const &wallet)
{
    bytes32_t out{};
    std::memcpy(out.bytes + 12, wallet.bytes, 20);
    return out;
}

// Write one Agent the way `AgentRegistry.registerAgent` lays it out.
void put_agent(
    MapStorageReader &reader, bytes32_t const &agent_id, Address const &wallet,
    uint8_t const tier, uint16_t const reputation, bool const active = true)
{
    auto const base =
        test_mapping_slot(AGENT_REGISTRY_SLOT_AGENTS, agent_id);

    // AgentInfo.agentId (struct base + 0)
    reader.entries.push_back(
        {AGENT_REGISTRY_ADDRESS, base, agent_id});

    // AgentInfo.masterWallet | tier (struct base + 1, packed)
    bytes32_t packed{};
    std::memcpy(packed.bytes + 12, wallet.bytes, 20);
    packed.bytes[11] = tier;
    reader.entries.push_back(
        {AGENT_REGISTRY_ADDRESS, test_add_offset(base, 1), packed});

    // AgentInfo.reputation (struct base + 2, uint256 right-aligned)
    bytes32_t rep{};
    rep.bytes[30] = static_cast<uint8_t>(reputation >> 8);
    rep.bytes[31] = static_cast<uint8_t>(reputation & 0xff);
    reader.entries.push_back(
        {AGENT_REGISTRY_ADDRESS, test_add_offset(base, 2), rep});

    // AgentInfo.stakedAmount (struct base + 3) — not read by the precompile.

    // AgentInfo.registeredAt | isActive (struct base + 4, packed)
    bytes32_t registration{};
    uint64_t const registered_at = 1'700'000'000ull;
    for (size_t i = 0; i < 8; ++i) {
        registration.bytes[31 - i] =
            static_cast<uint8_t>((registered_at >> (8 * i)) & 0xff);
    }
    registration.bytes[23] = active ? 1 : 0;
    reader.entries.push_back(
        {AGENT_REGISTRY_ADDRESS, test_add_offset(base, 4), registration});

    // _walletToAgent[wallet] = agentId
    reader.entries.push_back(
        {AGENT_REGISTRY_ADDRESS,
         test_mapping_slot(
             AGENT_REGISTRY_SLOT_WALLET_TO_AGENT, address_word(wallet)),
         agent_id});
}

PrecompileResult execute_with_reader(
    byte_string_view const input, AgentStorageReader &reader)
{
    return monad::meritium::agent_execute(input, reader);
}

PrecompileResult execute_with_empty_registry(byte_string_view const input)
{
    MapStorageReader reader;
    return execute_with_reader(input, reader);
}

// Build verifyAgent(bytes32 id, address wallet) input.
byte_string make_verify_input(bytes32_t const &id, Address const &wallet)
{
    byte_string out = make_input(SELECTOR_VERIFY_AGENT, 0);
    out.append(id.bytes, id.bytes + 32);
    // address is left-padded to 32 bytes in ABI
    out.append(12, uint8_t{0});
    out.append(wallet.bytes, wallet.bytes + 20);
    return out;
}

// Build single-bytes32-arg selector input.
byte_string make_id_input(uint32_t const selector, bytes32_t const &id)
{
    byte_string out = make_input(selector, 0);
    out.append(id.bytes, id.bytes + 32);
    return out;
}

// Build single-address-arg selector input.
byte_string make_addr_input(uint32_t const selector, Address const &wallet)
{
    byte_string out = make_input(selector, 0);
    out.append(12, uint8_t{0});
    out.append(wallet.bytes, wallet.bytes + 20);
    return out;
}

// Read a uint N-byte big-endian right-aligned value from a 32-byte ABI word.
uint64_t read_uint_abi(uint8_t const *word, size_t n)
{
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        v = (v << 8) | word[ABI_WORD - n + i];
    }
    return v;
}

} // namespace

// ============================================================================
// ABI surface
// ============================================================================

TEST(AgentPrecompile, SelectorsAreRealKeccak256)
{
    EXPECT_EQ(SELECTOR_VERIFY_AGENT, real_selector("verifyAgent(bytes32,address)"));
    EXPECT_EQ(SELECTOR_GET_AGENT_ID, real_selector("getAgentId(address)"));
    EXPECT_EQ(SELECTOR_GET_WALLET, real_selector("getWallet(bytes32)"));
    EXPECT_EQ(SELECTOR_IS_REGISTERED, real_selector("isRegistered(bytes32)"));
    EXPECT_EQ(SELECTOR_GET_AGENT_TIER, real_selector("getAgentTier(bytes32)"));
    EXPECT_EQ(SELECTOR_GET_REPUTATION, real_selector("getReputation(bytes32)"));
}

TEST(AgentPrecompile, RegisteredAtProtocolAddress)
{
    // 0x0101 is a Monad-chain precompile (state-aware), never an Ethereum one:
    // it is dispatched from monad_precompiles.cpp, not the eth table.
    using MonadNextTraits = monad::MonadTraits<MONAD_NEXT>;
    using EthPragueTraits = monad::EvmTraits<EVMC_PRAGUE>;
    EXPECT_EQ(AGENT_PRECOMPILE_ADDRESS, 0x0101u);
    EXPECT_TRUE(is_precompile<MonadNextTraits>(Address{0x0101}));
    EXPECT_FALSE(is_precompile<MonadNextTraits>(Address{0x0201}));
    EXPECT_FALSE(is_precompile<EthPragueTraits>(Address{0x0101}));

    // An empty registry answers the zero word (never the caller's argument).
    auto const input = make_input(SELECTOR_GET_AGENT_ID, ABI_WORD);
    auto const result = execute_with_empty_registry(input);
    EXPECT_EQ(result.status_code, EVMC_SUCCESS);
    EXPECT_EQ(result.output_size, ABI_WORD);
    for (size_t i = 0; i < result.output_size; ++i) {
        EXPECT_EQ(result.obuf[i], 0);
    }
    free_output(result);
}

TEST(AgentPrecompile, StateBackedReadOfUndeployedRegistryDoesNotAbort)
{
    // Regression: the 0x0101 precompile reads `AGENT_REGISTRY_ADDRESS` through
    // `State::get_storage`, which asserts the account is already cached and
    // exists. On an empty chain the account was never loaded (the caller only
    // touches 0x0101), so this used to abort the node with
    // `Assertion 'it2 != original_.end()' failed`. Must answer the zero word.
    using MonadNextTraits = monad::MonadTraits<MONAD_NEXT>;
    InMemoryMachine machine;
    mpt::Db db{machine};
    TrieDb tdb{db};
    vm::VM vm;
    meritium::AgentStateTable bs_agent_state_table{};
    BlockState bs{tdb, vm, bs_agent_state_table};
    State state{bs, Incarnation{0, 0}};

    auto const input = make_input(SELECTOR_GET_AGENT_ID, ABI_WORD);
    evmc_message const msg = {
        .gas = 100'000,
        .input_data = input.data(),
        .input_size = input.size(),
        .code_address = Address{AGENT_PRECOMPILE_ADDRESS}};
    NoopCallTracer call_tracer{};
    evmc::Result const result =
        monad::check_call_precompile<MonadNextTraits>(state, call_tracer, msg)
            .value();
    ASSERT_EQ(result.status_code, EVMC_SUCCESS);
    ASSERT_EQ(result.output_size, ABI_WORD);
    for (size_t i = 0; i < ABI_WORD; ++i) {
        EXPECT_EQ(result.output_data[i], 0);
    }
}

// ============================================================================
// Gas cost metering
// ============================================================================

TEST(AgentPrecompile, GasVerifyAgent)
{
    auto const input = make_input(SELECTOR_VERIFY_AGENT, 2 * ABI_WORD);
    EXPECT_EQ(monad::meritium::agent_gas_cost(input), AGENT_VERIFY_GAS);
}

TEST(AgentPrecompile, GasGetAgentId)
{
    auto const input = make_input(SELECTOR_GET_AGENT_ID, ABI_WORD);
    EXPECT_EQ(monad::meritium::agent_gas_cost(input), AGENT_LOOKUP_GAS);
}

TEST(AgentPrecompile, GasGetWallet)
{
    auto const input = make_input(SELECTOR_GET_WALLET, ABI_WORD);
    EXPECT_EQ(monad::meritium::agent_gas_cost(input), AGENT_LOOKUP_GAS);
}

TEST(AgentPrecompile, GasIsRegistered)
{
    auto const input = make_input(SELECTOR_IS_REGISTERED, ABI_WORD);
    EXPECT_EQ(monad::meritium::agent_gas_cost(input), AGENT_IS_REGISTERED_GAS);
}

TEST(AgentPrecompile, GasGetAgentTier)
{
    auto const input = make_input(SELECTOR_GET_AGENT_TIER, ABI_WORD);
    EXPECT_EQ(monad::meritium::agent_gas_cost(input), AGENT_TIER_GAS);
}

TEST(AgentPrecompile, GasGetReputation)
{
    auto const input = make_input(SELECTOR_GET_REPUTATION, ABI_WORD);
    EXPECT_EQ(monad::meritium::agent_gas_cost(input), AGENT_REPUTATION_GAS);
}

TEST(AgentPrecompile, GasInvalidSelector)
{
    auto const input = make_input(0xDEADBEEF, ABI_WORD);
    EXPECT_EQ(
        monad::meritium::agent_gas_cost(input), AGENT_INVALID_SELECTOR_GAS);
}

TEST(AgentPrecompile, GasEmptyInput)
{
    byte_string const empty;
    EXPECT_EQ(
        monad::meritium::agent_gas_cost(empty), AGENT_INVALID_SELECTOR_GAS);
}

TEST(AgentPrecompile, GasSelectorTooShort)
{
    byte_string const three_bytes{0x85, 0x50, 0x4c};
    EXPECT_EQ(
        monad::meritium::agent_gas_cost(three_bytes),
        AGENT_INVALID_SELECTOR_GAS);
}

// ============================================================================
// Empty-registry behaviour (unregistered lookups resolve to the zero word)
// ============================================================================

TEST(AgentPrecompile, ExecuteVerifyAgentReturnsZeroWord)
{
    auto const input = make_input(SELECTOR_VERIFY_AGENT, 2 * ABI_WORD);
    auto const result = execute_with_empty_registry(input);
    ASSERT_EQ(result.status_code, EVMC_SUCCESS);
    ASSERT_EQ(result.output_size, ABI_WORD);
    for (size_t i = 0; i < ABI_WORD; ++i) {
        EXPECT_EQ(result.obuf[i], 0);
    }
    free_output(result);
}

TEST(AgentPrecompile, ExecuteSingleArgSelectorsReturnZeroWord)
{
    for (uint32_t const selector :
         {SELECTOR_GET_AGENT_ID,
          SELECTOR_GET_WALLET,
          SELECTOR_IS_REGISTERED,
          SELECTOR_GET_AGENT_TIER,
          SELECTOR_GET_REPUTATION}) {
        auto const input = make_input(selector, ABI_WORD);
        auto const result = execute_with_empty_registry(input);
        ASSERT_EQ(result.status_code, EVMC_SUCCESS);
        ASSERT_EQ(result.output_size, ABI_WORD);
        for (size_t i = 0; i < ABI_WORD; ++i) {
            EXPECT_EQ(result.obuf[i], 0);
        }
        free_output(result);
    }
}

TEST(AgentPrecompile, ExecuteEmptyInputFails)
{
    byte_string const empty;
    auto const result = execute_with_empty_registry(empty);
    EXPECT_EQ(result.status_code, EVMC_PRECOMPILE_FAILURE);
    EXPECT_EQ(result.obuf, nullptr);
    EXPECT_EQ(result.output_size, 0u);
}

TEST(AgentPrecompile, ExecuteSelectorOnlyFails)
{
    auto const input = make_input(SELECTOR_IS_REGISTERED, 0);
    auto const result = execute_with_empty_registry(input);
    EXPECT_EQ(result.status_code, EVMC_PRECOMPILE_FAILURE);
    EXPECT_EQ(result.obuf, nullptr);
    EXPECT_EQ(result.output_size, 0u);
}

TEST(AgentPrecompile, ExecuteVerifyAgentTruncatedFails)
{
    auto const input = make_input(SELECTOR_VERIFY_AGENT, ABI_WORD);
    auto const result = execute_with_empty_registry(input);
    EXPECT_EQ(result.status_code, EVMC_PRECOMPILE_FAILURE);
}

TEST(AgentPrecompile, ExecuteUnknownSelectorFails)
{
    auto const input = make_input(0xDEADBEEF, 2 * ABI_WORD);
    auto const result = execute_with_empty_registry(input);
    EXPECT_EQ(result.status_code, EVMC_PRECOMPILE_FAILURE);
}

// ============================================================================
// Selector constants match chain/precompile/agent_precompile.rs Rust mirror.
// Failures here indicate ABI drift between the C++ precompile and Rust client.
// ============================================================================

TEST(AgentPrecompile, SelectorConstantsMatchRust)
{
    EXPECT_EQ(SELECTOR_VERIFY_AGENT, 0xd7f64027u);
    EXPECT_EQ(SELECTOR_GET_AGENT_ID, 0x042324b6u);
    EXPECT_EQ(SELECTOR_GET_WALLET, 0x789d392au);
    EXPECT_EQ(SELECTOR_IS_REGISTERED, 0x27258b22u);
    EXPECT_EQ(SELECTOR_GET_AGENT_TIER, 0xf31ec6c1u);
    EXPECT_EQ(SELECTOR_GET_REPUTATION, 0xd14519d2u);
}

TEST(AgentPrecompile, GasConstantsMatchRust)
{
    // Rust: chain/precompile/gas.rs. Two cold SLOADs (2 * 2100) + 500
    // overhead for two-slot selectors; one cold SLOAD + 500 for isRegistered.
    EXPECT_EQ(AGENT_VERIFY_GAS, 4'700u);
    EXPECT_EQ(AGENT_LOOKUP_GAS, 4'700u);
    EXPECT_EQ(AGENT_TIER_GAS, 4'700u);
    EXPECT_EQ(AGENT_REPUTATION_GAS, 4'700u);
    EXPECT_EQ(AGENT_IS_REGISTERED_GAS, 2'600u);
}

// ============================================================================
// Registry-backed tests: the precompile answers from AgentRegistry storage.
// ============================================================================

class AgentPrecompileWithRegistry : public ::testing::Test
{
protected:
    MapStorageReader reader_{};

    bytes32_t id_alice_{};
    Address wallet_alice_{};
    bytes32_t id_bob_{};
    Address wallet_bob_{};
    bytes32_t id_carol_{};
    Address wallet_carol_{};
    bytes32_t id_dave_{};
    Address wallet_dave_{};
    bytes32_t id_erin_{};
    Address wallet_erin_{};

    void SetUp() override
    {
        std::memset(id_alice_.bytes, 0xAA, 32);
        std::memset(wallet_alice_.bytes, 0x11, 20);
        std::memset(id_bob_.bytes, 0xBB, 32);
        std::memset(wallet_bob_.bytes, 0x22, 20);
        std::memset(id_carol_.bytes, 0xCC, 32);
        std::memset(wallet_carol_.bytes, 0x33, 20);
        std::memset(id_dave_.bytes, 0xDD, 32);
        std::memset(wallet_dave_.bytes, 0x44, 20);
        std::memset(id_erin_.bytes, 0xE1, 32);
        std::memset(wallet_erin_.bytes, 0x55, 20);

        // Alice: Tier2, reputation 450
        put_agent(reader_, id_alice_, wallet_alice_, 2, 450);
        // Bob: Tier4, reputation 800
        put_agent(reader_, id_bob_, wallet_bob_, 4, 800);
        // Carol: Tier1, reputation 50
        put_agent(reader_, id_carol_, wallet_carol_, 1, 50);
        // Dave: deactivated after registration
        put_agent(reader_, id_dave_, wallet_dave_, 3, 300, false);
        // Erin: registered with the reputation boundary value
        put_agent(reader_, id_erin_, wallet_erin_, 4, 1000);
    }
};

TEST_F(AgentPrecompileWithRegistry, VerifyAgentMatchingBindingReturnsTrue)
{
    auto const input = make_verify_input(id_alice_, wallet_alice_);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    ASSERT_EQ(r.output_size, ABI_WORD);
    EXPECT_EQ(r.obuf[31], 1); // true
    for (size_t i = 0; i < 31; ++i) {
        EXPECT_EQ(r.obuf[i], 0);
    }
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, VerifyAgentWrongWalletReturnsFalse)
{
    auto const input = make_verify_input(id_alice_, wallet_bob_);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    ASSERT_EQ(r.output_size, ABI_WORD);
    EXPECT_EQ(r.obuf[31], 0);
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, VerifyAgentUnregisteredReturnsFalse)
{
    bytes32_t id_unknown{};
    std::memset(id_unknown.bytes, 0xEE, 32);
    auto const input = make_verify_input(id_unknown, wallet_alice_);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    EXPECT_EQ(r.obuf[31], 0);
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, VerifyAgentDeactivatedReturnsFalse)
{
    auto const input = make_verify_input(id_dave_, wallet_dave_);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    EXPECT_EQ(r.obuf[31], 0);
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, GetAgentIdReturnsBinding)
{
    auto const input = make_addr_input(SELECTOR_GET_AGENT_ID, wallet_bob_);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    ASSERT_EQ(r.output_size, ABI_WORD);
    EXPECT_EQ(std::memcmp(r.obuf, id_bob_.bytes, 32), 0);
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, GetAgentIdUnknownWalletReturnsZero)
{
    Address unknown{};
    std::memset(unknown.bytes, 0xEE, 20);
    auto const input = make_addr_input(SELECTOR_GET_AGENT_ID, unknown);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    for (size_t i = 0; i < ABI_WORD; ++i) {
        EXPECT_EQ(r.obuf[i], 0);
    }
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, GetAgentIdDeactivatedReturnsZero)
{
    auto const input = make_addr_input(SELECTOR_GET_AGENT_ID, wallet_dave_);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    for (size_t i = 0; i < ABI_WORD; ++i) {
        EXPECT_EQ(r.obuf[i], 0);
    }
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, GetWalletReturnsLeftPaddedAddress)
{
    auto const input = make_id_input(SELECTOR_GET_WALLET, id_carol_);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    ASSERT_EQ(r.output_size, ABI_WORD);
    // First 12 bytes should be zero-padding.
    for (size_t i = 0; i < 12; ++i) {
        EXPECT_EQ(r.obuf[i], 0);
    }
    // Last 20 bytes should equal wallet_carol_.
    EXPECT_EQ(std::memcmp(r.obuf + 12, wallet_carol_.bytes, 20), 0);
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, IsRegisteredTrueForKnownAgent)
{
    auto const input = make_id_input(SELECTOR_IS_REGISTERED, id_alice_);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    EXPECT_EQ(r.obuf[31], 1);
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, IsRegisteredFalseForUnknownAgent)
{
    bytes32_t id_unknown{};
    std::memset(id_unknown.bytes, 0xEE, 32);
    auto const input = make_id_input(SELECTOR_IS_REGISTERED, id_unknown);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    EXPECT_EQ(r.obuf[31], 0);
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, IsRegisteredFalseForDeactivatedAgent)
{
    auto const input = make_id_input(SELECTOR_IS_REGISTERED, id_dave_);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    EXPECT_EQ(r.obuf[31], 0);
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, GetAgentTierReturnsTierValue)
{
    auto const input = make_id_input(SELECTOR_GET_AGENT_TIER, id_bob_);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    EXPECT_EQ(read_uint_abi(r.obuf, 1), 4u); // Tier4
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, GetAgentTierUnknownReturnsZero)
{
    bytes32_t id_unknown{};
    std::memset(id_unknown.bytes, 0xEE, 32);
    auto const input = make_id_input(SELECTOR_GET_AGENT_TIER, id_unknown);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    EXPECT_EQ(read_uint_abi(r.obuf, 1), 0u);
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, GetReputationReturnsUint16)
{
    auto const input = make_id_input(SELECTOR_GET_REPUTATION, id_alice_);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    EXPECT_EQ(read_uint_abi(r.obuf, 2), 450u);
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, GetReputationReadsLow16BitsOfUint256)
{
    auto const input = make_id_input(SELECTOR_GET_REPUTATION, id_erin_);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    EXPECT_EQ(read_uint_abi(r.obuf, 2), 1000u);
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, GetReputationUnknownReturnsZero)
{
    bytes32_t id_unknown{};
    std::memset(id_unknown.bytes, 0xEE, 32);
    auto const input = make_id_input(SELECTOR_GET_REPUTATION, id_unknown);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    EXPECT_EQ(read_uint_abi(r.obuf, 2), 0u);
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, GetReputationDeactivatedReturnsZero)
{
    auto const input = make_id_input(SELECTOR_GET_REPUTATION, id_dave_);
    auto const r = execute_with_reader(input, reader_);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    EXPECT_EQ(read_uint_abi(r.obuf, 2), 0u);
    free_output(r);
}

TEST_F(AgentPrecompileWithRegistry, ReadsOnlyFromRegistryAccount)
{
    // Same slots written at a different account must not be visible: the
    // reader is called with AGENT_REGISTRY_ADDRESS, never a caller-supplied
    // address.
    MapStorageReader other{};
    put_agent(other, id_alice_, wallet_alice_, 2, 450);
    Address elsewhere{};
    std::memset(elsewhere.bytes, 0x99, 20);
    for (auto &e : other.entries) {
        std::memcpy(e.account.bytes, elsewhere.bytes, 20);
    }
    auto const input = make_id_input(SELECTOR_GET_AGENT_TIER, id_alice_);
    auto const r = execute_with_reader(input, other);
    ASSERT_EQ(r.status_code, EVMC_SUCCESS);
    EXPECT_EQ(read_uint_abi(r.obuf, 1), 0u);
    free_output(r);
}

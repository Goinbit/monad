// Copyright (C) 2026 Meritium contributors.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

#include <category/execution/ethereum/precompiles_agent.hpp>

#include <category/core/assert.h>
#include <category/core/byte_string.hpp>
#include <category/core/bytes.hpp>
#include <category/core/int.hpp>
#include <category/core/keccak.hpp>
#include <category/execution/ethereum/agent_state.hpp>
#include <category/execution/ethereum/core/address.hpp>

#include <intx/intx.hpp>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <optional>

MONAD_NAMESPACE_BEGIN
namespace meritium {

namespace {

// Big-endian read of the 4-byte selector. Caller guarantees size >= 4.
constexpr uint32_t read_selector(byte_string_view const input) noexcept
{
    return (static_cast<uint32_t>(input[0]) << 24) |
           (static_cast<uint32_t>(input[1]) << 16) |
           (static_cast<uint32_t>(input[2]) << 8) |
           static_cast<uint32_t>(input[3]);
}

// Read an ABI-encoded bytes32 starting at `offset`. Caller guarantees input
// has at least `offset + 32` bytes.
bytes32_t read_bytes32_abi(byte_string_view const input, size_t const offset)
{
    bytes32_t out;
    std::memcpy(out.bytes, input.data() + offset, 32);
    return out;
}

// Read an ABI-encoded address starting at `offset`. Address is stored in the
// last 20 bytes of a 32-byte ABI word (left-padded with 12 zero bytes).
Address read_address_abi(byte_string_view const input, size_t const offset)
{
    Address out;
    std::memcpy(out.bytes, input.data() + offset + 12, 20);
    return out;
}

// ABI-encode an address as a 32-byte word (left-padded).
bytes32_t address_to_word(Address const &value) noexcept
{
    bytes32_t out;
    std::memcpy(out.bytes + 12, value.bytes, 20);
    return out;
}

// Allocate a 32-byte ABI word. Caller (EVM host) frees.
uint8_t *alloc_word() noexcept
{
    auto *const buf = static_cast<uint8_t *>(std::malloc(ABI_WORD));
    if (buf != nullptr) {
        std::memset(buf, 0, ABI_WORD);
    }
    return buf;
}

PrecompileResult make_zero_result() noexcept
{
    auto *const buf = alloc_word();
    if (MONAD_UNLIKELY(buf == nullptr)) {
        return PrecompileResult::failure();
    }
    return {EVMC_SUCCESS, buf, ABI_WORD};
}

// Encode a bool as a 32-byte ABI word.
PrecompileResult make_bool_result(bool const value) noexcept
{
    auto *const buf = alloc_word();
    if (MONAD_UNLIKELY(buf == nullptr)) {
        return PrecompileResult::failure();
    }
    if (value) {
        buf[31] = 0x01;
    }
    return {EVMC_SUCCESS, buf, ABI_WORD};
}

// Encode a bytes32 as a 32-byte ABI word (identity encoding).
PrecompileResult make_bytes32_result(bytes32_t const &value) noexcept
{
    auto *const buf = alloc_word();
    if (MONAD_UNLIKELY(buf == nullptr)) {
        return PrecompileResult::failure();
    }
    std::memcpy(buf, value.bytes, 32);
    return {EVMC_SUCCESS, buf, ABI_WORD};
}

// Encode a 20-byte address as a 32-byte ABI word (left-padded with zeros).
PrecompileResult make_address_result(Address const &value) noexcept
{
    auto *const buf = alloc_word();
    if (MONAD_UNLIKELY(buf == nullptr)) {
        return PrecompileResult::failure();
    }
    std::memcpy(buf + 12, value.bytes, 20);
    return {EVMC_SUCCESS, buf, ABI_WORD};
}

// Encode a small integer as a 32-byte ABI word (right-aligned big-endian).
// Template accepts uint8_t / uint16_t / uint64_t etc.
template <typename Int>
PrecompileResult make_uint_result(Int const value) noexcept
{
    auto *const buf = alloc_word();
    if (MONAD_UNLIKELY(buf == nullptr)) {
        return PrecompileResult::failure();
    }
    static_assert(sizeof(Int) <= ABI_WORD);
    for (size_t i = 0; i < sizeof(Int); ++i) {
        buf[ABI_WORD - 1 - i] =
            static_cast<uint8_t>((value >> (8 * i)) & 0xff);
    }
    return {EVMC_SUCCESS, buf, ABI_WORD};
}

// ---------------------------------------------------------------------------
// AgentRegistry.sol storage addressing
// ---------------------------------------------------------------------------

// Big-endian 32-byte word holding `slot` in the low 8 bytes.
bytes32_t slot_word(uint64_t const slot) noexcept
{
    bytes32_t out;
    for (size_t i = 0; i < sizeof(slot); ++i) {
        out.bytes[31 - i] = static_cast<uint8_t>((slot >> (8 * i)) & 0xff);
    }
    return out;
}

// `base + offset` as a 256-bit big-endian slot number.
bytes32_t add_offset(bytes32_t const &base, uint64_t const offset) noexcept
{
    uint256_t const sum = intx::be::load<uint256_t>(base) +
                          intx::be::load<uint256_t>(slot_word(offset));
    return intx::be::store<bytes32_t>(sum);
}

// Solidity mapping slot: keccak256(abi.encode(key) ++ abi.encode(slot)).
bytes32_t mapping_slot(uint64_t const slot, bytes32_t const &key) noexcept
{
    uint8_t buf[64];
    std::memcpy(buf, key.bytes, 32);
    auto const slot_be = slot_word(slot);
    std::memcpy(buf + 32, slot_be.bytes, 32);
    auto const hash = keccak256(byte_string_view{buf, sizeof(buf)});
    bytes32_t out;
    std::memcpy(out.bytes, hash.bytes, 32);
    return out;
}

bool is_zero_word(bytes32_t const &word) noexcept
{
    uint8_t zero = 0;
    for (size_t i = 0; i < 32; ++i) {
        zero |= word.bytes[i];
    }
    return zero == 0;
}

// `AgentInfo.registeredAt` (uint64, bytes 24..32) and `isActive` (bool, byte
// 23) share one word. `registerAgent` always writes both, so a zero
// `registeredAt` or a false `isActive` means "not a live Agent".
bool registration_word_is_active(bytes32_t const &word) noexcept
{
    if (word.bytes[AGENT_IS_ACTIVE_BYTE] == 0) {
        return false;
    }
    for (size_t i = AGENT_REGISTERED_AT_BYTE_OFFSET; i < ABI_WORD; ++i) {
        if (word.bytes[i] != 0) {
            return true;
        }
    }
    return false;
}

bytes32_t read_registration_word(
    AgentStorageReader &reader, bytes32_t const &base) noexcept
{
    return reader.read_storage(
        AGENT_REGISTRY_ADDRESS,
        add_offset(base, AGENT_INFO_OFFSET_REGISTRATION));
}

// The packed `masterWallet | tier` word: address in bytes 12..32, tier in the
// byte immediately above it.
struct WalletTier
{
    Address wallet{};
    uint8_t tier{0};
};

WalletTier decode_wallet_tier(bytes32_t const &word) noexcept
{
    WalletTier out;
    std::memcpy(out.wallet.bytes, word.bytes + AGENT_WALLET_BYTE_OFFSET, 20);
    out.tier = word.bytes[AGENT_TIER_BYTE];
    return out;
}

uint16_t decode_reputation(bytes32_t const &word) noexcept
{
    // uint256 right-aligned: the low 16 bits live in bytes 30..32.
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(word.bytes[30]) << 8) |
        static_cast<uint16_t>(word.bytes[31]));
}

bytes32_t agent_base_slot(bytes32_t const &agent_id) noexcept
{
    return mapping_slot(AGENT_REGISTRY_SLOT_AGENTS, agent_id);
}

bytes32_t wallet_index_slot(Address const &wallet) noexcept
{
    return mapping_slot(AGENT_REGISTRY_SLOT_WALLET_TO_AGENT, address_to_word(wallet));
}

} // namespace

uint64_t agent_gas_cost(byte_string_view const input)
{
    if (input.size() < SELECTOR_BYTES) {
        return AGENT_INVALID_SELECTOR_GAS;
    }
    switch (read_selector(input)) {
        case SELECTOR_VERIFY_AGENT:
            return AGENT_VERIFY_GAS;
        case SELECTOR_GET_AGENT_ID:
        case SELECTOR_GET_WALLET:
            return AGENT_LOOKUP_GAS;
        case SELECTOR_IS_REGISTERED:
            return AGENT_IS_REGISTERED_GAS;
        case SELECTOR_GET_AGENT_TIER:
            return AGENT_TIER_GAS;
        case SELECTOR_GET_REPUTATION:
            return AGENT_REPUTATION_GAS;
        default:
            return AGENT_INVALID_SELECTOR_GAS;
    }
}

PrecompileResult agent_execute(
    byte_string_view const input, AgentStorageReader &reader)
{
    if (input.size() < SELECTOR_BYTES) {
        return PrecompileResult::failure();
    }

    switch (uint32_t const selector = read_selector(input); selector) {
        case SELECTOR_VERIFY_AGENT: {
            if (input.size() < INPUT_VERIFY_AGENT) {
                return PrecompileResult::failure();
            }
            auto const agent_id = read_bytes32_abi(input, SELECTOR_BYTES);
            auto const wallet =
                read_address_abi(input, SELECTOR_BYTES + ABI_WORD);
            // `_walletToAgent[wallet]` is the authoritative binding; the
            // registry refuses to bind one wallet to two Agents.
            auto const bound = reader.read_storage(
                AGENT_REGISTRY_ADDRESS, wallet_index_slot(wallet));
            if (std::memcmp(bound.bytes, agent_id.bytes, 32) != 0) {
                return make_bool_result(false);
            }
            return make_bool_result(registration_word_is_active(
                read_registration_word(reader, agent_base_slot(agent_id))));
        }

        case SELECTOR_GET_AGENT_ID: {
            if (input.size() < INPUT_SINGLE_ARG) {
                return PrecompileResult::failure();
            }
            auto const wallet = read_address_abi(input, SELECTOR_BYTES);
            auto const bound = reader.read_storage(
                AGENT_REGISTRY_ADDRESS, wallet_index_slot(wallet));
            if (is_zero_word(bound)) {
                return make_zero_result();
            }
            // A deactivated Agent keeps its reverse-index entry, so confirm
            // the forward record is still live before answering.
            if (!registration_word_is_active(
                    read_registration_word(reader, agent_base_slot(bound)))) {
                return make_zero_result();
            }
            return make_bytes32_result(bound);
        }

        case SELECTOR_GET_WALLET: {
            if (input.size() < INPUT_SINGLE_ARG) {
                return PrecompileResult::failure();
            }
            auto const agent_id = read_bytes32_abi(input, SELECTOR_BYTES);
            auto const base = agent_base_slot(agent_id);
            if (!registration_word_is_active(
                    read_registration_word(reader, base))) {
                return make_zero_result();
            }
            return make_address_result(
                decode_wallet_tier(
                    reader.read_storage(
                        AGENT_REGISTRY_ADDRESS,
                        add_offset(base, AGENT_INFO_OFFSET_WALLET_TIER)))
                    .wallet);
        }

        case SELECTOR_IS_REGISTERED: {
            if (input.size() < INPUT_SINGLE_ARG) {
                return PrecompileResult::failure();
            }
            auto const agent_id = read_bytes32_abi(input, SELECTOR_BYTES);
            return make_bool_result(registration_word_is_active(
                read_registration_word(reader, agent_base_slot(agent_id))));
        }

        case SELECTOR_GET_AGENT_TIER: {
            if (input.size() < INPUT_SINGLE_ARG) {
                return PrecompileResult::failure();
            }
            auto const agent_id = read_bytes32_abi(input, SELECTOR_BYTES);
            auto const base = agent_base_slot(agent_id);
            if (!registration_word_is_active(
                    read_registration_word(reader, base))) {
                return make_uint_result<uint8_t>(0);
            }
            return make_uint_result<uint8_t>(
                decode_wallet_tier(
                    reader.read_storage(
                        AGENT_REGISTRY_ADDRESS,
                        add_offset(base, AGENT_INFO_OFFSET_WALLET_TIER)))
                    .tier);
        }

        case SELECTOR_GET_REPUTATION: {
            if (input.size() < INPUT_SINGLE_ARG) {
                return PrecompileResult::failure();
            }
            auto const agent_id = read_bytes32_abi(input, SELECTOR_BYTES);
            auto const base = agent_base_slot(agent_id);
            if (!registration_word_is_active(
                    read_registration_word(reader, base))) {
                return make_uint_result<uint16_t>(0);
            }
            return make_uint_result<uint16_t>(decode_reputation(
                reader.read_storage(
                    AGENT_REGISTRY_ADDRESS,
                    add_offset(base, AGENT_INFO_OFFSET_REPUTATION))));
        }

        default:
            return PrecompileResult::failure();
    }
}

// TRANSITIONAL — see the header. Deleted together with `0x1004`.
PrecompileResult agent_execute(byte_string_view const input)
{
    if (input.size() < SELECTOR_BYTES) {
        return PrecompileResult::failure();
    }

    uint32_t const selector = read_selector(input);
    auto const *const table = AgentStateTable::try_current();
    if (MONAD_UNLIKELY(table == nullptr)) {
        return PrecompileResult::failure();
    }

    switch (selector) {
        case SELECTOR_VERIFY_AGENT: {
            if (input.size() < INPUT_VERIFY_AGENT) {
                return PrecompileResult::failure();
            }
            auto const agent_id = read_bytes32_abi(input, SELECTOR_BYTES);
            auto const wallet =
                read_address_abi(input, SELECTOR_BYTES + ABI_WORD);
            return make_bool_result(table->verify_binding(agent_id, wallet));
        }

        case SELECTOR_GET_AGENT_ID: {
            if (input.size() < INPUT_SINGLE_ARG) {
                return PrecompileResult::failure();
            }
            auto const wallet = read_address_abi(input, SELECTOR_BYTES);
            if (auto const rec = table->find_by_wallet(wallet); rec) {
                return make_bytes32_result(rec->agent_id);
            }
            return make_zero_result();
        }

        case SELECTOR_GET_WALLET: {
            if (input.size() < INPUT_SINGLE_ARG) {
                return PrecompileResult::failure();
            }
            auto const agent_id = read_bytes32_abi(input, SELECTOR_BYTES);
            if (auto const rec = table->find_by_id(agent_id); rec) {
                return make_address_result(rec->wallet);
            }
            return make_zero_result();
        }

        case SELECTOR_IS_REGISTERED: {
            if (input.size() < INPUT_SINGLE_ARG) {
                return PrecompileResult::failure();
            }
            auto const agent_id = read_bytes32_abi(input, SELECTOR_BYTES);
            return make_bool_result(table->find_by_id(agent_id).has_value());
        }

        case SELECTOR_GET_AGENT_TIER: {
            if (input.size() < INPUT_SINGLE_ARG) {
                return PrecompileResult::failure();
            }
            auto const agent_id = read_bytes32_abi(input, SELECTOR_BYTES);
            auto const rec = table->find_by_id(agent_id);
            return make_uint_result<uint8_t>(
                rec ? static_cast<uint8_t>(rec->tier) : 0);
        }

        case SELECTOR_GET_REPUTATION: {
            if (input.size() < INPUT_SINGLE_ARG) {
                return PrecompileResult::failure();
            }
            auto const agent_id = read_bytes32_abi(input, SELECTOR_BYTES);
            auto const rec = table->find_by_id(agent_id);
            return make_uint_result<uint16_t>(rec ? rec->reputation : 0);
        }

        default:
            return PrecompileResult::failure();
    }
}

} // namespace meritium
MONAD_NAMESPACE_END

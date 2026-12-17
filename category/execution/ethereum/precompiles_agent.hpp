// Copyright (C) 2026 Meritium contributors.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

#pragma once

#include <category/core/byte_string.hpp>
#include <category/core/bytes.hpp>
#include <category/core/config.hpp>
#include <category/execution/ethereum/core/address.hpp>
#include <category/execution/ethereum/precompiles.hpp>

#include <cstddef>
#include <cstdint>

// Meritium Agent precompile — deployed at address 0x0101.
//
// Exposes six selector-dispatched functions for Agent identity / reputation
// lookup (see chain/precompile/agent_precompile.rs for the Rust mirror):
//
//   0xd7f64027  verifyAgent(bytes32 agentId, address wallet) -> bool
//   0x042324b6  getAgentId(address wallet)                    -> bytes32
//   0x789d392a  getWallet(bytes32 agentId)                    -> address
//   0x27258b22  isRegistered(bytes32 agentId)                 -> bool
//   0xf31ec6c1  getAgentTier(bytes32 agentId)                 -> uint8
//   0xd14519d2  getReputation(bytes32 agentId)                -> uint256
//
// (values above are Keccak256(signature)[0:4]; test_agent_precompile.cpp
// recomputes them so a hand-typed constant cannot survive review.)
//
// Address selection — 0x0101 is authoritative (protocol manifest, Rust
// `chain/precompile/mod.rs`, and the SDK all encode it): 0x0b–0x11 are
// Monad's PRAGUE BLS12-381 precompiles and 0x0100 is P256_VERIFY (EIP-7951).
// Test fixtures keep a separate ADDR_B_TRIE_FIXTURE at 0x0101 to preserve
// historical state roots; executable-contract fixtures use 0x0201. A
// 2026-05-21 commit sidestepped this by moving the precompile itself to
// 0x0201, silently diverging C++ from every other layer.
//
// DATA SOURCE (M-13, option D — 2026-12-17)
// -----------------------------------------
// The precompile reads `AgentRegistry.sol` **contract storage** through the
// EVM state view it is handed, exactly like Monad's own staking precompile
// (`monad/staking/staking_contract.cpp` constructs `StakingContract{state,
// call_tracer}` and reads slots). It does not read `AgentStateTable`: that
// table is a process-local replica which needed a per-block `0x1004` system
// transaction list that every validator had to reproduce bit-for-bit, and
// block-policy validation has no state view to do that with (see M-13).
//
// Consequences, all intended:
//   * no `0x1004` system transactions, so nothing to reach consensus on;
//   * a `registerAgent` / `setReputation` earlier in the *same* block is
//     visible, because `State::get_storage` resolves the recent version
//     stack (`state3/state.cpp:257`);
//   * cost is one to three `SLOAD`s per lookup instead of a table hit, which
//     the per-selector gas constants already cover.
//
// TRANSITIONAL: `agent_execute(byte_string_view)` keeps the old table-backed
// behaviour and is only reachable while `AGENT_REGISTRY_ADDRESS` holds no
// code. The devnet fixture (`[meritium].registrations_enabled`) still relies
// on it. It is deleted together with `0x1004`; see M-13 in
// deploy/MAINNET_BLOCKERS.md.

MONAD_NAMESPACE_BEGIN

namespace meritium {

inline constexpr uint64_t AGENT_PRECOMPILE_ADDRESS = 0x0101;

// AgentRegistry.sol address. This is a **genesis-frozen protocol parameter**,
// not node configuration: the precompile is consensus-critical, so every
// validator must read the same contract. It must never be moved to
// `[meritium].*` in node.toml — nodes that disagreed would diverge silently
// instead of failing to start.
//
// Value: first contract deployed by Anvil key #2 (0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC,
// funded in the devnet genesis alloc) at nonce 0:
//   cast compute-address --nonce 0 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC
//   -> 0x663F3ad617193148711d28f5334eE4Ed07016602
// NOTE: deploy/config/devnet/registry-deployer.key is Anvil key #1 (0x7099...8C8),
// used for ValidatorRegistry at 0x8464135c8F25Da09e49BC8782676a84730C318bC;
// it is NOT the AgentRegistry deployer. The devnet E2E script must add/use a
// key #2 file (public Anvil test key only).
// Mainnet genesis must deploy AgentRegistry at this same address (or change
// this constant before genesis; it cannot be changed afterwards).
inline constexpr Address AGENT_REGISTRY_ADDRESS{
    evmc_address{{0x66,
                  0x3F,
                  0x3a,
                  0xd6,
                  0x17,
                  0x19,
                  0x31,
                  0x48,
                  0x71,
                  0x1d,
                  0x28,
                  0xf5,
                  0x33,
                  0x4e,
                  0xE4,
                  0xEd,
                  0x07,
                  0x01,
                  0x66,
                  0x02}}};

// AgentRegistry.sol storage layout. `deploy/scripts/check-agent-registry-layout.sh`
// re-derives these from `forge inspect … storageLayout` and fails if they drift;
// `check-agent-registration-abi.sh` pins the 0x1004 calldata against the same
// layout. Keep both in sync with `chain/meritium-node/src/agent_registration_oracle.rs`.
inline constexpr uint64_t AGENT_REGISTRY_SLOT_AGENTS = 1;
inline constexpr uint64_t AGENT_REGISTRY_SLOT_WALLET_TO_AGENT = 2;

// `AgentInfo` field offsets relative to the struct base slot.
inline constexpr uint64_t AGENT_INFO_OFFSET_AGENT_ID = 0;
inline constexpr uint64_t AGENT_INFO_OFFSET_WALLET_TIER = 1;
inline constexpr uint64_t AGENT_INFO_OFFSET_REPUTATION = 2;
inline constexpr uint64_t AGENT_INFO_OFFSET_REGISTRATION = 4;

// Byte positions *inside* a 32-byte slot. Solidity packs from the low-order
// (right) end, so `masterWallet` occupies bytes 12..32 of the wallet/tier word
// and `tier` the byte immediately above it.
inline constexpr size_t AGENT_WALLET_BYTE_OFFSET = 12;
inline constexpr size_t AGENT_TIER_BYTE = 11;
inline constexpr size_t AGENT_REGISTERED_AT_BYTE_OFFSET = 24;
inline constexpr size_t AGENT_IS_ACTIVE_BYTE = 23;

// Gas costs — mirror of `chain/precompile/gas.rs`.
//
// KNOWN GAP (tracked in M-13): these were priced for `AgentStateTable` hits.
// Reading contract storage now costs one cold `SLOAD` (2100) per slot and up
// to two slots per lookup, so a 2600-gas selector is charged ~62% of the work
// it causes. That is a bounded discount, not a DoS vector, but the numbers
// must be re-priced before mainnet. Changing them here alone would silently
// diverge from `chain/precompile/gas.rs`, which pins them as literals.
inline constexpr uint64_t AGENT_VERIFY_GAS = 3'000;
inline constexpr uint64_t AGENT_LOOKUP_GAS = 2'600;
inline constexpr uint64_t AGENT_TIER_GAS = 2'600;
inline constexpr uint64_t AGENT_REPUTATION_GAS = 2'600;
inline constexpr uint64_t AGENT_IS_REGISTERED_GAS = 2'600;
inline constexpr uint64_t AGENT_INVALID_SELECTOR_GAS = 500;

// 4-byte function selectors (big-endian) — mirror of
// `chain/precompile/agent_precompile.rs:selectors`.
inline constexpr uint32_t SELECTOR_VERIFY_AGENT = 0xd7f64027;
inline constexpr uint32_t SELECTOR_GET_AGENT_ID = 0x042324b6;
inline constexpr uint32_t SELECTOR_GET_WALLET = 0x789d392a;
inline constexpr uint32_t SELECTOR_IS_REGISTERED = 0x27258b22;
inline constexpr uint32_t SELECTOR_GET_AGENT_TIER = 0xf31ec6c1;
inline constexpr uint32_t SELECTOR_GET_REPUTATION = 0xd14519d2;

// Minimum input sizes per selector (4-byte selector + ABI-encoded args).
inline constexpr size_t SELECTOR_BYTES = 4;
inline constexpr size_t ABI_WORD = 32;
inline constexpr size_t INPUT_VERIFY_AGENT = SELECTOR_BYTES + 2 * ABI_WORD; // bytes32 + address
inline constexpr size_t INPUT_SINGLE_ARG = SELECTOR_BYTES + ABI_WORD;       // remaining five

// Read-only view of contract storage. Production binds this to `State`; unit
// tests bind it to a slot map, so the precompile can be exercised without a
// `TrieDb` / `BlockState` fixture and without the precompile and the test
// sharing one storage-layout implementation.
class AgentStorageReader
{
public:
    AgentStorageReader() = default;
    AgentStorageReader(AgentStorageReader const &) = delete;
    AgentStorageReader &operator=(AgentStorageReader const &) = delete;
    virtual ~AgentStorageReader() = default;

    // Returns the zero word for slots that were never written. Must see writes
    // made earlier in the same block.
    virtual bytes32_t
    read_storage(Address const &account, bytes32_t const &key) = 0;
};

// Compute the gas cost for the call based on the leading 4-byte selector.
// Returns the invalid-selector cost when input is too short or the selector
// is unrecognized. Gas metering therefore always proceeds even when the
// actual execution fails — consistent with Monad's existing precompiles.
uint64_t agent_gas_cost(byte_string_view input);

// Dispatch on the 4-byte selector and return an ABI-encoded 32-byte result.
// Reads `AgentRegistry` through `reader`; see the DATA SOURCE note above.
// Ownership note: on success the returned `obuf` is `malloc`-allocated and
// freed by the EVM host, matching the convention used by `identity_execute`.
PrecompileResult agent_execute(byte_string_view input, AgentStorageReader &reader);

// TRANSITIONAL, deleted with `0x1004`: answers from the process-local
// `AgentStateTable` replica. Only used while `AGENT_REGISTRY_ADDRESS` holds no
// code (devnet static fixture).
PrecompileResult agent_execute(byte_string_view input);

} // namespace meritium

MONAD_NAMESPACE_END

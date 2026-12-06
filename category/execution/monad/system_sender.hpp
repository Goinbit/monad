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

#pragma once

#include <category/core/config.hpp>
#include <category/core/hex.hpp>
#include <category/execution/ethereum/core/address.hpp>

#include <evmc/evmc.hpp>

#include <cstdio>
#include <cstdlib>
#include <string_view>

MONAD_NAMESPACE_BEGIN

// Network parameter: the account that signs every system transaction
// (staking / agent reward / audit / verification). The address is public and
// identical on every node; the matching private key lives only in the
// operator's environment file (/etc/meritium/system-sender.env) and is loaded
// at runtime by the Rust consensus node.
//
// M-01 rotation (2026-12-04): the previous system sender pair was committed to
// the Rust repository and published in git history, so it is revoked and the
// address below was rotated. This file must stay byte-identical with
// monad-bft/monad-system-calls/src/lib.rs::SYSTEM_SENDER_ETH_ADDRESS outside of
// test builds; deploy/scripts/check-system-sender-consistency.sh enforces it.
inline constexpr Address SYSTEM_SENDER = evmc::literals::parse<evmc::address>(
    "0xc2d01287263ccc540858dbfc5b517fd35833d915");

// The address this process treats as the system sender.
//
// SYSTEM_SENDER above is the network constant and stays the answer for every
// real deployment. A freshly created chain cannot use it: its key is the
// operator's, so producing even one block would need that key. Setting
// MERITIUM_SYSTEM_SENDER_ADDRESS to the address that the Rust node's
// MERITIUM_SYSTEM_SENDER_PRIV_KEY derives to lets both processes agree on a
// throwaway key without rebuilding either of them
// (deploy/scripts/devnet.sh does exactly this).
//
// Fail-safe by construction: the address decides which transactions are routed
// to system execution, so a node with a different value rejects other nodes'
// blocks instead of accepting a forgery. It never lets anyone mint.
//
// A malformed value aborts on first use. Right-aligning a short value (what
// from_hex does for fixed-size types) would turn a truncated paste into a
// silently different consensus parameter, so the length is checked exactly.
inline auto system_sender_address() -> Address const &
{
    static Address const address = [] {
        auto const *const env = std::getenv("MERITIUM_SYSTEM_SENDER_ADDRESS");
        if (env == nullptr || *env == '\0') {
            return SYSTEM_SENDER;
        }

        std::string_view view{env};
        if (view.size() == 42 && view[0] == '0' &&
            (view[1] == 'x' || view[1] == 'X')) {
            view.remove_prefix(2);
        }
        if (view.size() != 40) {
            std::fprintf(
                stderr,
                "MERITIUM_SYSTEM_SENDER_ADDRESS=%s is not a 20-byte hex address; "
                "refusing to start with an ambiguous system sender\n",
                env);
            std::abort();
        }

        auto const parsed = from_hex<Address>(view);
        if (!parsed.has_value()) {
            std::fprintf(
                stderr,
                "MERITIUM_SYSTEM_SENDER_ADDRESS=%s is not valid hex; refusing to "
                "start with an ambiguous system sender\n",
                env);
            std::abort();
        }
        return parsed.value();
    }();
    return address;
}

MONAD_NAMESPACE_END

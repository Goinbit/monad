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
#include <category/execution/ethereum/core/address.hpp>

#include <evmc/evmc.hpp>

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

MONAD_NAMESPACE_END

/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <cstddef>
#include <cstdint>

namespace osquery::tpm2 {

/// Command and response tags.
constexpr std::uint16_t kStNoSessions{0x8001};
constexpr std::uint16_t kStSessions{0x8002};

/// Command code.
constexpr std::uint32_t kCcGetCapability{0x0000017A};

/// The only response code that means success.
constexpr std::uint32_t kRcSuccess{0x00000000};

/// Capability selector.
constexpr std::uint32_t kCapTpmProperties{0x00000006};

/// Property identifiers within kCapTpmProperties.
constexpr std::uint32_t kPtFamilyIndicator{0x00000100};
constexpr std::uint32_t kPtLevel{0x00000101};
constexpr std::uint32_t kPtRevision{0x00000102};
constexpr std::uint32_t kPtManufacturer{0x00000105};
constexpr std::uint32_t kPtVendorString1{0x00000106};
constexpr std::uint32_t kPtVendorString4{0x00000109};
constexpr std::uint32_t kPtFirmwareVersion1{0x0000010B};
constexpr std::uint32_t kPtFirmwareVersion2{0x0000010C};
constexpr std::uint32_t kPtPermanent{0x00000200};
constexpr std::uint32_t kPtStartupClear{0x00000201};

/// Bit positions within the TPMA_PERMANENT attribute word.
constexpr std::uint32_t kPermanentOwnerAuthSet{1U << 0};

/// Bit positions within the TPMA_STARTUP_CLEAR attribute word.
constexpr std::uint32_t kStartupClearShEnable{1U << 1};
constexpr std::uint32_t kStartupClearEhEnable{1U << 2};

/// A response is always at least tag + size + code.
constexpr std::size_t kResponseHeaderSize{10};

/// Hard ceiling on any single TPM response. The spec's maximum command and
/// response buffer is 4096 octets.
constexpr std::size_t kMaxResponseSize{4096};

/// Where the kernel lists TPMs, one entry per TPM named tpmN.
constexpr const char* kTpmClassDirectory{"/sys/class/tpm"};

} // namespace osquery::tpm2

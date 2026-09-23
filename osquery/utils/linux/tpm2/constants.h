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

/// Command tags. Only NO_SESSIONS and SESSIONS are ever used.
constexpr std::uint16_t kStNoSessions{0x8001};
constexpr std::uint16_t kStSessions{0x8002};

/// Command codes.
constexpr std::uint32_t kCcNvRead{0x0000014E};
constexpr std::uint32_t kCcNvReadPublic{0x00000169};
constexpr std::uint32_t kCcReadPublic{0x00000173};
constexpr std::uint32_t kCcGetCapability{0x0000017A};

/// The only response code that means success.
constexpr std::uint32_t kRcSuccess{0x00000000};

/// Permanent handles.
constexpr std::uint32_t kRhOwner{0x40000001};
constexpr std::uint32_t kRsPw{0x40000009};

/// TCG-recommended persistent endorsement key handles.
constexpr std::uint32_t kEkHandleRsa{0x81010001};
constexpr std::uint32_t kEkHandleEcc{0x81010002};

/// TCG EK Credential Profile NV indices holding the EK certificates.
constexpr std::uint32_t kEkCertNvIndexRsa{0x01C00002};
constexpr std::uint32_t kEkCertNvIndexEcc{0x01C0000A};

/// Algorithm identifiers.
constexpr std::uint16_t kAlgRsa{0x0001};
constexpr std::uint16_t kAlgEcc{0x0023};
constexpr std::uint16_t kAlgNull{0x0010};

/// RSAES carries an empty scheme detail, unlike every other RSA scheme, which
/// carries a single hash algorithm. It has to be special-cased when walking
/// TPMT_RSA_SCHEME.
constexpr std::uint16_t kAlgRsaes{0x0015};

/// ECC curve identifiers.
constexpr std::uint16_t kEccNistP256{0x0003};

/// Byte length of a P-256 coordinate.
constexpr std::size_t kP256CoordinateSize{32};

/// Capability selector.
constexpr std::uint32_t kCapTpmProperties{0x00000006};

/// Property identifiers within kCapTpmProperties.
constexpr std::uint32_t kPtFamilyIndicator{0x00000100};
constexpr std::uint32_t kPtRevision{0x00000102};
constexpr std::uint32_t kPtManufacturer{0x00000105};
constexpr std::uint32_t kPtVendorString1{0x00000106};
constexpr std::uint32_t kPtVendorString4{0x00000109};
constexpr std::uint32_t kPtFirmwareVersion1{0x0000010B};
constexpr std::uint32_t kPtFirmwareVersion2{0x0000010C};
constexpr std::uint32_t kPtNvBufferMax{0x0000012B};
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

/// Fallback NV read chunk used when TPM_PT_NV_BUFFER_MAX is unavailable.
constexpr std::uint32_t kDefaultNvBufferMax{512};

/// Device nodes, in preference order. tpmrm0 is the in-kernel resource
/// manager and is shareable; tpm0 is exclusive-access.
constexpr const char* kDeviceResourceManager{"/dev/tpmrm0"};
constexpr const char* kDeviceRaw{"/dev/tpm0"};

} // namespace osquery::tpm2

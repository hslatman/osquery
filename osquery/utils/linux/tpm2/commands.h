/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <vector>

#include <osquery/utils/expected/expected.h>
#include <osquery/utils/linux/tpm2/device.h>

namespace osquery::tpm2 {

/// Property identifier to value, as returned by TPM2_GetCapability.
using TpmProperties = std::map<std::uint32_t, std::uint32_t>;

/// Assemble a TPM2_GetCapability command. Pure.
std::vector<std::uint8_t> buildGetCapability(std::uint32_t capability,
                                             std::uint32_t property,
                                             std::uint32_t count);

/// One TPM2_GetCapability response for TPM_CAP_TPM_PROPERTIES.
struct CapabilityPage final {
  TpmProperties properties;

  /// The TPM has more properties than it returned.
  bool more_data{false};
};

/// Decode the payload of a TPM2_GetCapability response for
/// TPM_CAP_TPM_PROPERTIES. Pure.
Expected<CapabilityPage, Tpm2Error> parseGetCapabilityProperties(
    const std::vector<std::uint8_t>& payload);

/// Sends one command and returns its response.
using Tpm2Transmit = std::function<Expected<Tpm2Response, Tpm2Error>(
    const std::vector<std::uint8_t>&)>;

/**
 * @brief Read the properties with identifiers in [first_property,
 * first_property + count) into properties.
 *
 * A TPM may return fewer properties than asked for and set moreData, so this
 * keeps asking from the property after the last one returned until the range
 * is complete or the TPM has no more. Properties past the range are left out.
 *
 * Fails on a transport error or a malformed response, on a response that
 * claims more data but adds no property, and when the range is still
 * incomplete after a bounded number of requests. properties keeps what earlier
 * responses returned, even on failure; a failed response adds nothing.
 */
ExpectedSuccess<Tpm2Error> getCapabilityProperties(const Tpm2Transmit& transmit,
                                                   std::uint32_t first_property,
                                                   std::uint32_t count,
                                                   TpmProperties& properties);

ExpectedSuccess<Tpm2Error> getCapabilityProperties(const Tpm2Device& device,
                                                   std::uint32_t first_property,
                                                   std::uint32_t count,
                                                   TpmProperties& properties);

} // namespace osquery::tpm2

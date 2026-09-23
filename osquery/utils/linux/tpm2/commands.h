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
#include <map>
#include <vector>

#include <osquery/utils/expected/expected.h>
#include <osquery/utils/linux/tpm2/device.h>
#include <osquery/utils/linux/tpm2/public_area.h>

namespace osquery::tpm2 {

/// Property identifier to value, as returned by TPM2_GetCapability.
using TpmProperties = std::map<std::uint32_t, std::uint32_t>;

/// Assemble a TPM2_GetCapability command. Pure.
std::vector<std::uint8_t> buildGetCapability(std::uint32_t capability,
                                             std::uint32_t property,
                                             std::uint32_t count);

/// Decode the payload of a TPM2_GetCapability response for
/// TPM_CAP_TPM_PROPERTIES. Pure.
Expected<TpmProperties, Tpm2Error> parseGetCapabilityProperties(
    const std::vector<std::uint8_t>& payload);

/// Assemble a TPM2_ReadPublic command for one object handle. Pure.
std::vector<std::uint8_t> buildReadPublic(std::uint32_t handle);

/// Decode the payload of a TPM2_ReadPublic response. Pure.
Expected<PublicArea, Tpm2Error> parseReadPublic(
    const std::vector<std::uint8_t>& payload);

/// Read count consecutive properties starting at first_property.
Expected<TpmProperties, Tpm2Error> getCapabilityProperties(
    const Tpm2Device& device,
    std::uint32_t first_property,
    std::uint32_t count);

/// Read the public area of a persistent or transient object.
Expected<PublicArea, Tpm2Error> readPublic(const Tpm2Device& device,
                                           std::uint32_t handle);

} // namespace osquery::tpm2

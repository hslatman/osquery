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
#include <osquery/utils/linux/tpm2/public_area.h>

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

/// Assemble a TPM2_ReadPublic command for one object handle. Pure.
std::vector<std::uint8_t> buildReadPublic(std::uint32_t handle);

/// Decode the payload of a TPM2_ReadPublic response. Pure.
Expected<PublicArea, Tpm2Error> parseReadPublic(
    const std::vector<std::uint8_t>& payload);

/// Sends one command and returns its response.
using Tpm2Transmit = std::function<Expected<Tpm2Response, Tpm2Error>(
    const std::vector<std::uint8_t>&)>;

/**
 * @brief Read count consecutive properties starting at first_property.
 *
 * A TPM may return fewer properties than asked for and set moreData, so this
 * keeps asking from the property after the last one returned until the range
 * is complete, the TPM has no more, or it has sent a bounded number of
 * requests. Properties past the range are left out.
 */
Expected<TpmProperties, Tpm2Error> getCapabilityProperties(
    const Tpm2Transmit& transmit,
    std::uint32_t first_property,
    std::uint32_t count);

Expected<TpmProperties, Tpm2Error> getCapabilityProperties(
    const Tpm2Device& device,
    std::uint32_t first_property,
    std::uint32_t count);

/// Read the public area of a persistent or transient object.
Expected<PublicArea, Tpm2Error> readPublic(const Tpm2Device& device,
                                           std::uint32_t handle);

/// The fields of a TPMS_NV_PUBLIC this client needs.
struct NvPublic final {
  std::uint32_t index{0};
  std::uint32_t attributes{0};
  std::uint16_t data_size{0};
};

/// Assemble a TPM2_NV_ReadPublic command. Needs no authorization. Pure.
std::vector<std::uint8_t> buildNvReadPublic(std::uint32_t nv_index);

/// Decode a TPM2_NV_ReadPublic response payload. Pure.
Expected<NvPublic, Tpm2Error> parseNvReadPublic(
    const std::vector<std::uint8_t>& payload);

/**
 * @brief Assemble a TPM2_NV_Read command.
 *
 * This is the one command here that carries an authorization session: a
 * password session on TPM_RS_PW with an empty password. auth_handle is either
 * the NV index itself, which works when TPMA_NV_AUTHREAD is set with an empty
 * authValue, or TPM_RH_OWNER. Pure.
 */
std::vector<std::uint8_t> buildNvRead(std::uint32_t auth_handle,
                                      std::uint32_t nv_index,
                                      std::uint16_t size,
                                      std::uint16_t offset);

/// Decode a TPM2_NV_Read response payload, which is prefixed with
/// parameterSize because the command used a session. Pure.
Expected<std::vector<std::uint8_t>, Tpm2Error> parseNvRead(
    const std::vector<std::uint8_t>& payload);

/**
 * @brief Read an entire NV index, chunked.
 *
 * Tries index authorization first, then owner authorization. Both failing means
 * the caller simply has no certificate to work with, which is not an error.
 */
Expected<std::vector<std::uint8_t>, Tpm2Error> nvReadAll(
    const Tpm2Device& device, std::uint32_t nv_index, std::uint32_t chunk_size);

} // namespace osquery::tpm2

/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <iomanip>
#include <sstream>

#include <osquery/utils/linux/tpm2/commands.h>
#include <osquery/utils/linux/tpm2/constants.h>

namespace osquery::tpm2 {

namespace {

std::string toHex(std::uint32_t value) {
  std::ostringstream stream;
  stream << "0x" << std::hex << std::setw(8) << std::setfill('0') << value;

  return stream.str();
}

/// Open a command header, leaving the size field zeroed for patchCommandSize.
ByteWriter beginCommand(std::uint16_t tag, std::uint32_t command_code) {
  ByteWriter writer;
  writer.writeU16(tag);
  writer.writeU32(0);
  writer.writeU32(command_code);

  return writer;
}

/// Backfill the size field, which sits immediately after the two-byte tag.
void patchCommandSize(ByteWriter& writer) {
  writer.patchU32(2, static_cast<std::uint32_t>(writer.size()));
}

/// Bytes consumed by one TPMS_TAGGED_PROPERTY: property + value.
constexpr std::size_t kTaggedPropertySize{8};

} // namespace

std::vector<std::uint8_t> buildGetCapability(std::uint32_t capability,
                                             std::uint32_t property,
                                             std::uint32_t count) {
  auto writer = beginCommand(kStNoSessions, kCcGetCapability);
  writer.writeU32(capability);
  writer.writeU32(property);
  writer.writeU32(count);
  patchCommandSize(writer);

  return writer.buffer();
}

Expected<TpmProperties, Tpm2Error> parseGetCapabilityProperties(
    const std::vector<std::uint8_t>& payload) {
  ByteReader reader(payload);

  std::uint8_t more_data{0};
  std::uint32_t capability{0};
  std::uint32_t count{0};

  if (!reader.readU8(more_data) || !reader.readU32(capability) ||
      !reader.readU32(count)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read the GetCapability response header";
  }

  if (capability != kCapTpmProperties) {
    return createError(Tpm2Error::MalformedResponse)
           << "GetCapability returned an unexpected capability: "
           << toHex(capability);
  }

  // The count is device-supplied. Check it against what is actually present
  // before looping, so a bogus count cannot drive a long loop or a huge
  // allocation.
  if (count > reader.remaining() / kTaggedPropertySize) {
    return createError(Tpm2Error::MalformedResponse)
           << "GetCapability claims " << count
           << " properties but the payload holds at most "
           << reader.remaining() / kTaggedPropertySize;
  }

  TpmProperties properties;

  for (std::uint32_t i = 0; i < count; ++i) {
    std::uint32_t property{0};
    std::uint32_t value{0};

    if (!reader.readU32(property) || !reader.readU32(value)) {
      return createError(Tpm2Error::MalformedResponse)
             << "Failed to read tagged property " << i;
    }

    properties[property] = value;
  }

  return properties;
}

std::vector<std::uint8_t> buildReadPublic(std::uint32_t handle) {
  auto writer = beginCommand(kStNoSessions, kCcReadPublic);
  writer.writeU32(handle);
  patchCommandSize(writer);

  return writer.buffer();
}

Expected<PublicArea, Tpm2Error> parseReadPublic(
    const std::vector<std::uint8_t>& payload) {
  ByteReader reader(payload);

  // outPublic is a TPM2B wrapping the TPMT_PUBLIC. readSizedBuffer validates
  // the length against what is present, so a lying size is rejected here
  // rather than inside the public area walk.
  std::vector<std::uint8_t> tpmt_public;
  if (!reader.readSizedBuffer(tpmt_public)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read outPublic from the ReadPublic response";
  }

  // name and qualifiedName follow; neither is needed.
  return decodePublicArea(tpmt_public);
}

Expected<TpmProperties, Tpm2Error> getCapabilityProperties(
    const Tpm2Device& device,
    std::uint32_t first_property,
    std::uint32_t count) {
  auto response = device.transmit(
      buildGetCapability(kCapTpmProperties, first_property, count));
  if (response.isError()) {
    return response.takeError();
  }

  return parseGetCapabilityProperties(response.get().payload);
}

Expected<PublicArea, Tpm2Error> readPublic(const Tpm2Device& device,
                                           std::uint32_t handle) {
  auto response = device.transmit(buildReadPublic(handle));
  if (response.isError()) {
    return response.takeError();
  }

  return parseReadPublic(response.get().payload);
}

} // namespace osquery::tpm2

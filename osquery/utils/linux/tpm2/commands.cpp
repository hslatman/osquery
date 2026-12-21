/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <algorithm>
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

/// The most GetCapability requests sent for one range of properties. Real TPMs
/// answer the ranges this client asks for in one; this covers one that returns
/// a single property per response for every property a caller asks for.
constexpr int kMaxCapabilityRequests{16};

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

Expected<CapabilityPage, Tpm2Error> parseGetCapabilityProperties(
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

  // moreData is a TPMI_YES_NO.
  if (more_data > 1) {
    return createError(Tpm2Error::MalformedResponse)
           << "GetCapability returned an invalid moreData: "
           << static_cast<int>(more_data);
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

  CapabilityPage page;
  page.more_data = more_data == 1;

  for (std::uint32_t i = 0; i < count; ++i) {
    std::uint32_t property{0};
    std::uint32_t value{0};

    if (!reader.readU32(property) || !reader.readU32(value)) {
      return createError(Tpm2Error::MalformedResponse)
             << "Failed to read tagged property " << i;
    }

    page.properties[property] = value;
  }

  return page;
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
    const Tpm2Transmit& transmit,
    std::uint32_t first_property,
    std::uint32_t count) {
  // 64-bit, so a range ending past 0xFFFFFFFF cannot wrap.
  const std::uint64_t end{std::uint64_t{first_property} + count};
  std::uint64_t next{first_property};

  TpmProperties properties;

  for (int request = 0; request < kMaxCapabilityRequests; ++request) {
    auto response =
        transmit(buildGetCapability(kCapTpmProperties,
                                    static_cast<std::uint32_t>(next),
                                    static_cast<std::uint32_t>(end - next)));
    if (response.isError()) {
      return response.takeError();
    }

    auto page = parseGetCapabilityProperties(response.get().payload);
    if (page.isError()) {
      return page.takeError();
    }

    // Keep what falls in the range. A TPM may carry on past it, which also
    // means the range is complete.
    bool progressed{false};
    bool past_end{false};
    for (const auto& property : page.get().properties) {
      if (property.first >= end) {
        past_end = true;
      } else if (property.first >= next) {
        properties.insert(property);
        next = std::uint64_t{property.first} + 1;
        progressed = true;
      }
    }

    if (!page.get().more_data || past_end || next >= end) {
      return properties;
    }

    if (!progressed) {
      return createError(Tpm2Error::MalformedResponse)
             << "GetCapability claims more properties but returned none";
    }
  }

  return createError(Tpm2Error::MalformedResponse)
         << "GetCapability properties still incomplete after "
         << kMaxCapabilityRequests << " requests";
}

Expected<TpmProperties, Tpm2Error> getCapabilityProperties(
    const Tpm2Device& device,
    std::uint32_t first_property,
    std::uint32_t count) {
  return getCapabilityProperties(
      [&device](const std::vector<std::uint8_t>& command) {
        return device.transmit(command);
      },
      first_property,
      count);
}

Expected<PublicArea, Tpm2Error> readPublic(const Tpm2Device& device,
                                           std::uint32_t handle) {
  auto response = device.transmit(buildReadPublic(handle));
  if (response.isError()) {
    return response.takeError();
  }

  return parseReadPublic(response.get().payload);
}

std::vector<std::uint8_t> buildNvReadPublic(std::uint32_t nv_index) {
  auto writer = beginCommand(kStNoSessions, kCcNvReadPublic);
  writer.writeU32(nv_index);
  patchCommandSize(writer);

  return writer.buffer();
}

Expected<NvPublic, Tpm2Error> parseNvReadPublic(
    const std::vector<std::uint8_t>& payload) {
  ByteReader reader(payload);

  std::vector<std::uint8_t> nv_public_bytes;
  if (!reader.readSizedBuffer(nv_public_bytes)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read nvPublic from the NV_ReadPublic response";
  }

  ByteReader inner(nv_public_bytes);

  NvPublic nv_public;
  std::uint16_t name_alg{0};
  std::vector<std::uint8_t> auth_policy;

  if (!inner.readU32(nv_public.index) || !inner.readU16(name_alg) ||
      !inner.readU32(nv_public.attributes) ||
      !inner.readSizedBuffer(auth_policy) ||
      !inner.readU16(nv_public.data_size)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read the TPMS_NV_PUBLIC fields";
  }

  return nv_public;
}

std::vector<std::uint8_t> buildNvRead(std::uint32_t auth_handle,
                                      std::uint32_t nv_index,
                                      std::uint16_t size,
                                      std::uint16_t offset) {
  // NV_Read is the one command here that requires an authorization, so it is
  // tagged with sessions and carries an auth area.
  auto writer = beginCommand(kStSessions, kCcNvRead);

  writer.writeU32(auth_handle);
  writer.writeU32(nv_index);

  // A password session with an empty password: no nonce, no attributes, no
  // HMAC. Nine bytes, fixed. This is why no session machinery is needed.
  writer.writeU32(9);
  writer.writeU32(kRsPw);
  writer.writeU16(0); // empty nonce
  writer.writeU8(0); // no session attributes
  writer.writeU16(0); // empty HMAC

  writer.writeU16(size);
  writer.writeU16(offset);

  patchCommandSize(writer);

  return writer.buffer();
}

Expected<std::vector<std::uint8_t>, Tpm2Error> parseNvRead(
    const std::vector<std::uint8_t>& payload) {
  ByteReader reader(payload);

  // Because the command was tagged with sessions, the response parameters are
  // prefixed with their own size. Skipping this would shift every field.
  std::uint32_t parameter_size{0};
  if (!reader.readU32(parameter_size)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read parameterSize from the NV_Read response";
  }

  if (parameter_size > reader.remaining()) {
    return createError(Tpm2Error::MalformedResponse)
           << "NV_Read parameterSize " << parameter_size << " exceeds the "
           << reader.remaining() << " bytes available";
  }

  std::vector<std::uint8_t> data;
  if (!reader.readSizedBuffer(data)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read the NV_Read data buffer";
  }

  return data;
}

Expected<std::vector<std::uint8_t>, Tpm2Error> nvReadAll(
    const Tpm2Device& device,
    std::uint32_t nv_index,
    std::uint32_t chunk_size) {
  auto public_response = device.transmit(buildNvReadPublic(nv_index));
  if (public_response.isError()) {
    return public_response.takeError();
  }

  auto nv_public = parseNvReadPublic(public_response.get().payload);
  if (nv_public.isError()) {
    return nv_public.takeError();
  }

  const auto total = nv_public.get().data_size;
  if (total == 0) {
    return createError(Tpm2Error::NotFound)
           << "NV index " << toHex(nv_index) << " holds no data";
  }

  if (chunk_size == 0) {
    chunk_size = kDefaultNvBufferMax;
  }

  // Try index authorization first: the TCG EK Credential Profile sets
  // TPMA_NV_AUTHREAD with an empty authValue, so this succeeds unmodified on a
  // factory-provisioned TPM. Owner authorization is the fallback.
  for (const auto auth_handle : {nv_index, kRhOwner}) {
    std::vector<std::uint8_t> data;
    bool failed{false};

    while (data.size() < total) {
      const auto want = std::min<std::uint32_t>(
          chunk_size, static_cast<std::uint32_t>(total - data.size()));

      auto response =
          device.transmit(buildNvRead(auth_handle,
                                      nv_index,
                                      static_cast<std::uint16_t>(want),
                                      static_cast<std::uint16_t>(data.size())));
      if (response.isError()) {
        failed = true;
        break;
      }

      auto chunk = parseNvRead(response.get().payload);
      if (chunk.isError()) {
        failed = true;
        break;
      }

      auto bytes = chunk.take();
      if (bytes.empty()) {
        // No progress; stop rather than loop forever.
        failed = true;
        break;
      }

      data.insert(data.end(), bytes.begin(), bytes.end());
    }

    if (!failed && data.size() == total) {
      return data;
    }
  }

  return createError(Tpm2Error::NotFound)
         << "Could not read NV index " << toHex(nv_index)
         << " with index or owner authorization";
}

} // namespace osquery::tpm2

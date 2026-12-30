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

  // The count is device-supplied. The property list is the last thing in the
  // response, so the count has to account for every byte after it. Checking
  // that before looping also means a bogus count cannot drive a long loop.
  if (std::uint64_t{count} * kTaggedPropertySize != reader.remaining()) {
    return createError(Tpm2Error::MalformedResponse)
           << "GetCapability claims " << count << " properties in "
           << reader.remaining() << " bytes";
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

ExpectedSuccess<Tpm2Error> getCapabilityProperties(const Tpm2Transmit& transmit,
                                                   std::uint32_t first_property,
                                                   std::uint32_t count,
                                                   TpmProperties& properties) {
  // 64-bit, so a range ending past 0xFFFFFFFF cannot wrap.
  const std::uint64_t end{std::uint64_t{first_property} + count};
  std::uint64_t next{first_property};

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
      return Success{};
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

ExpectedSuccess<Tpm2Error> getCapabilityProperties(const Tpm2Device& device,
                                                   std::uint32_t first_property,
                                                   std::uint32_t count,
                                                   TpmProperties& properties) {
  return getCapabilityProperties(
      [&device](const std::vector<std::uint8_t>& command) {
        return device.transmit(command);
      },
      first_property,
      count,
      properties);
}

} // namespace osquery::tpm2

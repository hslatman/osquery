/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <string>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <gtest/gtest.h>

#include <osquery/utils/linux/tpm2/commands.h>
#include <osquery/utils/linux/tpm2/constants.h>

namespace osquery::tpm2 {

class Tpm2CommandsTests : public testing::Test {};

TEST_F(Tpm2CommandsTests, get_capability_command_is_wellformed) {
  auto command = buildGetCapability(kCapTpmProperties, kPtManufacturer, 1);

  // tag(2) + size(4) + code(4) + capability(4) + property(4) + count(4)
  ASSERT_EQ(command.size(), 22U);

  ByteReader reader(command);
  std::uint16_t tag{0};
  std::uint32_t size{0};
  std::uint32_t code{0};
  std::uint32_t capability{0};
  std::uint32_t property{0};
  std::uint32_t count{0};

  ASSERT_TRUE(reader.readU16(tag));
  ASSERT_TRUE(reader.readU32(size));
  ASSERT_TRUE(reader.readU32(code));
  ASSERT_TRUE(reader.readU32(capability));
  ASSERT_TRUE(reader.readU32(property));
  ASSERT_TRUE(reader.readU32(count));

  EXPECT_EQ(tag, kStNoSessions);
  EXPECT_EQ(size, 22U);
  EXPECT_EQ(code, kCcGetCapability);
  EXPECT_EQ(capability, kCapTpmProperties);
  EXPECT_EQ(property, kPtManufacturer);
  EXPECT_EQ(count, 1U);
}

namespace {

/// Build a TPM_CAP_TPM_PROPERTIES payload: moreData, capability, count, then
/// property/value pairs.
std::vector<std::uint8_t> buildPropertiesPayload(
    const std::vector<std::pair<std::uint32_t, std::uint32_t>>& properties,
    std::uint8_t more_data = 0,
    bool lie_about_count = false) {
  ByteWriter writer;
  writer.writeU8(more_data);
  writer.writeU32(kCapTpmProperties);
  writer.writeU32(lie_about_count
                      ? 0xFFFFFFFF
                      : static_cast<std::uint32_t>(properties.size()));

  for (const auto& property : properties) {
    writer.writeU32(property.first);
    writer.writeU32(property.second);
  }

  return writer.buffer();
}

} // namespace

TEST_F(Tpm2CommandsTests, parses_tpm_properties) {
  auto payload = buildPropertiesPayload(
      {{kPtManufacturer, 0x49465800}, {kPtVendorString1, 0x534C4239}});

  auto result = parseGetCapabilityProperties(payload);
  ASSERT_FALSE(result.isError());

  auto page = result.take();
  EXPECT_FALSE(page.more_data);
  const auto& properties = page.properties;
  ASSERT_EQ(properties.size(), 2U);
  EXPECT_EQ(properties.at(kPtManufacturer), 0x49465800U);
  EXPECT_EQ(properties.at(kPtVendorString1), 0x534C4239U);
}

TEST_F(Tpm2CommandsTests, parses_an_empty_property_list) {
  auto payload = buildPropertiesPayload({});

  auto result = parseGetCapabilityProperties(payload);
  ASSERT_FALSE(result.isError());
  EXPECT_TRUE(result.take().properties.empty());
}

TEST_F(Tpm2CommandsTests, rejects_a_property_count_larger_than_the_payload) {
  // The count is a device-supplied length. Trusting it would mean reading past
  // the buffer or allocating wildly.
  auto payload = buildPropertiesPayload({{kPtManufacturer, 1}}, 0, true);

  auto result = parseGetCapabilityProperties(payload);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2CommandsTests, rejects_a_truncated_properties_payload) {
  auto result = parseGetCapabilityProperties({0x00, 0x00});
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2CommandsTests, rejects_a_payload_for_a_different_capability) {
  ByteWriter writer;
  writer.writeU8(0);
  writer.writeU32(0x00000001); // TPM_CAP_ALGS, not what we asked for
  writer.writeU32(0);

  auto result = parseGetCapabilityProperties(writer.buffer());
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2CommandsTests, reports_that_the_tpm_has_more_properties) {
  auto payload = buildPropertiesPayload({{kPtManufacturer, 1}}, 1);

  auto result = parseGetCapabilityProperties(payload);
  ASSERT_FALSE(result.isError());
  EXPECT_TRUE(result.get().more_data);
}

TEST_F(Tpm2CommandsTests, rejects_a_more_data_value_other_than_yes_or_no) {
  // moreData is a TPMI_YES_NO: anything but 0 or 1 is a malformed response.
  auto payload = buildPropertiesPayload({{kPtManufacturer, 1}}, 2);

  auto result = parseGetCapabilityProperties(payload);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2CommandsTests, rejects_bytes_after_the_last_property) {
  // The property list is the last thing in the response, so its count has to
  // account for every byte after it.
  auto payload = buildPropertiesPayload({{kPtManufacturer, 1}});
  payload.insert(payload.end(), {0x00, 0x00, 0x00, 0x00});

  auto result = parseGetCapabilityProperties(payload);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

namespace {

/// A complete TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES) response.
std::vector<std::uint8_t> propertiesResponse(
    const std::vector<std::pair<std::uint32_t, std::uint32_t>>& properties,
    bool more_data = false,
    std::uint32_t rc = kRcSuccess) {
  const auto body = buildPropertiesPayload(properties, more_data ? 1 : 0);

  ByteWriter writer;
  writer.writeU16(kStNoSessions);
  writer.writeU32(
      static_cast<std::uint32_t>(kResponseHeaderSize + body.size()));
  writer.writeU32(rc);
  writer.writeBytes(body);

  return writer.buffer();
}

/// The fixed properties swtpm 0.10.2 reports, as tpm2_getcap shows them.
const std::vector<std::pair<std::uint32_t, std::uint32_t>> kSwtpmFixed{
    {0x100, 0x322E3000}, // TPM2_PT_FAMILY_INDICATOR "2.0"
    {0x101, 0}, // TPM2_PT_LEVEL
    {0x102, 0xB7}, // TPM2_PT_REVISION 1.83
    {0x103, 0x19}, // TPM2_PT_DAY_OF_YEAR
    {0x104, 0x7E8}, // TPM2_PT_YEAR
    {0x105, 0x49424D00}, // TPM2_PT_MANUFACTURER "IBM"
    {0x106, 0x53572020}, // TPM2_PT_VENDOR_STRING_1 "SW  "
    {0x107, 0x2054504D}, // TPM2_PT_VENDOR_STRING_2 " TPM"
    {0x108, 0}, // TPM2_PT_VENDOR_STRING_3
    {0x109, 0}, // TPM2_PT_VENDOR_STRING_4
    {0x10A, 0x1}, // TPM2_PT_VENDOR_TPM_TYPE
    {0x10B, 0x20240125}, // TPM2_PT_FIRMWARE_VERSION_1
    {0x10C, 0x120000}, // TPM2_PT_FIRMWARE_VERSION_2
    {0x10D, 0x400}, // TPM2_PT_INPUT_BUFFER
};

/// swtpm 0.10.2 (Fedora 44, aarch64), answering
/// GetCapability(TPM_CAP_TPM_PROPERTIES, 0x100, 0x80) and (0x200, 2).
const std::string kSwtpmFixedResponseHex =
    "8001000001830000000000000000060000002e00000100322e30000000010100"
    "00000000000102000000b7000001030000001900000104000007e80000010549"
    "424d000000010653572020000001072054504d00000108000000000000010900"
    "0000000000010a000000010000010b202401250000010c001200000000010d00"
    "0004000000010e000000030000010f0000000700000110000000030000011100"
    "00004000000112000000180000011300000003000001140000ffff0000011600"
    "0000000000011700000800000001180000000600000119000010000000011a00"
    "00000d0000011b000000060000011c000001000000011d000000ff0000011e00"
    "0010000000011f0000100000000120000000400000012100000a8c0000012200"
    "0001940000012300000001000001240000000000000125000001060000012600"
    "00001900000127000007e80000012800000080000001290000006e0000012a00"
    "00006e0000012b000000000000012c000004000000012d000000000000012e00"
    "000400";
const std::string kSwtpmVarResponseHex =
    "8001000000230000000001000000060000000200000200000004000000020180"
    "00000f";

std::vector<std::uint8_t> fromHex(const std::string& hex) {
  // Throws on an odd-length or non-hex string, so a damaged recording fails
  // the test instead of parsing as something else.
  const auto bytes = boost::algorithm::unhex(hex);
  return {bytes.begin(), bytes.end()};
}

/// Parse a whole GetCapability response, as getCapabilityProperties does.
Expected<CapabilityPage, Tpm2Error> parseProperties(
    const std::vector<std::uint8_t>& raw) {
  auto response = parseResponse(raw, kStNoSessions);
  if (response.isError()) {
    return response.takeError();
  }

  return parseGetCapabilityProperties(response.get().payload);
}

/// The first property a GetCapability command asks for.
std::uint32_t requestedProperty(const std::vector<std::uint8_t>& command) {
  ByteReader reader(command);
  std::uint16_t tag{0};
  std::uint32_t size{0};
  std::uint32_t code{0};
  std::uint32_t capability{0};
  std::uint32_t property{0};
  EXPECT_TRUE(reader.readU16(tag) && reader.readU32(size) &&
              reader.readU32(code) && reader.readU32(capability) &&
              reader.readU32(property));

  return property;
}

/// A fake TPM that answers each command with fn(command), a raw response.
Tpm2Transmit fakeTpm(
    std::function<std::vector<std::uint8_t>(const std::vector<std::uint8_t>&)>
        fn) {
  return [fn](const std::vector<std::uint8_t>& command)
             -> Expected<Tpm2Response, Tpm2Error> {
    return parseResponse(fn(command), kStNoSessions);
  };
}

constexpr std::uint32_t kPtFixed{0x100};
constexpr std::uint32_t kPtVar{0x200};

} // namespace

TEST_F(Tpm2CommandsTests, get_capability_command_bytes) {
  const std::vector<std::uint8_t> expected{
      0x80, 0x01, // TPM_ST_NO_SESSIONS
      0x00, 0x00, 0x00, 0x16, // commandSize
      0x00, 0x00, 0x01, 0x7A, // TPM_CC_GetCapability
      0x00, 0x00, 0x00, 0x06, // TPM_CAP_TPM_PROPERTIES
      0x00, 0x00, 0x01, 0x00, // property
      0x00, 0x00, 0x00, 0x80, // propertyCount
  };
  EXPECT_EQ(buildGetCapability(kCapTpmProperties, kPtFixed, 0x80), expected);
}

TEST_F(Tpm2CommandsTests, parses_recorded_swtpm_responses) {
  auto fixed = parseProperties(fromHex(kSwtpmFixedResponseHex));
  ASSERT_FALSE(fixed.isError());
  EXPECT_FALSE(fixed.get().more_data);
  EXPECT_EQ(fixed.get().properties.size(), 46U);
  EXPECT_EQ(fixed.get().properties.at(0x105), 0x49424D00U);

  // The state properties come with moreData set: the TPM has more after them.
  auto var = parseProperties(fromHex(kSwtpmVarResponseHex));
  ASSERT_FALSE(var.isError());
  EXPECT_TRUE(var.get().more_data);
  // TPM_PT_PERMANENT 0x400 is tpmGeneratedEPS; TPM_PT_STARTUP_CLEAR has
  // phEnable, shEnable, ehEnable, phEnableNV and orderly set.
  const TpmProperties expected{{0x200, 0x400}, {0x201, 0x8000000F}};
  EXPECT_EQ(var.get().properties, expected);
}

TEST_F(Tpm2CommandsTests, rejects_malformed_responses) {
  const auto good = propertiesResponse(kSwtpmFixed);

  auto rejects = [](const std::vector<std::uint8_t>& raw) {
    return parseProperties(raw).isError();
  };
  auto modified = [&good](std::size_t offset, std::uint8_t value) {
    auto raw = good;
    raw[offset] = value;
    return raw;
  };

  EXPECT_FALSE(rejects(good));

  EXPECT_TRUE(rejects({}));
  EXPECT_TRUE(rejects({good.begin(), good.begin() + 9}));
  // truncated, so the size no longer matches the header
  EXPECT_TRUE(rejects({good.begin(), good.end() - 4}));
  // an error code (TPM_RC_FAILURE)
  EXPECT_TRUE(rejects(propertiesResponse(kSwtpmFixed, false, 0x101)));
  // a header-only success response
  auto header_only = std::vector<std::uint8_t>{good.begin(), good.begin() + 10};
  header_only[5] = 0x0A;
  EXPECT_TRUE(rejects(header_only));
  // a different capability
  EXPECT_TRUE(rejects(modified(14, 0x05)));
  // more properties claimed than the response holds
  EXPECT_TRUE(rejects(modified(18, 0x7F)));
  // fewer properties claimed than the response holds
  EXPECT_TRUE(rejects(modified(18, static_cast<std::uint8_t>(good[18] - 1))));
  // bytes after the last property, with the header size covering them
  auto trailing = good;
  trailing.insert(trailing.end(), 4, 0x00);
  trailing[5] = static_cast<std::uint8_t>(trailing[5] + 4);
  EXPECT_TRUE(rejects(trailing));
  // a tag other than TPM_ST_NO_SESSIONS (here TPM_ST_SESSIONS)
  EXPECT_TRUE(rejects(modified(1, 0x02)));
  // a moreData value other than 0 or 1
  EXPECT_TRUE(rejects(modified(10, 0x02)));
}

TEST_F(Tpm2CommandsTests, reads_properties_from_a_recorded_tpm) {
  std::vector<std::uint32_t> requested;
  auto tpm = fakeTpm([&requested](const std::vector<std::uint8_t>& command) {
    requested.push_back(requestedProperty(command));
    return fromHex(requestedProperty(command) == kPtFixed
                       ? kSwtpmFixedResponseHex
                       : kSwtpmVarResponseHex);
  });

  TpmProperties properties;
  ASSERT_FALSE(
      getCapabilityProperties(tpm, kPtFixed, 13, properties).isError());
  ASSERT_FALSE(getCapabilityProperties(tpm, kPtVar, 2, properties).isError());

  // Neither the properties past 0x10C in the first response nor moreData on
  // the state properties leads to another request: both ranges are complete.
  EXPECT_EQ(requested, (std::vector<std::uint32_t>{kPtFixed, kPtVar}));
  EXPECT_EQ(properties.size(), 15U);
}

TEST_F(Tpm2CommandsTests, reads_properties_in_parts) {
  // A TPM that returns at most two properties per response.
  std::vector<std::uint32_t> starts;
  auto tpm = fakeTpm([&starts](const std::vector<std::uint8_t>& command) {
    const auto first = requestedProperty(command);
    starts.push_back(first);
    std::vector<std::pair<std::uint32_t, std::uint32_t>> batch;
    for (auto tag = first; tag < first + 2 && tag <= 0x104; ++tag) {
      batch.emplace_back(tag, tag * 10);
    }
    return propertiesResponse(batch, first + 2 <= 0x104);
  });

  TpmProperties properties;
  ASSERT_FALSE(
      getCapabilityProperties(tpm, kPtFixed, 0x80, properties).isError());
  EXPECT_EQ(starts, (std::vector<std::uint32_t>{0x100, 0x102, 0x104}));
  EXPECT_EQ(properties.size(), 5U);
  EXPECT_EQ(properties.at(0x104), 0x104U * 10);
}

TEST_F(Tpm2CommandsTests, stops_reading_past_the_range) {
  // The TPM carries on into the next group, and claims more data.
  int requests{0};
  auto tpm = fakeTpm([&requests](const std::vector<std::uint8_t>&) {
    ++requests;
    return propertiesResponse({{0x100, 1}, {0x101, 2}, {0x200, 3}}, true);
  });

  TpmProperties properties;
  ASSERT_FALSE(
      getCapabilityProperties(tpm, kPtFixed, 0x80, properties).isError());
  EXPECT_EQ(requests, 1);
  EXPECT_EQ(properties, (TpmProperties{{0x100, 1}, {0x101, 2}}));
}

TEST_F(Tpm2CommandsTests, fails_without_progress) {
  // A TPM that always claims more data but keeps returning the same property.
  int requests{0};
  auto tpm = fakeTpm([&requests](const std::vector<std::uint8_t>&) {
    ++requests;
    return propertiesResponse({{0x100, 1}}, true);
  });

  TpmProperties properties;
  auto result = getCapabilityProperties(tpm, kPtFixed, 0x80, properties);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
  EXPECT_EQ(requests, 2);
  EXPECT_EQ(properties.size(), 1U);
}

TEST_F(Tpm2CommandsTests, fails_when_the_request_budget_runs_out) {
  // A TPM that returns one property per response, always with moreData set,
  // over a range longer than the request budget.
  int requests{0};
  auto tpm = fakeTpm([&requests](const std::vector<std::uint8_t>& command) {
    ++requests;
    const auto first = requestedProperty(command);
    return propertiesResponse({{first, first}}, true);
  });

  TpmProperties properties;
  auto result = getCapabilityProperties(tpm, kPtFixed, 0x80, properties);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(requests, 16);
  // What did come back is kept.
  EXPECT_EQ(properties.size(), 16U);

  // The same TPM is read in full when the range fits the budget, as the 13
  // fixed properties tpm_info reports do.
  requests = 0;
  properties.clear();
  EXPECT_FALSE(
      getCapabilityProperties(tpm, kPtFixed, 13, properties).isError());
  EXPECT_EQ(requests, 13);
  EXPECT_EQ(properties.size(), 13U);
}

TEST_F(Tpm2CommandsTests, keeps_earlier_results_on_error) {
  // The first response succeeds and claims more data; the next request fails.
  int requests{0};
  Tpm2Transmit tpm = [&requests](const std::vector<std::uint8_t>&)
      -> Expected<Tpm2Response, Tpm2Error> {
    if (++requests > 1) {
      return createError(Tpm2Error::TransmitFailed) << "read failed";
    }
    return parseResponse(propertiesResponse({{0x100, 1}, {0x101, 2}}, true),
                         kStNoSessions);
  };

  TpmProperties properties;
  auto result = getCapabilityProperties(tpm, kPtFixed, 0x80, properties);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::TransmitFailed);
  EXPECT_EQ(requests, 2);
  EXPECT_EQ(properties, (TpmProperties{{0x100, 1}, {0x101, 2}}));
}

TEST_F(Tpm2CommandsTests, malformed_responses_add_nothing) {
  // The second response claims a property past what it holds.
  int requests{0};
  auto tpm = fakeTpm([&requests](const std::vector<std::uint8_t>&) {
    if (++requests == 1) {
      return propertiesResponse({{0x100, 1}}, true);
    }
    auto raw = propertiesResponse({{0x101, 2}, {0x102, 3}});
    raw[18] = 0x03;
    return raw;
  });

  TpmProperties properties;
  ASSERT_TRUE(
      getCapabilityProperties(tpm, kPtFixed, 0x80, properties).isError());
  EXPECT_EQ(properties, (TpmProperties{{0x100, 1}}));
}

TEST_F(Tpm2CommandsTests, reports_transport_errors) {
  Tpm2Transmit tpm = [](const std::vector<std::uint8_t>&)
      -> Expected<Tpm2Response, Tpm2Error> {
    return createError(Tpm2Error::TransmitFailed) << "write failed";
  };

  TpmProperties properties;
  auto result = getCapabilityProperties(tpm, kPtFixed, 0x80, properties);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::TransmitFailed);
  EXPECT_TRUE(properties.empty());
}

} // namespace osquery::tpm2

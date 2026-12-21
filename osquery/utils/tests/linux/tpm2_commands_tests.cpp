/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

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

TEST_F(Tpm2CommandsTests, read_public_command_is_wellformed) {
  auto command = buildReadPublic(kEkHandleRsa);

  // tag(2) + size(4) + code(4) + handle(4)
  ASSERT_EQ(command.size(), 14U);

  ByteReader reader(command);
  std::uint16_t tag{0};
  std::uint32_t size{0};
  std::uint32_t code{0};
  std::uint32_t handle{0};

  ASSERT_TRUE(reader.readU16(tag));
  ASSERT_TRUE(reader.readU32(size));
  ASSERT_TRUE(reader.readU32(code));
  ASSERT_TRUE(reader.readU32(handle));

  EXPECT_EQ(tag, kStNoSessions);
  EXPECT_EQ(size, 14U);
  EXPECT_EQ(code, kCcReadPublic);
  EXPECT_EQ(handle, kEkHandleRsa);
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

namespace {

/// A TPM holding the given properties. Like a real one, it answers a request
/// with the properties from the requested one onward, at most page_size of
/// them, and sets moreData while any remain. It does not stop at the end of
/// the requested range.
class FakeTpm final {
 public:
  FakeTpm(TpmProperties properties, std::size_t page_size)
      : properties_(std::move(properties)), page_size_(page_size) {}

  Expected<Tpm2Response, Tpm2Error> operator()(
      const std::vector<std::uint8_t>& command) {
    ++requests;

    ByteReader reader(command);
    std::uint16_t tag{0};
    std::uint32_t size{0};
    std::uint32_t code{0};
    std::uint32_t capability{0};
    std::uint32_t property{0};
    std::uint32_t count{0};
    EXPECT_TRUE(reader.readU16(tag) && reader.readU32(size) &&
                reader.readU32(code) && reader.readU32(capability) &&
                reader.readU32(property) && reader.readU32(count));

    std::vector<std::pair<std::uint32_t, std::uint32_t>> page;
    auto it = properties_.lower_bound(property);
    while (it != properties_.end() && page.size() < count &&
           page.size() < page_size_) {
      page.emplace_back(*it);
      ++it;
    }

    Tpm2Response response;
    response.tag = kStNoSessions;
    response.code = kRcSuccess;
    response.payload =
        buildPropertiesPayload(page, it != properties_.end() ? 1 : 0);

    return response;
  }

  int requests{0};

 private:
  TpmProperties properties_;
  std::size_t page_size_;
};

/// Run getCapabilityProperties against a fake TPM, counting its requests.
Expected<TpmProperties, Tpm2Error> getFromFake(FakeTpm& tpm,
                                               std::uint32_t first,
                                               std::uint32_t count) {
  return getCapabilityProperties(
      [&tpm](const std::vector<std::uint8_t>& command) { return tpm(command); },
      first,
      count);
}

} // namespace

TEST_F(Tpm2CommandsTests, gets_properties_in_one_request_when_they_fit) {
  FakeTpm tpm({{0x100, 1}, {0x101, 2}}, 16);

  auto result = getFromFake(tpm, 0x100, 2);
  ASSERT_FALSE(result.isError());

  const TpmProperties expected{{0x100, 1}, {0x101, 2}};
  EXPECT_EQ(result.get(), expected);
  EXPECT_EQ(tpm.requests, 1);
}

TEST_F(Tpm2CommandsTests, follows_more_data_across_responses) {
  FakeTpm tpm({{0x100, 1}, {0x101, 2}, {0x102, 3}, {0x103, 4}, {0x104, 5}}, 2);

  auto result = getFromFake(tpm, 0x100, 5);
  ASSERT_FALSE(result.isError());

  const TpmProperties expected{
      {0x100, 1}, {0x101, 2}, {0x102, 3}, {0x103, 4}, {0x104, 5}};
  EXPECT_EQ(result.get(), expected);
  EXPECT_EQ(tpm.requests, 3);
}

TEST_F(Tpm2CommandsTests, stops_at_the_end_of_the_requested_range) {
  // The TPM still claims more data after the second property, but those
  // properties were not asked for.
  FakeTpm tpm({{0x100, 1}, {0x101, 2}, {0x102, 3}, {0x200, 4}}, 1);

  auto result = getFromFake(tpm, 0x100, 2);
  ASSERT_FALSE(result.isError());

  const TpmProperties expected{{0x100, 1}, {0x101, 2}};
  EXPECT_EQ(result.get(), expected);
  EXPECT_EQ(tpm.requests, 2);
}

TEST_F(Tpm2CommandsTests, leaves_out_properties_past_the_requested_range) {
  // A TPM may return properties past the range; they are not reported.
  auto result = getCapabilityProperties(
      [](const std::vector<std::uint8_t>&)
          -> Expected<Tpm2Response, Tpm2Error> {
        Tpm2Response response;
        response.tag = kStNoSessions;
        response.payload = buildPropertiesPayload({{0x100, 1}, {0x200, 3}}, 1);
        return response;
      },
      0x100,
      2);
  ASSERT_FALSE(result.isError());

  const TpmProperties expected{{0x100, 1}};
  EXPECT_EQ(result.get(), expected);
}

TEST_F(Tpm2CommandsTests, fails_when_more_data_brings_nothing_new) {
  int requests{0};
  auto result = getCapabilityProperties(
      [&requests](const std::vector<std::uint8_t>&)
          -> Expected<Tpm2Response, Tpm2Error> {
        ++requests;
        Tpm2Response response;
        response.tag = kStNoSessions;
        response.payload = buildPropertiesPayload({}, 1);
        return response;
      },
      0x100,
      2);

  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
  EXPECT_EQ(requests, 1);
}

TEST_F(Tpm2CommandsTests, gives_up_on_a_tpm_that_keeps_claiming_more_data) {
  // One property per response over a long range: the client must stop asking
  // well before the range is exhausted rather than follow the TPM forever.
  TpmProperties many;
  for (std::uint32_t property = 0x100; property < 0x100 + 1000; ++property) {
    many.emplace(property, property);
  }
  FakeTpm tpm(many, 1);

  auto result = getFromFake(tpm, 0x100, 1000);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
  EXPECT_LT(tpm.requests, 100);
}

TEST_F(Tpm2CommandsTests, passes_a_transmit_failure_through) {
  auto result = getCapabilityProperties(
      [](const std::vector<std::uint8_t>&)
          -> Expected<Tpm2Response, Tpm2Error> {
        return createError(Tpm2Error::TransmitFailed) << "write failed";
      },
      0x100,
      2);

  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::TransmitFailed);
}

namespace {

/// A minimal but structurally valid RSA TPMT_PUBLIC.
std::vector<std::uint8_t> minimalRsaPublicArea() {
  std::vector<std::uint8_t> modulus(256, 0xA5);
  modulus.front() = 0xC7;
  modulus.back() = 0x8B;

  ByteWriter writer;
  writer.writeU16(kAlgRsa);
  writer.writeU16(0x000B);
  writer.writeU32(0x000300B2);
  writer.writeU16(0); // empty authPolicy
  writer.writeU16(kAlgNull); // symmetric
  writer.writeU16(kAlgNull); // scheme
  writer.writeU16(2048);
  writer.writeU32(0);
  writer.writeU16(static_cast<std::uint16_t>(modulus.size()));
  writer.writeBytes(modulus);

  return writer.buffer();
}

/// Build a TPM2_ReadPublic payload: outPublic(TPM2B), name(TPM2B),
/// qualifiedName(TPM2B).
std::vector<std::uint8_t> buildReadPublicPayload(
    const std::vector<std::uint8_t>& tpmt_public) {
  ByteWriter writer;
  writer.writeU16(static_cast<std::uint16_t>(tpmt_public.size()));
  writer.writeBytes(tpmt_public);
  writer.writeU16(2);
  writer.writeBytes({0x00, 0x0B});
  writer.writeU16(0);

  return writer.buffer();
}

} // namespace

TEST_F(Tpm2CommandsTests, parses_a_read_public_response) {
  auto payload = buildReadPublicPayload(minimalRsaPublicArea());

  auto result = parseReadPublic(payload);
  ASSERT_FALSE(result.isError());

  auto area = result.take();
  EXPECT_EQ(area.type, kAlgRsa);
  EXPECT_EQ(area.key_bits, 2048);
  EXPECT_NE(area.key.get(), nullptr);
}

TEST_F(Tpm2CommandsTests, rejects_a_read_public_response_with_a_lying_length) {
  ByteWriter writer;
  writer.writeU16(0xFFFF); // outPublic claims 65535 bytes
  writer.writeBytes({0x00, 0x01});

  auto result = parseReadPublic(writer.buffer());
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2CommandsTests, rejects_an_empty_read_public_response) {
  auto result = parseReadPublic({});
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

} // namespace osquery::tpm2

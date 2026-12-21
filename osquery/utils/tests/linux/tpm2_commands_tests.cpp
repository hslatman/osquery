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

  auto properties = result.take();
  ASSERT_EQ(properties.size(), 2U);
  EXPECT_EQ(properties.at(kPtManufacturer), 0x49465800U);
  EXPECT_EQ(properties.at(kPtVendorString1), 0x534C4239U);
}

TEST_F(Tpm2CommandsTests, parses_an_empty_property_list) {
  auto payload = buildPropertiesPayload({});

  auto result = parseGetCapabilityProperties(payload);
  ASSERT_FALSE(result.isError());
  EXPECT_TRUE(result.take().empty());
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

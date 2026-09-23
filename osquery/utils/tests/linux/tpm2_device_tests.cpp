/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <osquery/utils/linux/tpm2/constants.h>
#include <osquery/utils/linux/tpm2/device.h>

namespace osquery::tpm2 {

class Tpm2DeviceTests : public testing::Test {};

namespace {

/// Assemble a response: tag, size, code, then body. The size field is computed
/// unless overridden, so tests can deliberately lie about it.
std::vector<std::uint8_t> buildResponse(std::uint16_t tag,
                                        std::uint32_t code,
                                        const std::vector<std::uint8_t>& body,
                                        bool lie_about_size = false) {
  ByteWriter writer;
  writer.writeU16(tag);
  writer.writeU32(0);
  writer.writeU32(code);
  writer.writeBytes(body);

  writer.patchU32(
      2,
      lie_about_size ? 0xFFFFFFFF : static_cast<std::uint32_t>(writer.size()));

  return writer.buffer();
}

} // namespace

TEST_F(Tpm2DeviceTests, accepts_a_wellformed_response) {
  const std::vector<std::uint8_t> body{0xAA, 0xBB, 0xCC};
  auto raw = buildResponse(kStNoSessions, kRcSuccess, body);

  auto result = parseResponse(raw);
  ASSERT_FALSE(result.isError());

  auto response = result.take();
  EXPECT_EQ(response.tag, kStNoSessions);
  EXPECT_EQ(response.code, kRcSuccess);
  EXPECT_EQ(response.payload, body);
}

TEST_F(Tpm2DeviceTests, accepts_a_response_with_an_empty_payload) {
  auto raw = buildResponse(kStNoSessions, kRcSuccess, {});

  auto result = parseResponse(raw);
  ASSERT_FALSE(result.isError());
  EXPECT_TRUE(result.take().payload.empty());
}

TEST_F(Tpm2DeviceTests, rejects_an_empty_response) {
  auto result = parseResponse({});
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, rejects_a_truncated_header) {
  const std::vector<std::uint8_t> raw(kResponseHeaderSize - 1, 0x00);

  auto result = parseResponse(raw);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, rejects_a_size_field_that_disagrees_with_the_input) {
  auto raw = buildResponse(kStNoSessions, kRcSuccess, {0xAA}, true);

  auto result = parseResponse(raw);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, rejects_a_size_field_smaller_than_the_header) {
  auto raw = buildResponse(kStNoSessions, kRcSuccess, {});

  // Rewrite the size field to 4, which is below the 10-byte minimum.
  raw[2] = 0x00;
  raw[3] = 0x00;
  raw[4] = 0x00;
  raw[5] = 0x04;

  auto result = parseResponse(raw);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, rejects_an_oversized_response) {
  const std::vector<std::uint8_t> body(kMaxResponseSize, 0x00);
  auto raw = buildResponse(kStNoSessions, kRcSuccess, body);

  auto result = parseResponse(raw);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, surfaces_a_nonsuccess_response_code) {
  // 0x0000018B is TPM_RC_HANDLE with the format-one handle bit set, the code a
  // TPM returns for an absent persistent handle.
  auto raw = buildResponse(kStNoSessions, 0x0000018B, {});

  auto result = parseResponse(raw);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::ResponseCode);
}

TEST_F(Tpm2DeviceTests, open_degrades_without_a_tpm) {
  // On a runner with no TPM this must report DeviceUnavailable, not crash. On a
  // machine that has one it must succeed. Both are acceptable; a crash or a
  // different error code is not.
  auto result = Tpm2Device::open();
  if (result.isError()) {
    EXPECT_EQ(result.getErrorCode(), Tpm2Error::DeviceUnavailable);
  }
}

} // namespace osquery::tpm2

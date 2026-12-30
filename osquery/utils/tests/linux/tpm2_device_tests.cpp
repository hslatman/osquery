/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cstdlib>
#include <string>

#include <sys/stat.h>
#include <unistd.h>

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

  auto result = parseResponse(raw, kStNoSessions);
  ASSERT_FALSE(result.isError());

  auto response = result.take();
  EXPECT_EQ(response.tag, kStNoSessions);
  EXPECT_EQ(response.code, kRcSuccess);
  EXPECT_EQ(response.payload, body);
}

TEST_F(Tpm2DeviceTests, accepts_a_response_with_an_empty_payload) {
  auto raw = buildResponse(kStNoSessions, kRcSuccess, {});

  auto result = parseResponse(raw, kStNoSessions);
  ASSERT_FALSE(result.isError());
  EXPECT_TRUE(result.take().payload.empty());
}

TEST_F(Tpm2DeviceTests, rejects_an_empty_response) {
  auto result = parseResponse({}, kStNoSessions);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, rejects_a_truncated_header) {
  const std::vector<std::uint8_t> raw(kResponseHeaderSize - 1, 0x00);

  auto result = parseResponse(raw, kStNoSessions);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, rejects_a_size_field_that_disagrees_with_the_input) {
  auto raw = buildResponse(kStNoSessions, kRcSuccess, {0xAA}, true);

  auto result = parseResponse(raw, kStNoSessions);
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

  auto result = parseResponse(raw, kStNoSessions);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, rejects_an_oversized_response) {
  const std::vector<std::uint8_t> body(kMaxResponseSize, 0x00);
  auto raw = buildResponse(kStNoSessions, kRcSuccess, body);

  auto result = parseResponse(raw, kStNoSessions);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, surfaces_a_nonsuccess_response_code) {
  // 0x0000018B is TPM_RC_HANDLE with the format-one handle bit set, the code a
  // TPM returns for an absent persistent handle.
  auto raw = buildResponse(kStNoSessions, 0x0000018B, {});

  auto result = parseResponse(raw, kStNoSessions);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::ResponseCode);
}

TEST_F(Tpm2DeviceTests, rejects_a_success_response_with_another_tag) {
  // A command sent without sessions is answered without sessions.
  auto raw = buildResponse(kStSessions, kRcSuccess, {});

  auto result = parseResponse(raw, kStNoSessions);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, reports_an_error_response_whatever_the_command_tag) {
  // A TPM answers any failed command with TPM_ST_NO_SESSIONS, including one
  // sent with sessions, so the response code is what gets reported.
  auto raw = buildResponse(kStNoSessions, 0x00000101, {});

  auto result = parseResponse(raw, kStSessions);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::ResponseCode);
}

TEST_F(Tpm2DeviceTests, open_degrades_without_a_tpm) {
  // On a runner with no TPM this must report DeviceUnavailable, not crash. On a
  // machine that has one it must succeed. Both are acceptable; a crash or a
  // different error code is not.
  auto result = Tpm2Device::open("tpm0");
  if (result.isError()) {
    EXPECT_EQ(result.getErrorCode(), Tpm2Error::DeviceUnavailable);
  }
}

TEST_F(Tpm2DeviceTests, maps_a_tpm_to_its_resource_manager) {
  EXPECT_EQ(resourceManagerPath("tpm0"), "/dev/tpmrm0");
  EXPECT_EQ(resourceManagerPath("tpm12"), "/dev/tpmrm12");
}

TEST_F(Tpm2DeviceTests, maps_nothing_but_a_tpm_name) {
  // Anything else would let a caller reach a node other than a resource
  // manager, such as the single-user /dev/tpmN.
  EXPECT_EQ(resourceManagerPath(""), "");
  EXPECT_EQ(resourceManagerPath("tpm"), "");
  EXPECT_EQ(resourceManagerPath("tpmrm0"), "");
  EXPECT_EQ(resourceManagerPath("tpm0a"), "");
  EXPECT_EQ(resourceManagerPath("tpm0/../../tpm0"), "");
  EXPECT_EQ(resourceManagerPath("/dev/tpm0"), "");
}

TEST_F(Tpm2DeviceTests, open_refuses_a_name_that_is_not_a_tpm) {
  auto result = Tpm2Device::open("../tpm0");
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::DeviceUnavailable);
}

TEST_F(Tpm2DeviceTests, lists_the_tpms_in_a_class_directory) {
  char path[] = "/tmp/tpm2_device_tests.XXXXXX";
  ASSERT_NE(::mkdtemp(path), nullptr);
  const std::string dir{path};

  // tpmrm entries belong in /sys/class/tpmrm; they and anything else that is
  // not a TPM must not be reported.
  for (const auto* name : {"tpm1", "tpm0", "tpmrm0", "tpm", "other"}) {
    ASSERT_EQ(::mkdir((dir + "/" + name).c_str(), 0700), 0);
  }

  const std::vector<std::string> expected{"tpm0", "tpm1"};
  EXPECT_EQ(listTpmDevices(dir), expected);

  for (const auto* name : {"tpm1", "tpm0", "tpmrm0", "tpm", "other"}) {
    ::rmdir((dir + "/" + name).c_str());
  }
  ::rmdir(dir.c_str());
}

TEST_F(Tpm2DeviceTests, lists_no_tpms_without_a_class_directory) {
  EXPECT_TRUE(listTpmDevices("/nonexistent/sys/class/tpm").empty());
}

} // namespace osquery::tpm2

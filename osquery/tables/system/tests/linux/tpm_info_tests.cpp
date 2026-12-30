/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <gtest/gtest.h>

#include <osquery/tables/system/linux/tpm_info.h>
#include <osquery/utils/linux/tpm2/constants.h>
#include <osquery/utils/linux/tpm2/device.h>

namespace osquery {
namespace tables {

namespace {

using tpm2::TpmProperties;

TpmProperties properties(
    const std::vector<std::pair<std::uint32_t, std::uint32_t>>& list) {
  return {list.begin(), list.end()};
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

/// Parse a recorded GetCapability response, adding its properties.
void parseRecording(const std::string& hex, TpmProperties& properties) {
  // unhex throws on an odd-length or non-hex string, so a damaged recording
  // fails the test instead of parsing as something else.
  const auto bytes = boost::algorithm::unhex(hex);
  auto response =
      tpm2::parseResponse({bytes.begin(), bytes.end()}, tpm2::kStNoSessions);
  ASSERT_FALSE(response.isError());
  auto page = tpm2::parseGetCapabilityProperties(response.get().payload);
  ASSERT_FALSE(page.isError());
  properties.insert(page.get().properties.begin(), page.get().properties.end());
}

} // namespace

class TpmInfoTests : public testing::Test {};

TEST_F(TpmInfoTests, tpm2_fixed_properties) {
  Row row;
  tpm2PropertiesToRow(properties(kSwtpmFixed), row);

  EXPECT_EQ(row["spec_version"], "2.0, 0, 1.83");
  EXPECT_EQ(row["manufacturer_id"], "1229081856");
  EXPECT_EQ(row["manufacturer_name"], "IBM");
  EXPECT_EQ(row["product_name"], "SW   TPM");
  EXPECT_EQ(row["manufacturer_version"], "8228.293.18.0");

  // Without the variable properties, the state columns are left unset.
  EXPECT_EQ(row.count("enabled"), 0U);
  EXPECT_EQ(row.count("activated"), 0U);
  EXPECT_EQ(row.count("owned"), 0U);
}

TEST_F(TpmInfoTests, tpm2_hardware_style_values) {
  // Values shaped like an Infineon SLB9670's: a vendor string that ends in a
  // NUL, and a firmware version whose low 16-bit part is 0.
  Row row;
  tpm2PropertiesToRow(properties({
                          {0x100, 0x322E3000},
                          {0x101, 0},
                          {0x102, 0x74}, // 1.16
                          {0x105, 0x49465800},
                          {0x106, 0x534C4239},
                          {0x107, 0x36373000},
                          {0x108, 0},
                          {0x109, 0},
                          {0x10B, 0x00070055},
                          {0x10C, 0x11CB0000},
                      }),
                      row);

  EXPECT_EQ(row["spec_version"], "2.0, 0, 1.16");
  EXPECT_EQ(row["manufacturer_id"], "1229346816");
  EXPECT_EQ(row["manufacturer_name"], "IFX");
  EXPECT_EQ(row["product_name"], "SLB9670");
  EXPECT_EQ(row["manufacturer_version"], "7.85.4555.0");
}

TEST_F(TpmInfoTests, tpm2_state_properties) {
  auto state = [](std::uint32_t permanent, std::uint32_t startup_clear) {
    Row row;
    tpm2PropertiesToRow(properties({
                            {0x200, permanent},
                            {0x201, startup_clear},
                        }),
                        row);
    return row;
  };

  // A freshly started TPM: all hierarchies enabled, no owner authorization.
  auto row = state(0, 0x8000000F);
  EXPECT_EQ(row["enabled"], "1");
  EXPECT_EQ(row["activated"], "1");
  EXPECT_EQ(row["owned"], "0");

  // ownerAuthSet
  EXPECT_EQ(state(0x1, 0x8000000F)["owned"], "1");

  // The storage or endorsement hierarchy disabled.
  EXPECT_EQ(state(0, 0x8000000D)["enabled"], "0");
  EXPECT_EQ(state(0, 0x8000000B)["enabled"], "0");
  // Only the platform hierarchy disabled.
  EXPECT_EQ(state(0, 0x8000000E)["enabled"], "1");
}

TEST_F(TpmInfoTests, swtpm_recorded_responses) {
  TpmProperties properties;
  parseRecording(kSwtpmFixedResponseHex, properties);
  parseRecording(kSwtpmVarResponseHex, properties);

  Row row;
  tpm2PropertiesToRow(properties, row);
  EXPECT_EQ(row["spec_version"], "2.0, 0, 1.83");
  EXPECT_EQ(row["manufacturer_id"], "1229081856");
  EXPECT_EQ(row["manufacturer_name"], "IBM");
  EXPECT_EQ(row["product_name"], "SW   TPM");
  EXPECT_EQ(row["manufacturer_version"], "8228.293.18.0");
  EXPECT_EQ(row["enabled"], "1");
  EXPECT_EQ(row["activated"], "1");
  // TPM2_PT_PERMANENT is 0x400: tpmGeneratedEPS, but no owner authorization.
  EXPECT_EQ(row["owned"], "0");
}

TEST_F(TpmInfoTests, missing_properties) {
  Row row;
  tpm2PropertiesToRow({}, row);
  EXPECT_EQ(row.count("spec_version"), 0U);
  EXPECT_EQ(row.count("manufacturer_id"), 0U);
  EXPECT_EQ(row.count("manufacturer_version"), 0U);
  EXPECT_EQ(row["product_name"], "");
}

TEST_F(TpmInfoTests, tpm12_caps) {
  Row row;
  tpm12CapsToRow(
      "Manufacturer: 0x49465800\n"
      "TCG version: 1.2\n"
      "Firmware version: 3.17\n",
      row);

  EXPECT_EQ(row["manufacturer_id"], "1229346816");
  EXPECT_EQ(row["manufacturer_name"], "IFX");
  EXPECT_EQ(row["spec_version"], "1.2");
  EXPECT_EQ(row["manufacturer_version"], "3.17");
}

TEST_F(TpmInfoTests, tpm12_caps_malformed) {
  Row row;
  tpm12CapsToRow("Manufacturer: not-hex\nno colon here\n", row);
  EXPECT_TRUE(row.empty());
}

} // namespace tables
} // namespace osquery

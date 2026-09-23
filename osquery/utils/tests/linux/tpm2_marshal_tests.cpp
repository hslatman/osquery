/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <cstdint>

#include <osquery/utils/linux/tpm2/marshal.h>

namespace osquery::tpm2 {

class Tpm2MarshalTests : public testing::Test {};

TEST_F(Tpm2MarshalTests, reads_big_endian_u16) {
  const std::vector<std::uint8_t> buffer{0xBE, 0xEF};
  ByteReader reader(buffer);

  std::uint16_t value{0};
  ASSERT_TRUE(reader.readU16(value));
  EXPECT_EQ(value, 0xBEEFU);
  EXPECT_EQ(reader.remaining(), 0U);
}

TEST_F(Tpm2MarshalTests, reads_big_endian_u32) {
  const std::vector<std::uint8_t> buffer{0xDE, 0xAD, 0xBE, 0xEF};
  ByteReader reader(buffer);

  std::uint32_t value{0};
  ASSERT_TRUE(reader.readU32(value));
  EXPECT_EQ(value, 0xDEADBEEFU);
}

TEST_F(Tpm2MarshalTests, refuses_to_read_past_the_end) {
  const std::vector<std::uint8_t> buffer{0x01, 0x02};
  ByteReader reader(buffer);

  std::uint32_t value{0};
  EXPECT_FALSE(reader.readU32(value));

  // A failed read must not consume anything.
  EXPECT_EQ(reader.remaining(), 2U);
}

TEST_F(Tpm2MarshalTests, refuses_to_read_from_an_empty_buffer) {
  const std::vector<std::uint8_t> buffer;
  ByteReader reader(buffer);

  std::uint8_t value{0};
  EXPECT_FALSE(reader.readU8(value));
  EXPECT_EQ(reader.remaining(), 0U);
}

TEST_F(Tpm2MarshalTests, reads_a_sized_buffer) {
  const std::vector<std::uint8_t> buffer{0x00, 0x03, 0xAA, 0xBB, 0xCC, 0xFF};
  ByteReader reader(buffer);

  std::vector<std::uint8_t> out;
  ASSERT_TRUE(reader.readSizedBuffer(out));
  EXPECT_EQ(out, std::vector<std::uint8_t>({0xAA, 0xBB, 0xCC}));
  EXPECT_EQ(reader.remaining(), 1U);
}

TEST_F(Tpm2MarshalTests, reads_an_empty_sized_buffer) {
  const std::vector<std::uint8_t> buffer{0x00, 0x00};
  ByteReader reader(buffer);

  std::vector<std::uint8_t> out{0xFF};
  ASSERT_TRUE(reader.readSizedBuffer(out));
  EXPECT_TRUE(out.empty());
}

TEST_F(Tpm2MarshalTests, rejects_a_sized_buffer_longer_than_the_input) {
  // Claims 1024 bytes but only two follow. This is the attack shape that
  // matters: a device-supplied length must never be trusted.
  const std::vector<std::uint8_t> buffer{0x04, 0x00, 0xAA, 0xBB};
  ByteReader reader(buffer);

  std::vector<std::uint8_t> out;
  EXPECT_FALSE(reader.readSizedBuffer(out));
  EXPECT_EQ(reader.remaining(), 4U);
}

TEST_F(Tpm2MarshalTests, rejects_a_sized_buffer_with_a_truncated_length) {
  const std::vector<std::uint8_t> buffer{0x00};
  ByteReader reader(buffer);

  std::vector<std::uint8_t> out;
  EXPECT_FALSE(reader.readSizedBuffer(out));
}

TEST_F(Tpm2MarshalTests, rejects_an_overflowing_byte_count) {
  const std::vector<std::uint8_t> buffer{0x01, 0x02, 0x03, 0x04};
  ByteReader reader(buffer);

  std::vector<std::uint8_t> out;
  EXPECT_FALSE(reader.readBytes(SIZE_MAX, out));
  EXPECT_EQ(reader.remaining(), 4U);
}

TEST_F(Tpm2MarshalTests, skip_advances_and_is_bounded) {
  const std::vector<std::uint8_t> buffer{0x01, 0x02, 0x03, 0x04};
  ByteReader reader(buffer);

  ASSERT_TRUE(reader.skip(3));
  EXPECT_EQ(reader.remaining(), 1U);
  EXPECT_FALSE(reader.skip(2));
  EXPECT_EQ(reader.remaining(), 1U);
}

TEST_F(Tpm2MarshalTests, sequential_reads_advance_the_cursor) {
  const std::vector<std::uint8_t> buffer{0x80, 0x01, 0x00, 0x00, 0x00, 0x0A};
  ByteReader reader(buffer);

  std::uint16_t tag{0};
  std::uint32_t size{0};
  ASSERT_TRUE(reader.readU16(tag));
  ASSERT_TRUE(reader.readU32(size));
  EXPECT_EQ(tag, 0x8001U);
  EXPECT_EQ(size, 10U);
  EXPECT_EQ(reader.remaining(), 0U);
}

TEST_F(Tpm2MarshalTests, writer_emits_big_endian) {
  ByteWriter writer;
  writer.writeU16(0x8001);
  writer.writeU32(0x0000000A);
  writer.writeU8(0xFF);

  const std::vector<std::uint8_t> expected{
      0x80, 0x01, 0x00, 0x00, 0x00, 0x0A, 0xFF};
  EXPECT_EQ(writer.buffer(), expected);
  EXPECT_EQ(writer.size(), 7U);
}

TEST_F(Tpm2MarshalTests, writer_appends_raw_bytes) {
  ByteWriter writer;
  writer.writeBytes({0xAA, 0xBB});

  EXPECT_EQ(writer.buffer(), std::vector<std::uint8_t>({0xAA, 0xBB}));
}

TEST_F(Tpm2MarshalTests, patch_backfills_a_size_field) {
  ByteWriter writer;
  writer.writeU16(0x8001);
  writer.writeU32(0);
  writer.writeU32(0x0000014E);

  writer.patchU32(2, static_cast<std::uint32_t>(writer.size()));

  const std::vector<std::uint8_t> expected{
      0x80, 0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01, 0x4E};
  EXPECT_EQ(writer.buffer(), expected);
}

TEST_F(Tpm2MarshalTests, patch_ignores_an_out_of_range_offset) {
  ByteWriter writer;
  writer.writeU16(0x8001);

  writer.patchU32(100, 0xFFFFFFFF);

  EXPECT_EQ(writer.buffer(), std::vector<std::uint8_t>({0x80, 0x01}));
}

} // namespace osquery::tpm2

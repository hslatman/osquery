/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <osquery/utils/linux/tpm2/marshal.h>

namespace osquery::tpm2 {

ByteReader::ByteReader(const std::uint8_t* data, std::size_t size)
    : data_(data), size_(data == nullptr ? 0 : size) {}

ByteReader::ByteReader(const std::vector<std::uint8_t>& data)
    : ByteReader(data.data(), data.size()) {}

bool ByteReader::readU8(std::uint8_t& out) {
  if (remaining() < 1) {
    return false;
  }

  out = data_[offset_];
  offset_ += 1;

  return true;
}

bool ByteReader::readU16(std::uint16_t& out) {
  if (remaining() < 2) {
    return false;
  }

  out = static_cast<std::uint16_t>(static_cast<std::uint16_t>(data_[offset_])
                                   << 8) |
        static_cast<std::uint16_t>(data_[offset_ + 1]);
  offset_ += 2;

  return true;
}

bool ByteReader::readU32(std::uint32_t& out) {
  if (remaining() < 4) {
    return false;
  }

  out = static_cast<std::uint32_t>(data_[offset_]) << 24 |
        static_cast<std::uint32_t>(data_[offset_ + 1]) << 16 |
        static_cast<std::uint32_t>(data_[offset_ + 2]) << 8 |
        static_cast<std::uint32_t>(data_[offset_ + 3]);
  offset_ += 4;

  return true;
}

bool ByteReader::readBytes(std::size_t count, std::vector<std::uint8_t>& out) {
  // remaining() is size_ - offset_ with offset_ <= size_ held as an invariant
  // by every mutator, so it cannot wrap. Comparing against count directly
  // avoids the offset_ + count addition, which could overflow.
  if (remaining() < count) {
    return false;
  }

  out.assign(data_ + offset_, data_ + offset_ + count);
  offset_ += count;

  return true;
}

bool ByteReader::readSizedBuffer(std::vector<std::uint8_t>& out) {
  // Save the cursor so a failure consumes nothing, including the length.
  const auto saved = offset_;

  std::uint16_t length{0};
  if (!readU16(length)) {
    return false;
  }

  if (!readBytes(length, out)) {
    offset_ = saved;
    return false;
  }

  return true;
}

bool ByteReader::skip(std::size_t count) {
  if (remaining() < count) {
    return false;
  }

  offset_ += count;

  return true;
}

std::size_t ByteReader::remaining() const {
  return size_ - offset_;
}

void ByteWriter::writeU8(std::uint8_t value) {
  buffer_.push_back(value);
}

void ByteWriter::writeU16(std::uint16_t value) {
  buffer_.push_back(static_cast<std::uint8_t>(value >> 8));
  buffer_.push_back(static_cast<std::uint8_t>(value));
}

void ByteWriter::writeU32(std::uint32_t value) {
  buffer_.push_back(static_cast<std::uint8_t>(value >> 24));
  buffer_.push_back(static_cast<std::uint8_t>(value >> 16));
  buffer_.push_back(static_cast<std::uint8_t>(value >> 8));
  buffer_.push_back(static_cast<std::uint8_t>(value));
}

void ByteWriter::writeBytes(const std::vector<std::uint8_t>& value) {
  buffer_.insert(buffer_.end(), value.begin(), value.end());
}

void ByteWriter::patchU32(std::size_t offset, std::uint32_t value) {
  if (offset + 4 > buffer_.size()) {
    return;
  }

  buffer_[offset] = static_cast<std::uint8_t>(value >> 24);
  buffer_[offset + 1] = static_cast<std::uint8_t>(value >> 16);
  buffer_[offset + 2] = static_cast<std::uint8_t>(value >> 8);
  buffer_[offset + 3] = static_cast<std::uint8_t>(value);
}

const std::vector<std::uint8_t>& ByteWriter::buffer() const {
  return buffer_;
}

std::size_t ByteWriter::size() const {
  return buffer_.size();
}

} // namespace osquery::tpm2

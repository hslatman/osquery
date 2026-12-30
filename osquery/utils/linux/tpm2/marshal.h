/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace osquery::tpm2 {

/// Every failure mode of the TPM 2.0 client.
enum class Tpm2Error {
  /// No usable /dev/tpm* node, or it could not be opened.
  DeviceUnavailable,

  /// write() or read() against the device failed.
  TransmitFailed,

  /// The response was truncated, oversized, or internally inconsistent.
  MalformedResponse,

  /// The TPM answered with a non-success response code.
  ResponseCode,

  /// The key or curve is real but outside what this client decodes.
  UnsupportedAlgorithm,

  /// The requested handle or NV index does not exist.
  NotFound,
};

/**
 * @brief Bounds-checked big-endian reader over a borrowed buffer.
 *
 * Every read either consumes exactly the requested bytes and returns true, or
 * consumes nothing and returns false. A length taken from the buffer is never
 * used to index it without being checked first. The buffer must outlive the
 * reader.
 */
class ByteReader final {
 public:
  ByteReader(const std::uint8_t* data, std::size_t size);
  explicit ByteReader(const std::vector<std::uint8_t>& data);

  bool readU8(std::uint8_t& out);
  bool readU16(std::uint16_t& out);
  bool readU32(std::uint32_t& out);

  /// Read exactly count bytes.
  bool readBytes(std::size_t count, std::vector<std::uint8_t>& out);

  /// Read a TPM2B: a uint16 length followed by that many bytes.
  bool readSizedBuffer(std::vector<std::uint8_t>& out);

  bool skip(std::size_t count);

  std::size_t remaining() const;

 private:
  const std::uint8_t* data_{nullptr};
  std::size_t size_{0};
  std::size_t offset_{0};
};

/// Big-endian writer. Writing cannot fail.
class ByteWriter final {
 public:
  void writeU8(std::uint8_t value);
  void writeU16(std::uint16_t value);
  void writeU32(std::uint32_t value);
  void writeBytes(const std::vector<std::uint8_t>& value);

  /// Overwrite four bytes at an already-written offset. Used to backfill a
  /// command's size field once the whole command is assembled. Out-of-range
  /// offsets are ignored.
  void patchU32(std::size_t offset, std::uint32_t value);

  const std::vector<std::uint8_t>& buffer() const;
  std::size_t size() const;

 private:
  std::vector<std::uint8_t> buffer_;
};

} // namespace osquery::tpm2

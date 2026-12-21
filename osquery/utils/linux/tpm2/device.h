/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <cstdint>
#include <vector>

#include <osquery/utils/expected/expected.h>
#include <osquery/utils/linux/tpm2/marshal.h>

namespace osquery::tpm2 {

/// A decoded TPM 2.0 response: header fields plus the body after them.
struct Tpm2Response final {
  std::uint16_t tag{0};
  std::uint32_t code{0};
  std::vector<std::uint8_t> payload;
};

/**
 * @brief Validate and split a raw TPM 2.0 response.
 *
 * Rejects anything shorter than the 10-byte header, anything larger than the
 * spec's 4096-octet maximum, and any response whose self-reported size does not
 * match the bytes actually received. A non-success response code is returned as
 * Tpm2Error::ResponseCode rather than a payload.
 *
 * Pure: no device access, so it is directly unit-testable.
 */
Expected<Tpm2Response, Tpm2Error> parseResponse(
    const std::vector<std::uint8_t>& raw);

/**
 * @brief An open handle to the TPM character device.
 *
 * Prefers /dev/tpmrm0, the in-kernel resource manager, which is shareable with
 * other users such as tpm2-abrmd. Falls back to /dev/tpm0, which is
 * exclusive-access. Move-only; the descriptor is closed on destruction.
 */
class Tpm2Device final {
 public:
  static Expected<Tpm2Device, Tpm2Error> open();

  ~Tpm2Device();

  Tpm2Device(Tpm2Device&& other) noexcept;
  Tpm2Device& operator=(Tpm2Device&& other) noexcept;

  Tpm2Device(const Tpm2Device&) = delete;
  Tpm2Device& operator=(const Tpm2Device&) = delete;

  /// Write one command and read one response.
  Expected<Tpm2Response, Tpm2Error> transmit(
      const std::vector<std::uint8_t>& command) const;

 private:
  explicit Tpm2Device(int fd);

  int fd_{-1};
};

} // namespace osquery::tpm2

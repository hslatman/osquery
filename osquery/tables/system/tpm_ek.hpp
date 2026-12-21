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
#include <memory>
#include <string>

#include <boost/optional.hpp>
#include <openssl/evp.h>

#include <osquery/core/tables.h>

namespace osquery::tables {

/// Where a given endorsement key was obtained from.
extern const std::string kEkSourcePersistentHandle;
extern const std::string kEkSourceNvCertificate;
extern const std::string kEkSourcePcp;

using EvpPkeyRef = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

/// Wrap a raw EVP_PKEY, taking ownership. Accepts nullptr.
EvpPkeyRef makeEvpPkeyRef(EVP_PKEY* key);

/// One endorsement key, platform-independent.
struct EndorsementKey final {
  /// "rsa" or "ecc".
  std::string algorithm;

  /// Modulus bits for RSA, curve bits for ECC.
  std::int64_t key_size{0};

  /// Curve name for ECC ("P-256"); empty for RSA.
  std::string curve;

  /// Persistent handle as "0x81010001"; empty when not applicable.
  std::string handle;

  /// One of the kEkSource* constants.
  std::string source;

  EvpPkeyRef key{nullptr, &EVP_PKEY_free};
};

/// PEM SubjectPublicKeyInfo, or boost::none when the key cannot be encoded.
boost::optional<std::string> evpPkeyToPem(EVP_PKEY* key);

/// Lowercase hex SHA-256 of the DER SubjectPublicKeyInfo, or boost::none.
boost::optional<std::string> spkiSha256Hex(EVP_PKEY* key);

/// Build a tpm_endorsement_keys row. Returns boost::none when the key is
/// missing or cannot be encoded, so a caller can simply skip the row.
boost::optional<Row> endorsementKeyToRow(const EndorsementKey& ek);

} // namespace osquery::tables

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
#include <vector>

#include <openssl/evp.h>

#include <osquery/utils/expected/expected.h>
#include <osquery/utils/linux/tpm2/marshal.h>

namespace osquery::tpm2 {

using EvpPkeyRefT = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

/// The fields of a TPMT_PUBLIC this client cares about, plus the decoded key.
struct PublicArea final {
  /// TPM_ALG_RSA or TPM_ALG_ECC.
  std::uint16_t type{0};

  /// Modulus bits for RSA; 0 for ECC.
  std::uint16_t key_bits{0};

  /// TPM_ECC_CURVE for ECC; 0 for RSA.
  std::uint16_t curve_id{0};

  EvpPkeyRefT key{nullptr, &EVP_PKEY_free};
};

/**
 * @brief Decode a TPMT_PUBLIC into an OpenSSL public key.
 *
 * Expects the inner TPMT_PUBLIC bytes: the caller strips the enclosing
 * TPM2B_PUBLIC size field first.
 *
 * Handles RSA of any modulus size and ECC on NIST P-256, which together cover
 * every endorsement key template in the TCG EK Credential Profile. Any other
 * algorithm or curve returns Tpm2Error::UnsupportedAlgorithm, which callers
 * treat as "skip this key", not as a failure.
 */
Expected<PublicArea, Tpm2Error> decodePublicArea(
    const std::vector<std::uint8_t>& tpmt_public);

} // namespace osquery::tpm2

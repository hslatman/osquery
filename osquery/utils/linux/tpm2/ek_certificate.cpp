/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <openssl/x509.h>

#include <osquery/utils/linux/tpm2/ek_certificate.h>

namespace osquery::tpm2 {

Expected<EvpPkeyRefT, Tpm2Error> publicKeyFromCertificate(
    const std::vector<std::uint8_t>& der) {
  if (der.empty()) {
    return createError(Tpm2Error::NotFound)
           << "Endorsement key certificate is empty";
  }

  const auto* cursor = der.data();
  auto* cert = d2i_X509(nullptr, &cursor, static_cast<long>(der.size()));
  if (cert == nullptr) {
    return createError(Tpm2Error::MalformedResponse)
           << "NV contents are not a DER certificate";
  }

  // X509_get_pubkey returns a new reference, which this owns.
  auto* key = X509_get_pubkey(cert);
  X509_free(cert);

  if (key == nullptr) {
    return createError(Tpm2Error::MalformedResponse)
           << "Endorsement key certificate carries no usable public key";
  }

  return EvpPkeyRefT(key, &EVP_PKEY_free);
}

} // namespace osquery::tpm2

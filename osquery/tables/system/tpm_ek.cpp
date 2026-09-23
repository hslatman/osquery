/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <vector>

#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <osquery/hashing/hashing.h>
#include <osquery/tables/system/tpm_ek.hpp>

namespace osquery::tables {

const std::string kEkSourcePersistentHandle{"persistent_handle"};
const std::string kEkSourceNvCertificate{"nv_certificate"};
const std::string kEkSourcePcp{"pcp"};

EvpPkeyRef makeEvpPkeyRef(EVP_PKEY* key) {
  return EvpPkeyRef(key, &EVP_PKEY_free);
}

boost::optional<std::string> evpPkeyToPem(EVP_PKEY* key) {
  if (key == nullptr) {
    return boost::none;
  }

  auto* bio = BIO_new(BIO_s_mem());
  if (bio == nullptr) {
    return boost::none;
  }

  if (PEM_write_bio_PUBKEY(bio, key) != 1) {
    BIO_free(bio);
    return boost::none;
  }

  char* data{nullptr};
  const auto length = BIO_get_mem_data(bio, &data);
  if (length <= 0 || data == nullptr) {
    BIO_free(bio);
    return boost::none;
  }

  std::string pem(data, static_cast<std::size_t>(length));
  BIO_free(bio);

  return pem;
}

boost::optional<std::string> spkiSha256Hex(EVP_PKEY* key) {
  if (key == nullptr) {
    return boost::none;
  }

  std::uint8_t* der{nullptr};
  const auto length = i2d_PUBKEY(key, &der);
  if (length <= 0 || der == nullptr) {
    return boost::none;
  }

  auto digest =
      hashFromBuffer(HASH_TYPE_SHA256, der, static_cast<std::size_t>(length));
  OPENSSL_free(der);

  if (digest.empty()) {
    return boost::none;
  }

  return digest;
}

boost::optional<Row> endorsementKeyToRow(const EndorsementKey& ek) {
  auto pem = evpPkeyToPem(ek.key.get());
  if (!pem.has_value()) {
    return boost::none;
  }

  auto digest = spkiSha256Hex(ek.key.get());
  if (!digest.has_value()) {
    return boost::none;
  }

  Row row;
  row["algorithm"] = SQL_TEXT(ek.algorithm);
  row["key_size"] = INTEGER(ek.key_size);
  row["public_key"] = SQL_TEXT(*pem);
  row["public_key_sha256"] = SQL_TEXT(*digest);
  row["source"] = SQL_TEXT(ek.source);

  // Columns left absent rather than empty so they surface as NULL.
  if (!ek.curve.empty()) {
    row["curve"] = SQL_TEXT(ek.curve);
  }

  if (!ek.handle.empty()) {
    row["handle"] = SQL_TEXT(ek.handle);
  }

  return row;
}

} // namespace osquery::tables

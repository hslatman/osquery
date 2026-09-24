/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cstring>
#include <utility>
#include <vector>

// clang-format off
#include <osquery/utils/system/system.h>
#include <bcrypt.h>
#include <ncrypt.h>
// clang-format on

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include <osquery/core/tables.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/system/tpm_ek.hpp>

namespace osquery::tables {

namespace {

/// Read one NCrypt property using the two-call size-then-buffer pattern.
bool readProperty(NCRYPT_PROV_HANDLE provider,
                  LPCWSTR property,
                  std::vector<BYTE>& out) {
  DWORD size{0};
  auto status = ::NCryptGetProperty(provider, property, nullptr, 0, &size, 0);
  if (status != ERROR_SUCCESS || size == 0) {
    return false;
  }

  out.assign(size, 0);

  status = ::NCryptGetProperty(provider, property, out.data(), size, &size, 0);
  if (status != ERROR_SUCCESS) {
    out.clear();
    return false;
  }

  out.resize(size);

  return true;
}

/// Read a native-endian ULONG out of a blob at the given offset.
bool readUlong(const std::vector<BYTE>& blob, std::size_t offset, ULONG& out) {
  if (offset + sizeof(ULONG) > blob.size()) {
    return false;
  }

  std::memcpy(&out, blob.data() + offset, sizeof(ULONG));

  return true;
}

/// Finish an OSSL_PARAM_BLD into a public EVP_PKEY of the named type.
EvpPkeyRef buildFromParams(OSSL_PARAM_BLD* bld, const char* key_type) {
  OSSL_PARAM* params{nullptr};
  EVP_PKEY_CTX* ctx{nullptr};
  EVP_PKEY* key{nullptr};

  if (bld != nullptr) {
    params = OSSL_PARAM_BLD_to_param(bld);
  }

  if (params != nullptr) {
    ctx = EVP_PKEY_CTX_new_from_name(nullptr, key_type, nullptr);
  }

  if (ctx != nullptr && EVP_PKEY_fromdata_init(ctx) == 1) {
    if (EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) != 1) {
      key = nullptr;
    }
  }

  EVP_PKEY_CTX_free(ctx);
  OSSL_PARAM_free(params);

  return makeEvpPkeyRef(key);
}

/**
 * Convert a BCRYPT_RSAKEY_BLOB into an OpenSSL public key.
 *
 * Layout: Magic, BitLength, cbPublicExp, cbModulus, cbPrime1, cbPrime2 as
 * native-endian ULONGs, then the exponent and modulus as big-endian byte
 * arrays. The prime lengths are zero for a public blob.
 */
EvpPkeyRef rsaBlobToPkey(const std::vector<BYTE>& blob) {
  constexpr std::size_t kHeaderSize{6 * sizeof(ULONG)};

  ULONG magic{0};
  ULONG bit_length{0};
  ULONG exponent_size{0};
  ULONG modulus_size{0};

  if (!readUlong(blob, 0, magic) || !readUlong(blob, 4, bit_length) ||
      !readUlong(blob, 8, exponent_size) ||
      !readUlong(blob, 12, modulus_size)) {
    return makeEvpPkeyRef(nullptr);
  }

  if (magic != BCRYPT_RSAPUBLIC_MAGIC) {
    VLOG(1) << "tpm_endorsement_keys: unexpected RSA blob magic";
    return makeEvpPkeyRef(nullptr);
  }

  // Both lengths come from the provider; check them against the blob before
  // using either as an offset.
  if (exponent_size == 0 || modulus_size == 0 ||
      kHeaderSize + exponent_size + modulus_size > blob.size()) {
    VLOG(1) << "tpm_endorsement_keys: RSA blob lengths exceed the blob";
    return makeEvpPkeyRef(nullptr);
  }

  auto* e = BN_bin2bn(blob.data() + kHeaderSize, exponent_size, nullptr);
  auto* n = BN_bin2bn(
      blob.data() + kHeaderSize + exponent_size, modulus_size, nullptr);

  auto* bld = OSSL_PARAM_BLD_new();
  EvpPkeyRef key{nullptr, &EVP_PKEY_free};

  if (e != nullptr && n != nullptr && bld != nullptr &&
      OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) == 1 &&
      OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e) == 1) {
    key = buildFromParams(bld, "RSA");
  }

  OSSL_PARAM_BLD_free(bld);
  BN_free(n);
  BN_free(e);

  return key;
}

/**
 * Convert a BCRYPT_ECCKEY_BLOB into an OpenSSL public key.
 *
 * Layout: Magic and cbKey as native-endian ULONGs, then X and Y as big-endian
 * byte arrays of cbKey each.
 */
EvpPkeyRef eccBlobToPkey(const std::vector<BYTE>& blob) {
  constexpr std::size_t kHeaderSize{2 * sizeof(ULONG)};
  constexpr ULONG kP256KeySize{32};

  ULONG magic{0};
  ULONG key_size{0};

  if (!readUlong(blob, 0, magic) || !readUlong(blob, 4, key_size)) {
    return makeEvpPkeyRef(nullptr);
  }

  if (key_size != kP256KeySize ||
      kHeaderSize + 2 * static_cast<std::size_t>(key_size) > blob.size()) {
    VLOG(1) << "tpm_endorsement_keys: unsupported ECC blob shape";
    return makeEvpPkeyRef(nullptr);
  }

  // Uncompressed point encoding: 0x04 followed by X and Y.
  std::vector<unsigned char> point;
  point.reserve(1 + 2 * static_cast<std::size_t>(key_size));
  point.push_back(0x04);
  point.insert(point.end(),
               blob.begin() + kHeaderSize,
               blob.begin() + kHeaderSize + 2 * key_size);

  auto* bld = OSSL_PARAM_BLD_new();
  EvpPkeyRef key{nullptr, &EVP_PKEY_free};

  if (bld != nullptr &&
      OSSL_PARAM_BLD_push_utf8_string(
          bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) == 1 &&
      OSSL_PARAM_BLD_push_octet_string(
          bld, OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size()) == 1) {
    key = buildFromParams(bld, "EC");
  }

  OSSL_PARAM_BLD_free(bld);

  return key;
}

/// Read one endorsement key from the platform crypto provider.
void appendKey(NCRYPT_PROV_HANDLE provider,
               LPCWSTR property,
               const std::string& algorithm,
               const std::string& curve,
               QueryData& results) {
  std::vector<BYTE> blob;
  if (!readProperty(provider, property, blob)) {
    VLOG(1) << "tpm_endorsement_keys: no " << algorithm
            << " endorsement key available";
    return;
  }

  EndorsementKey ek;
  ek.algorithm = algorithm;
  ek.curve = curve;
  ek.source = kEkSourcePcp;
  ek.key = curve.empty() ? rsaBlobToPkey(blob) : eccBlobToPkey(blob);

  if (ek.key == nullptr) {
    return;
  }

  ek.key_size = EVP_PKEY_get_bits(ek.key.get());

  auto row = endorsementKeyToRow(ek);
  if (!row.has_value()) {
    VLOG(1) << "tpm_endorsement_keys: failed to encode the " << algorithm
            << " endorsement key";
    return;
  }

  results.push_back(std::move(*row));
}

} // namespace

QueryData genTpmEndorsementKeys(QueryContext& context) {
  NCRYPT_PROV_HANDLE provider{0};

  // The Platform Crypto Provider is present from Windows 8 and Server 2012
  // onward, and only where a TPM is available.
  auto status =
      ::NCryptOpenStorageProvider(&provider, MS_PLATFORM_CRYPTO_PROVIDER, 0);
  if (status != ERROR_SUCCESS) {
    VLOG(1)
        << "tpm_endorsement_keys: the platform crypto provider is unavailable";
    return {};
  }

  QueryData results;

  // PCP hands over the public key directly, so there is no NV access and no
  // fallback path on Windows. handle stays empty: PCP does not expose it.
  appendKey(provider, NCRYPT_PCP_EKPUB_PROPERTY, "rsa", "", results);
  appendKey(provider, NCRYPT_PCP_ECC_EKPUB_PROPERTY, "ecc", "P-256", results);

  ::NCryptFreeObject(provider);

  return results;
}

} // namespace osquery::tables

/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <iomanip>
#include <sstream>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>

#include <osquery/utils/linux/tpm2/constants.h>
#include <osquery/utils/linux/tpm2/public_area.h>

namespace osquery::tpm2 {

namespace {

std::string toHex(std::uint16_t value) {
  std::ostringstream stream;
  stream << "0x" << std::hex << std::setw(4) << std::setfill('0') << value;

  return stream.str();
}

/**
 * Walk a TPMT_SYM_DEF_OBJECT.
 *
 * The algorithm field is always present. keyBits and mode follow only when the
 * algorithm is not TPM_ALG_NULL. The default EK template uses AES-128-CFB, so
 * both shapes occur in practice, and a parser that assumes one of them silently
 * misreads everything after it.
 */
bool skipSymDefObject(ByteReader& reader) {
  std::uint16_t algorithm{0};
  if (!reader.readU16(algorithm)) {
    return false;
  }

  if (algorithm == kAlgNull) {
    return true;
  }

  std::uint16_t key_bits{0};
  std::uint16_t mode{0};

  return reader.readU16(key_bits) && reader.readU16(mode);
}

/**
 * Walk a TPMT_RSA_SCHEME, TPMT_ECC_SCHEME or TPMT_KDF_SCHEME.
 *
 * All three are a selector followed by details that depend on it. Every scheme
 * this client can encounter carries either nothing (TPM_ALG_NULL, and RSAES,
 * which is the one scheme with an empty detail) or a single hash algorithm.
 */
bool skipScheme(ByteReader& reader) {
  std::uint16_t scheme{0};
  if (!reader.readU16(scheme)) {
    return false;
  }

  if (scheme == kAlgNull || scheme == kAlgRsaes) {
    return true;
  }

  std::uint16_t hash_alg{0};

  return reader.readU16(hash_alg);
}

/// Left-pad to width bytes. A TPM may strip leading zeros from an ECC
/// coordinate, and an unpadded concatenation is not a valid point encoding.
std::vector<std::uint8_t> leftPad(const std::vector<std::uint8_t>& value,
                                  std::size_t width) {
  if (value.size() >= width) {
    return value;
  }

  std::vector<std::uint8_t> padded(width - value.size(), 0x00);
  padded.insert(padded.end(), value.begin(), value.end());

  return padded;
}

Expected<EvpPkeyRefT, Tpm2Error> buildRsaKey(
    const std::vector<std::uint8_t>& modulus, std::uint32_t exponent) {
  if (modulus.empty()) {
    return createError(Tpm2Error::MalformedResponse)
           << "RSA public area carries an empty modulus";
  }

  // The TPM encodes the default exponent of 65537 as zero.
  if (exponent == 0) {
    exponent = 65537;
  }

  auto* n =
      BN_bin2bn(modulus.data(), static_cast<int>(modulus.size()), nullptr);
  auto* e = BN_new();

  if (n == nullptr || e == nullptr || BN_set_word(e, exponent) != 1) {
    BN_free(n);
    BN_free(e);

    return createError(Tpm2Error::MalformedResponse)
           << "Failed to convert the RSA parameters";
  }

  auto* bld = OSSL_PARAM_BLD_new();
  OSSL_PARAM* params{nullptr};
  EVP_PKEY_CTX* ctx{nullptr};
  EVP_PKEY* key{nullptr};

  if (bld != nullptr &&
      OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) == 1 &&
      OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e) == 1) {
    params = OSSL_PARAM_BLD_to_param(bld);
  }

  if (params != nullptr) {
    ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
  }

  if (ctx != nullptr && EVP_PKEY_fromdata_init(ctx) == 1) {
    if (EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) != 1) {
      key = nullptr;
    }
  }

  EVP_PKEY_CTX_free(ctx);
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);
  BN_free(n);
  BN_free(e);

  if (key == nullptr) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to build an RSA public key from the public area";
  }

  return EvpPkeyRefT(key, &EVP_PKEY_free);
}

Expected<EvpPkeyRefT, Tpm2Error> buildEccKey(
    const std::vector<std::uint8_t>& x, const std::vector<std::uint8_t>& y) {
  if (x.size() > kP256CoordinateSize || y.size() > kP256CoordinateSize) {
    return createError(Tpm2Error::MalformedResponse)
           << "ECC coordinates are too large for P-256";
  }

  // Uncompressed point encoding: 0x04 followed by fixed-width X and Y.
  const auto padded_x = leftPad(x, kP256CoordinateSize);
  const auto padded_y = leftPad(y, kP256CoordinateSize);

  std::vector<std::uint8_t> point;
  point.reserve(1 + 2 * kP256CoordinateSize);
  point.push_back(0x04);
  point.insert(point.end(), padded_x.begin(), padded_x.end());
  point.insert(point.end(), padded_y.begin(), padded_y.end());

  auto* bld = OSSL_PARAM_BLD_new();
  OSSL_PARAM* params{nullptr};
  EVP_PKEY_CTX* ctx{nullptr};
  EVP_PKEY* key{nullptr};

  if (bld != nullptr &&
      OSSL_PARAM_BLD_push_utf8_string(
          bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) == 1 &&
      OSSL_PARAM_BLD_push_octet_string(
          bld, OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size()) == 1) {
    params = OSSL_PARAM_BLD_to_param(bld);
  }

  if (params != nullptr) {
    ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
  }

  if (ctx != nullptr && EVP_PKEY_fromdata_init(ctx) == 1) {
    if (EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) != 1) {
      key = nullptr;
    }
  }

  EVP_PKEY_CTX_free(ctx);
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);

  if (key == nullptr) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to build an EC public key from the public area";
  }

  return EvpPkeyRefT(key, &EVP_PKEY_free);
}

} // namespace

Expected<PublicArea, Tpm2Error> decodePublicArea(
    const std::vector<std::uint8_t>& tpmt_public) {
  ByteReader reader(tpmt_public);

  std::uint16_t type{0};
  std::uint16_t name_alg{0};
  std::uint32_t object_attributes{0};
  std::vector<std::uint8_t> auth_policy;

  if (!reader.readU16(type) || !reader.readU16(name_alg) ||
      !reader.readU32(object_attributes) ||
      !reader.readSizedBuffer(auth_policy)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read the TPMT_PUBLIC header";
  }

  if (type != kAlgRsa && type != kAlgEcc) {
    return createError(Tpm2Error::UnsupportedAlgorithm)
           << "Unsupported public area type: " << toHex(type);
  }

  PublicArea area;
  area.type = type;

  // TPMS_RSA_PARMS and TPMS_ECC_PARMS both open with a symmetric definition
  // and a scheme, then diverge.
  if (!skipSymDefObject(reader) || !skipScheme(reader)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to walk the public area parameters";
  }

  if (type == kAlgRsa) {
    std::uint32_t exponent{0};
    std::vector<std::uint8_t> modulus;

    if (!reader.readU16(area.key_bits) || !reader.readU32(exponent) ||
        !reader.readSizedBuffer(modulus)) {
      return createError(Tpm2Error::MalformedResponse)
             << "Failed to read the RSA parameters";
    }

    auto key = buildRsaKey(modulus, exponent);
    if (key.isError()) {
      return key.takeError();
    }

    area.key = key.take();

    return area;
  }

  // ECC: curveID precedes the KDF scheme, then unique holds the point.
  if (!reader.readU16(area.curve_id)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read the ECC curve identifier";
  }

  if (area.curve_id != kEccNistP256) {
    return createError(Tpm2Error::UnsupportedAlgorithm)
           << "Unsupported ECC curve: " << toHex(area.curve_id);
  }

  if (!skipScheme(reader)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to walk the ECC KDF scheme";
  }

  std::vector<std::uint8_t> x;
  std::vector<std::uint8_t> y;

  if (!reader.readSizedBuffer(x) || !reader.readSizedBuffer(y)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read the ECC point";
  }

  auto key = buildEccKey(x, y);
  if (key.isError()) {
    return key.takeError();
  }

  area.key = key.take();

  return area;
}

} // namespace osquery::tpm2

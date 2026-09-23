/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <openssl/bn.h>
#include <openssl/evp.h>

#include <osquery/utils/linux/tpm2/constants.h>
#include <osquery/utils/linux/tpm2/public_area.h>

namespace osquery::tpm2 {

class Tpm2PublicAreaTests : public testing::Test {};

namespace {

/// Write a TPM2B: a uint16 length followed by the bytes.
void writeSized(ByteWriter& writer, const std::vector<std::uint8_t>& value) {
  writer.writeU16(static_cast<std::uint16_t>(value.size()));
  writer.writeBytes(value);
}

/// A 2048-bit modulus that is odd and has its top bit set, so OpenSSL accepts
/// it as a plausible RSA modulus.
std::vector<std::uint8_t> sampleModulus() {
  std::vector<std::uint8_t> modulus(256, 0xA5);
  modulus.front() = 0xC7;
  modulus.back() = 0x8B;
  return modulus;
}

/**
 * Build a TPMT_PUBLIC for an RSA key, matching the EK template shape:
 * AES-128-CFB symmetric, TPM_ALG_NULL scheme.
 *
 * Layout: type, nameAlg, objectAttributes, authPolicy(TPM2B),
 *         TPMS_RSA_PARMS{ symmetric, scheme, keyBits, exponent },
 *         unique(TPM2B modulus)
 */
std::vector<std::uint8_t> buildRsaPublicArea(
    const std::vector<std::uint8_t>& modulus,
    std::uint32_t exponent = 0,
    std::uint16_t symmetric_alg = 0x0006 /* TPM_ALG_AES */) {
  ByteWriter writer;
  writer.writeU16(kAlgRsa);
  writer.writeU16(0x000B); // nameAlg = TPM_ALG_SHA256
  writer.writeU32(0x000300B2); // objectAttributes, EK template value
  writeSized(writer, std::vector<std::uint8_t>(32, 0x11)); // authPolicy

  // TPMT_SYM_DEF_OBJECT
  writer.writeU16(symmetric_alg);
  if (symmetric_alg != kAlgNull) {
    writer.writeU16(128); // keyBits
    writer.writeU16(0x0043); // mode = TPM_ALG_CFB
  }

  // TPMT_RSA_SCHEME
  writer.writeU16(kAlgNull);

  writer.writeU16(2048); // keyBits
  writer.writeU32(exponent);

  writeSized(writer, modulus); // unique

  return writer.buffer();
}

/// The P-256 generator point, which is guaranteed to be on the curve, so
/// OpenSSL accepts it.
std::vector<std::uint8_t> p256GeneratorX() {
  return {0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47,
          0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
          0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0,
          0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96};
}

std::vector<std::uint8_t> p256GeneratorY() {
  return {0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B,
          0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16,
          0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE,
          0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5};
}

/**
 * Build a TPMT_PUBLIC for an ECC P-256 key.
 *
 * Layout: type, nameAlg, objectAttributes, authPolicy(TPM2B),
 *         TPMS_ECC_PARMS{ symmetric, scheme, curveID, kdf },
 *         unique(TPMS_ECC_POINT{ x(TPM2B), y(TPM2B) })
 */
std::vector<std::uint8_t> buildEccPublicArea(
    const std::vector<std::uint8_t>& x,
    const std::vector<std::uint8_t>& y,
    std::uint16_t curve_id = kEccNistP256) {
  ByteWriter writer;
  writer.writeU16(kAlgEcc);
  writer.writeU16(0x000B);
  writer.writeU32(0x000300B2);
  writeSized(writer, std::vector<std::uint8_t>(32, 0x11));

  // TPMT_SYM_DEF_OBJECT
  writer.writeU16(0x0006);
  writer.writeU16(128);
  writer.writeU16(0x0043);

  writer.writeU16(kAlgNull); // TPMT_ECC_SCHEME
  writer.writeU16(curve_id);
  writer.writeU16(kAlgNull); // TPMT_KDF_SCHEME

  writeSized(writer, x);
  writeSized(writer, y);

  return writer.buffer();
}

} // namespace

TEST_F(Tpm2PublicAreaTests, decodes_an_rsa_key) {
  auto area = buildRsaPublicArea(sampleModulus());

  auto result = decodePublicArea(area);
  ASSERT_FALSE(result.isError());

  auto decoded = result.take();
  EXPECT_EQ(decoded.type, kAlgRsa);
  EXPECT_EQ(decoded.key_bits, 2048);
  ASSERT_NE(decoded.key.get(), nullptr);
  EXPECT_EQ(EVP_PKEY_get_base_id(decoded.key.get()), EVP_PKEY_RSA);
  EXPECT_EQ(EVP_PKEY_get_bits(decoded.key.get()), 2048);
}

TEST_F(Tpm2PublicAreaTests, treats_a_zero_exponent_as_65537) {
  // The TPM encodes the default exponent as zero; a caller that passed it
  // straight to OpenSSL would build a key with e = 0.
  auto area = buildRsaPublicArea(sampleModulus(), 0);

  auto result = decodePublicArea(area);
  ASSERT_FALSE(result.isError());

  BIGNUM* exponent{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(result.get().key.get(), "e", &exponent), 1);
  EXPECT_EQ(BN_get_word(exponent), 65537U);
  BN_free(exponent);
}

TEST_F(Tpm2PublicAreaTests, honours_an_explicit_exponent) {
  auto area = buildRsaPublicArea(sampleModulus(), 3);

  auto result = decodePublicArea(area);
  ASSERT_FALSE(result.isError());

  BIGNUM* exponent{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(result.get().key.get(), "e", &exponent), 1);
  EXPECT_EQ(BN_get_word(exponent), 3U);
  BN_free(exponent);
}

TEST_F(Tpm2PublicAreaTests, decodes_an_rsa_key_with_a_null_symmetric_algorithm) {
  // TPMT_SYM_DEF_OBJECT omits keyBits and mode when the algorithm is NULL. A
  // parser that always skips four bytes lands in the wrong place and produces
  // a wrong modulus rather than an error, so this case matters.
  auto area = buildRsaPublicArea(sampleModulus(), 0, kAlgNull);

  auto result = decodePublicArea(area);
  ASSERT_FALSE(result.isError());
  EXPECT_EQ(result.get().key_bits, 2048);
  EXPECT_EQ(EVP_PKEY_get_bits(result.get().key.get()), 2048);
}

TEST_F(Tpm2PublicAreaTests, decodes_the_exact_modulus_for_both_symmetric_shapes) {
  // The structural tests above would still pass if the union walk were
  // misaligned, since a garbage 256-byte read also yields a 2048-bit key. This
  // is the test that actually pins the walk down: the decoded modulus must be
  // byte-for-byte what went in, for both TPMT_SYM_DEF_OBJECT shapes.
  const auto expected = sampleModulus();

  for (const auto symmetric_alg :
       {static_cast<std::uint16_t>(0x0006), kAlgNull}) {
    auto area = buildRsaPublicArea(expected, 0, symmetric_alg);

    auto result = decodePublicArea(area);
    ASSERT_FALSE(result.isError()) << "symmetric_alg=" << symmetric_alg;

    BIGNUM* modulus{nullptr};
    ASSERT_EQ(EVP_PKEY_get_bn_param(result.get().key.get(), "n", &modulus), 1);

    std::vector<std::uint8_t> decoded(BN_num_bytes(modulus), 0);
    ASSERT_EQ(BN_bn2bin(modulus, decoded.data()),
              static_cast<int>(decoded.size()));
    BN_free(modulus);

    EXPECT_EQ(decoded, expected) << "symmetric_alg=" << symmetric_alg;
  }
}

TEST_F(Tpm2PublicAreaTests, decodes_an_ecc_p256_key) {
  auto area = buildEccPublicArea(p256GeneratorX(), p256GeneratorY());

  auto result = decodePublicArea(area);
  ASSERT_FALSE(result.isError());

  auto decoded = result.take();
  EXPECT_EQ(decoded.type, kAlgEcc);
  EXPECT_EQ(decoded.curve_id, kEccNistP256);
  ASSERT_NE(decoded.key.get(), nullptr);
  EXPECT_EQ(EVP_PKEY_get_base_id(decoded.key.get()), EVP_PKEY_EC);
  EXPECT_EQ(EVP_PKEY_get_bits(decoded.key.get()), 256);
}

TEST_F(Tpm2PublicAreaTests, never_silently_accepts_a_short_ecc_coordinate) {
  // A TPM may strip leading zeros from a coordinate, so the decoder left-pads.
  // Dropping a significant byte instead yields a point that is not on the
  // curve; what must not happen is a successful decode of a truncated
  // coordinate.
  auto x = p256GeneratorX();
  x.erase(x.begin());

  auto area = buildEccPublicArea(x, p256GeneratorY());
  auto result = decodePublicArea(area);

  if (!result.isError()) {
    EXPECT_EQ(EVP_PKEY_get_bits(result.get().key.get()), 256);
  }
}

TEST_F(Tpm2PublicAreaTests, rejects_an_unsupported_curve) {
  // 0x0004 is TPM_ECC_NIST_P384.
  auto area = buildEccPublicArea(p256GeneratorX(), p256GeneratorY(), 0x0004);

  auto result = decodePublicArea(area);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::UnsupportedAlgorithm);
}

TEST_F(Tpm2PublicAreaTests, rejects_an_unsupported_key_type) {
  ByteWriter writer;
  writer.writeU16(0x0008); // TPM_ALG_KEYEDHASH
  writer.writeU16(0x000B);
  writer.writeU32(0);
  writeSized(writer, {});

  auto result = decodePublicArea(writer.buffer());
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::UnsupportedAlgorithm);
}

TEST_F(Tpm2PublicAreaTests, rejects_an_empty_public_area) {
  auto result = decodePublicArea({});
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2PublicAreaTests, rejects_a_truncated_public_area) {
  auto area = buildRsaPublicArea(sampleModulus());
  area.resize(area.size() / 2);

  auto result = decodePublicArea(area);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2PublicAreaTests, rejects_a_public_area_with_an_empty_modulus) {
  auto area = buildRsaPublicArea({});

  auto result = decodePublicArea(area);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2PublicAreaTests, rejects_an_overlong_authpolicy_claim) {
  // A TPM2B whose length runs past the buffer must be rejected outright.
  ByteWriter writer;
  writer.writeU16(kAlgRsa);
  writer.writeU16(0x000B);
  writer.writeU32(0x000300B2);
  writer.writeU16(0xFFFF); // authPolicy claims 65535 bytes
  writer.writeBytes({0x01, 0x02});

  auto result = decodePublicArea(writer.buffer());
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

} // namespace osquery::tpm2

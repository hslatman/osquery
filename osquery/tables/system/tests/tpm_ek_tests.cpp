/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <osquery/tables/system/tpm_ek.hpp>

namespace osquery::tables {

class TpmEkTests : public testing::Test {};

namespace {

/// A generated RSA-2048 key, for exercising the encoders. The private half is
/// irrelevant here; only the public encoding is under test.
EvpPkeyRef generateRsaKey() {
  EVP_PKEY* raw{nullptr};
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
  EVP_PKEY_keygen_init(ctx);
  EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);
  EVP_PKEY_generate(ctx, &raw);
  EVP_PKEY_CTX_free(ctx);
  return makeEvpPkeyRef(raw);
}

} // namespace

TEST_F(TpmEkTests, pem_encodes_a_public_key) {
  auto key = generateRsaKey();
  ASSERT_NE(key.get(), nullptr);

  auto pem = evpPkeyToPem(key.get());
  ASSERT_TRUE(pem.has_value());
  EXPECT_EQ(pem->find("-----BEGIN PUBLIC KEY-----"), 0U);
  EXPECT_NE(pem->find("-----END PUBLIC KEY-----"), std::string::npos);
}

TEST_F(TpmEkTests, pem_rejects_a_null_key) {
  EXPECT_FALSE(evpPkeyToPem(nullptr).has_value());
}

TEST_F(TpmEkTests, sha256_is_64_hex_characters) {
  auto key = generateRsaKey();
  ASSERT_NE(key.get(), nullptr);

  auto digest = spkiSha256Hex(key.get());
  ASSERT_TRUE(digest.has_value());
  EXPECT_EQ(digest->size(), 64U);
  EXPECT_EQ(digest->find_first_not_of("0123456789abcdef"), std::string::npos);
}

TEST_F(TpmEkTests, sha256_is_stable_for_the_same_key) {
  auto key = generateRsaKey();
  ASSERT_NE(key.get(), nullptr);

  auto first = spkiSha256Hex(key.get());
  auto second = spkiSha256Hex(key.get());
  ASSERT_TRUE(first.has_value());
  ASSERT_TRUE(second.has_value());
  EXPECT_EQ(*first, *second);
}

TEST_F(TpmEkTests, sha256_differs_between_keys) {
  auto first = generateRsaKey();
  auto second = generateRsaKey();
  ASSERT_NE(first.get(), nullptr);
  ASSERT_NE(second.get(), nullptr);

  auto first_digest = spkiSha256Hex(first.get());
  auto second_digest = spkiSha256Hex(second.get());
  ASSERT_TRUE(first_digest.has_value());
  ASSERT_TRUE(second_digest.has_value());
  EXPECT_NE(*first_digest, *second_digest);
}

TEST_F(TpmEkTests, row_carries_every_rsa_field) {
  EndorsementKey ek;
  ek.algorithm = "rsa";
  ek.key_size = 2048;
  ek.handle = "0x81010001";
  ek.source = kEkSourcePersistentHandle;
  ek.key = generateRsaKey();
  ASSERT_NE(ek.key.get(), nullptr);

  auto row = endorsementKeyToRow(ek);
  ASSERT_TRUE(row.has_value());
  EXPECT_EQ(row->at("algorithm"), "rsa");
  EXPECT_EQ(row->at("key_size"), "2048");
  EXPECT_EQ(row->at("handle"), "0x81010001");
  EXPECT_EQ(row->at("source"), "persistent_handle");
  EXPECT_EQ(row->at("public_key").find("-----BEGIN PUBLIC KEY-----"), 0U);
  EXPECT_EQ(row->at("public_key_sha256").size(), 64U);
}

TEST_F(TpmEkTests, row_omits_curve_for_rsa) {
  EndorsementKey ek;
  ek.algorithm = "rsa";
  ek.key_size = 2048;
  ek.source = kEkSourcePcp;
  ek.key = generateRsaKey();

  auto row = endorsementKeyToRow(ek);
  ASSERT_TRUE(row.has_value());
  EXPECT_EQ(row->count("curve"), 0U);
}

TEST_F(TpmEkTests, row_omits_handle_when_unknown) {
  EndorsementKey ek;
  ek.algorithm = "rsa";
  ek.key_size = 2048;
  ek.source = kEkSourcePcp;
  ek.key = generateRsaKey();

  auto row = endorsementKeyToRow(ek);
  ASSERT_TRUE(row.has_value());
  EXPECT_EQ(row->count("handle"), 0U);
}

TEST_F(TpmEkTests, row_is_rejected_without_a_key) {
  EndorsementKey ek;
  ek.algorithm = "rsa";
  ek.key_size = 2048;
  ek.source = kEkSourcePcp;

  EXPECT_FALSE(endorsementKeyToRow(ek).has_value());
}

} // namespace osquery::tables

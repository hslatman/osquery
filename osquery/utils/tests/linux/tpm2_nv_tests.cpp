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
#include <openssl/x509.h>

#include <osquery/utils/linux/tpm2/commands.h>
#include <osquery/utils/linux/tpm2/constants.h>
#include <osquery/utils/linux/tpm2/ek_certificate.h>

namespace osquery::tpm2 {

class Tpm2NvTests : public testing::Test {};

TEST_F(Tpm2NvTests, nv_read_public_command_is_wellformed) {
  auto command = buildNvReadPublic(kEkCertNvIndexRsa);

  // tag(2) + size(4) + code(4) + nvIndex(4)
  ASSERT_EQ(command.size(), 14U);

  ByteReader reader(command);
  std::uint16_t tag{0};
  std::uint32_t size{0};
  std::uint32_t code{0};
  std::uint32_t index{0};

  ASSERT_TRUE(reader.readU16(tag));
  ASSERT_TRUE(reader.readU32(size));
  ASSERT_TRUE(reader.readU32(code));
  ASSERT_TRUE(reader.readU32(index));

  EXPECT_EQ(tag, kStNoSessions);
  EXPECT_EQ(size, 14U);
  EXPECT_EQ(code, kCcNvReadPublic);
  EXPECT_EQ(index, kEkCertNvIndexRsa);
}

TEST_F(Tpm2NvTests, nv_read_command_carries_a_password_session) {
  auto command = buildNvRead(kEkCertNvIndexRsa, kEkCertNvIndexRsa, 512, 0);

  // tag(2) + size(4) + code(4) + authHandle(4) + nvIndex(4)
  //   + authSize(4) + authArea(9) + size(2) + offset(2) = 35
  ASSERT_EQ(command.size(), 35U);

  ByteReader reader(command);
  std::uint16_t tag{0};
  std::uint32_t size{0};
  std::uint32_t code{0};
  std::uint32_t auth_handle{0};
  std::uint32_t nv_index{0};
  std::uint32_t auth_size{0};
  std::uint32_t session_handle{0};
  std::uint16_t nonce_size{0};
  std::uint8_t attributes{0};
  std::uint16_t hmac_size{0};
  std::uint16_t read_size{0};
  std::uint16_t offset{0};

  ASSERT_TRUE(reader.readU16(tag));
  ASSERT_TRUE(reader.readU32(size));
  ASSERT_TRUE(reader.readU32(code));
  ASSERT_TRUE(reader.readU32(auth_handle));
  ASSERT_TRUE(reader.readU32(nv_index));
  ASSERT_TRUE(reader.readU32(auth_size));
  ASSERT_TRUE(reader.readU32(session_handle));
  ASSERT_TRUE(reader.readU16(nonce_size));
  ASSERT_TRUE(reader.readU8(attributes));
  ASSERT_TRUE(reader.readU16(hmac_size));
  ASSERT_TRUE(reader.readU16(read_size));
  ASSERT_TRUE(reader.readU16(offset));

  // A sessions tag is mandatory: NV_Read requires an authorization.
  EXPECT_EQ(tag, kStSessions);
  EXPECT_EQ(size, 35U);
  EXPECT_EQ(code, kCcNvRead);
  EXPECT_EQ(auth_handle, kEkCertNvIndexRsa);
  EXPECT_EQ(nv_index, kEkCertNvIndexRsa);

  // The auth area is exactly nine bytes: handle, empty nonce, attributes,
  // empty HMAC.
  EXPECT_EQ(auth_size, 9U);
  EXPECT_EQ(session_handle, kRsPw);
  EXPECT_EQ(nonce_size, 0U);
  EXPECT_EQ(attributes, 0U);
  EXPECT_EQ(hmac_size, 0U);

  EXPECT_EQ(read_size, 512U);
  EXPECT_EQ(offset, 0U);
  EXPECT_EQ(reader.remaining(), 0U);
}

TEST_F(Tpm2NvTests, nv_read_command_accepts_owner_authorization) {
  auto command = buildNvRead(kRhOwner, kEkCertNvIndexEcc, 256, 128);

  ByteReader reader(command);
  ASSERT_TRUE(reader.skip(10)); // tag, size, code

  std::uint32_t auth_handle{0};
  std::uint32_t nv_index{0};
  ASSERT_TRUE(reader.readU32(auth_handle));
  ASSERT_TRUE(reader.readU32(nv_index));

  EXPECT_EQ(auth_handle, kRhOwner);
  EXPECT_EQ(nv_index, kEkCertNvIndexEcc);
}

namespace {

/// Build an NV_ReadPublic payload: nvPublic(TPM2B wrapping TPMS_NV_PUBLIC),
/// nvName(TPM2B).
std::vector<std::uint8_t> buildNvReadPublicPayload(std::uint32_t index,
                                                   std::uint32_t attributes,
                                                   std::uint16_t data_size) {
  ByteWriter inner;
  inner.writeU32(index);
  inner.writeU16(0x000B); // nameAlg
  inner.writeU32(attributes);
  inner.writeU16(0); // empty authPolicy
  inner.writeU16(data_size);

  ByteWriter writer;
  writer.writeU16(static_cast<std::uint16_t>(inner.size()));
  writer.writeBytes(inner.buffer());
  writer.writeU16(2);
  writer.writeBytes({0x00, 0x0B});

  return writer.buffer();
}

/// Build an NV_Read payload. A sessions-tagged response opens with
/// parameterSize before the response parameters.
std::vector<std::uint8_t> buildNvReadPayload(
    const std::vector<std::uint8_t>& data, bool omit_parameter_size = false) {
  ByteWriter parameters;
  parameters.writeU16(static_cast<std::uint16_t>(data.size()));
  parameters.writeBytes(data);

  ByteWriter writer;
  if (!omit_parameter_size) {
    writer.writeU32(static_cast<std::uint32_t>(parameters.size()));
  }

  writer.writeBytes(parameters.buffer());

  return writer.buffer();
}

} // namespace

TEST_F(Tpm2NvTests, parses_nv_read_public) {
  auto payload = buildNvReadPublicPayload(kEkCertNvIndexRsa, 0x42072001, 1400);

  auto result = parseNvReadPublic(payload);
  ASSERT_FALSE(result.isError());

  auto nv_public = result.take();
  EXPECT_EQ(nv_public.index, kEkCertNvIndexRsa);
  EXPECT_EQ(nv_public.attributes, 0x42072001U);
  EXPECT_EQ(nv_public.data_size, 1400U);
}

TEST_F(Tpm2NvTests, rejects_a_truncated_nv_read_public) {
  auto result = parseNvReadPublic({0x00, 0x04, 0x01, 0x02});
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2NvTests, parses_nv_read_data) {
  const std::vector<std::uint8_t> data{0x30, 0x82, 0x01, 0x0A};
  auto payload = buildNvReadPayload(data);

  auto result = parseNvRead(payload);
  ASSERT_FALSE(result.isError());
  EXPECT_EQ(result.take(), data);
}

TEST_F(Tpm2NvTests, parses_an_empty_nv_read) {
  auto payload = buildNvReadPayload({});

  auto result = parseNvRead(payload);
  ASSERT_FALSE(result.isError());
  EXPECT_TRUE(result.take().empty());
}

TEST_F(Tpm2NvTests, rejects_nv_read_data_with_a_lying_length) {
  ByteWriter writer;
  writer.writeU32(6); // parameterSize
  writer.writeU16(0xFFFF); // data claims 65535 bytes
  writer.writeBytes({0x01, 0x02});

  auto result = parseNvRead(writer.buffer());
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2NvTests, rejects_nv_read_data_missing_the_parameter_size) {
  // Without the parameterSize prefix every field is shifted. The parser must
  // reject rather than return plausible-looking garbage.
  auto payload = buildNvReadPayload({0x01, 0x02, 0x03, 0x04}, true);

  auto result = parseNvRead(payload);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2NvTests, rejects_an_empty_nv_read_payload) {
  auto result = parseNvRead({});
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

namespace {

/// A self-signed certificate in DER, generated in-process. Only its public key
/// is of interest.
std::vector<std::uint8_t> selfSignedDer() {
  EVP_PKEY* key{nullptr};
  auto* key_ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
  EVP_PKEY_keygen_init(key_ctx);
  EVP_PKEY_CTX_set_rsa_keygen_bits(key_ctx, 2048);
  EVP_PKEY_generate(key_ctx, &key);
  EVP_PKEY_CTX_free(key_ctx);

  auto* cert = X509_new();
  X509_set_version(cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
  X509_gmtime_adj(X509_getm_notBefore(cert), 0);
  X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
  X509_set_pubkey(cert, key);

  auto* name = X509_get_subject_name(cert);
  X509_NAME_add_entry_by_txt(
      name,
      "CN",
      MBSTRING_ASC,
      reinterpret_cast<const unsigned char*>("osquery-ek-test"),
      -1,
      -1,
      0);
  X509_set_issuer_name(cert, name);
  X509_sign(cert, key, EVP_sha256());

  std::uint8_t* der{nullptr};
  const auto length = i2d_X509(cert, &der);

  std::vector<std::uint8_t> result;
  if (length > 0 && der != nullptr) {
    result.assign(der, der + length);
    OPENSSL_free(der);
  }

  X509_free(cert);
  EVP_PKEY_free(key);

  return result;
}

} // namespace

TEST_F(Tpm2NvTests, extracts_a_public_key_from_a_certificate) {
  auto der = selfSignedDer();
  ASSERT_FALSE(der.empty());

  auto result = publicKeyFromCertificate(der);
  ASSERT_FALSE(result.isError());

  auto key = result.take();
  ASSERT_NE(key.get(), nullptr);
  EXPECT_EQ(EVP_PKEY_get_base_id(key.get()), EVP_PKEY_RSA);
  EXPECT_EQ(EVP_PKEY_get_bits(key.get()), 2048);
}

TEST_F(Tpm2NvTests, rejects_a_truncated_certificate) {
  auto der = selfSignedDer();
  ASSERT_FALSE(der.empty());
  der.resize(der.size() / 2);

  auto result = publicKeyFromCertificate(der);
  EXPECT_TRUE(result.isError());
}

TEST_F(Tpm2NvTests, rejects_a_nonCertificate_payload) {
  auto result = publicKeyFromCertificate({0xFF, 0xFF, 0xFF, 0xFF});
  EXPECT_TRUE(result.isError());
}

TEST_F(Tpm2NvTests, rejects_an_empty_certificate) {
  auto result = publicKeyFromCertificate({});
  EXPECT_TRUE(result.isError());
}

} // namespace osquery::tpm2

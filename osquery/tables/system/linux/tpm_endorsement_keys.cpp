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
#include <utility>
#include <vector>

#include <osquery/core/tables.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/system/tpm_ek.hpp>
#include <osquery/utils/linux/tpm2/commands.h>
#include <osquery/utils/linux/tpm2/constants.h>
#include <osquery/utils/linux/tpm2/device.h>
#include <osquery/utils/linux/tpm2/ek_certificate.h>

namespace osquery::tables {

namespace {

/// One endorsement key the TCG profile defines, and where to look for it.
struct EkCandidate final {
  std::string algorithm;
  std::uint32_t handle;
  std::uint32_t nv_index;
};

const std::vector<EkCandidate> kCandidates{
    {"rsa", tpm2::kEkHandleRsa, tpm2::kEkCertNvIndexRsa},
    {"ecc", tpm2::kEkHandleEcc, tpm2::kEkCertNvIndexEcc},
};

std::string formatHandle(std::uint32_t handle) {
  std::ostringstream stream;
  stream << "0x" << std::hex << std::setw(8) << std::setfill('0') << handle;

  return stream.str();
}

/// Fill in the algorithm-dependent descriptive columns from the key itself.
void describeKey(const EkCandidate& candidate, EndorsementKey& ek) {
  ek.key_size = EVP_PKEY_get_bits(ek.key.get());

  if (candidate.algorithm == "ecc") {
    ek.curve = "P-256";
  }
}

/// Read the endorsement key for one candidate, preferring the TPM's own answer
/// over the factory certificate. Returns an unset key when neither source has
/// anything, which is not an error.
EndorsementKey readCandidate(const tpm2::Tpm2Device& device,
                             const EkCandidate& candidate,
                             std::uint32_t nv_chunk) {
  EndorsementKey ek;
  ek.algorithm = candidate.algorithm;

  // Cheapest and most authoritative: the TPM answering for itself. This
  // succeeds only where the endorsement key has been made persistent.
  auto area = tpm2::readPublic(device, candidate.handle);
  if (!area.isError()) {
    auto decoded = area.take();
    ek.handle = formatHandle(candidate.handle);
    ek.source = kEkSourcePersistentHandle;
    ek.key = std::move(decoded.key);
    describeKey(candidate, ek);

    return ek;
  }

  // Fall back to the factory-provisioned certificate, which is far more widely
  // present than a persisted handle. Only its public key is kept; the
  // certificate itself is discarded here and never reaches a column.
  VLOG(1) << "tpm_endorsement_keys: no persistent " << candidate.algorithm
          << " endorsement key, trying the NV certificate";

  auto der = tpm2::nvReadAll(device, candidate.nv_index, nv_chunk);
  if (der.isError()) {
    VLOG(1) << "tpm_endorsement_keys: no " << candidate.algorithm
            << " endorsement key available";

    return ek;
  }

  auto key = tpm2::publicKeyFromCertificate(der.get());
  if (key.isError()) {
    VLOG(1) << "tpm_endorsement_keys: could not extract a public key from the "
            << candidate.algorithm << " endorsement certificate";

    return ek;
  }

  ek.source = kEkSourceNvCertificate;
  ek.key = key.take();
  describeKey(candidate, ek);

  return ek;
}

} // namespace

QueryData genTpmEndorsementKeys(QueryContext& context) {
  auto device = tpm2::Tpm2Device::open();
  if (device.isError()) {
    VLOG(1) << "tpm_endorsement_keys: no usable TPM device";
    return {};
  }

  auto opened = device.take();

  // The NV read chunk size comes from the TPM itself where available.
  std::uint32_t nv_chunk{tpm2::kDefaultNvBufferMax};
  auto nv_buffer =
      tpm2::getCapabilityProperties(opened, tpm2::kPtNvBufferMax, 1);
  if (!nv_buffer.isError()) {
    const auto& properties = nv_buffer.get();
    const auto it = properties.find(tpm2::kPtNvBufferMax);
    if (it != properties.end() && it->second > 0) {
      nv_chunk = it->second;
    }
  }

  QueryData results;

  for (const auto& candidate : kCandidates) {
    auto ek = readCandidate(opened, candidate, nv_chunk);
    if (ek.key == nullptr) {
      continue;
    }

    auto row = endorsementKeyToRow(ek);
    if (!row.has_value()) {
      VLOG(1) << "tpm_endorsement_keys: failed to encode the "
              << candidate.algorithm << " endorsement key";
      continue;
    }

    results.push_back(std::move(*row));
  }

  return results;
}

} // namespace osquery::tables

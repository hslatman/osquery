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
#include <vector>

#include <osquery/utils/expected/expected.h>
#include <osquery/utils/linux/tpm2/public_area.h>

namespace osquery::tpm2 {

/**
 * @brief Extract the public key from a DER endorsement key certificate.
 *
 * Only the SubjectPublicKeyInfo is kept; the certificate is not retained and is
 * never surfaced in a column. The signature is deliberately not verified: this
 * is a key source, and chain validation belongs to whatever consumes the key.
 */
Expected<EvpPkeyRefT, Tpm2Error> publicKeyFromCertificate(
    const std::vector<std::uint8_t>& der);

} // namespace osquery::tpm2

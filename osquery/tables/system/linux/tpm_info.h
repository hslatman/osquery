/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <string>

#include <osquery/core/tables.h>
#include <osquery/utils/linux/tpm2/commands.h>

namespace osquery {
namespace tables {

/// Fills the tpm_info columns that TPM 2.0 properties describe.
void tpm2PropertiesToRow(const tpm2::TpmProperties& properties, Row& row);

/// Fills the tpm_info columns from a TPM 1.2 sysfs `caps` file.
void tpm12CapsToRow(const std::string& caps, Row& row);

} // namespace tables
} // namespace osquery

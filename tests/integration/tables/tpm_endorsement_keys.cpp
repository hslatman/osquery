/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// Sanity check integration test for tpm_endorsement_keys
// Spec file: specs/linwin/tpm_endorsement_keys.table

#include <osquery/tests/integration/tables/helper.h>
#include <osquery/utils/info/platform_type.h>

namespace osquery {
namespace table_tests {

class TpmEndorsementKeys : public testing::Test {
 protected:
  void SetUp() override {
    setUpEnvironment();
  }
};

TEST_F(TpmEndorsementKeys, test_sanity) {
  auto const data = execute_query("select * from tpm_endorsement_keys");

  ValidationMap row_map{
      {"algorithm", NonEmptyString},
      {"key_size", IntType},
      {"curve", NormalType},
      {"handle", NormalType},
      {"public_key", NonEmptyString},
      {"public_key_sha256", NonEmptyString},
      {"source", NonEmptyString},
  };
  if (isPlatform(PlatformType::TYPE_LINUX)) {
    row_map.emplace("device", NonEmptyString);
  }

  // A host with no TPM correctly returns no rows, and validate_rows passes
  // trivially on empty data.
  validate_rows(data, row_map);
}

} // namespace table_tests
} // namespace osquery

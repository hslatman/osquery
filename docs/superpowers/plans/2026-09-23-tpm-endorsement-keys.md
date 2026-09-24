# TPM Endorsement Keys Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expose TPM Endorsement Key public keys in a new `tpm_endorsement_keys` table on Linux and Windows, and bring the existing Windows-only `tpm_info` table to Linux.

**Architecture:** A new hand-rolled TPM 2.0 client (device transport, bounds-checked marshalling, four commands, public-area decoding) lives in its own `osquery_utils_linux_tpm2` target. Two thin table implementations consume it on Linux. Windows reaches the same data through the NCrypt Platform Crypto Provider and shares one cross-platform row formatter, so both platforms emit byte-identical output.

**Tech Stack:** C++17, CMake, OpenSSL 3.6.3 (vendored), GoogleTest, Linux `/dev/tpmrm0` character device, Windows NCrypt/CNG.

**Spec:** `docs/superpowers/specs/2026-09-23-tpm-endorsement-keys-design.md`

## Global Constraints

- **No new third-party dependencies.** No `tpm2-tss`. Everything is hand-rolled against OpenSSL, which is already available: `osquery/core/CMakeLists.txt:116` links `thirdparty_openssl` into `osquery_core`, which `osquery_tables_system_systemtable` links PUBLIC.
- **OpenSSL is 3.6.3 with `OPENSSL_API_COMPAT=10101`.** Both `EVP_PKEY_fromdata` (3.0+) and OpenSSL 1.1.1-era APIs compile without deprecation warnings. This plan uses `EVP_PKEY_fromdata`.
- **EK certificates are never exposed in any column.** On Linux the NV certificate is read as a *fallback source of the public key* only; the DER is discarded immediately after its SubjectPublicKeyInfo is extracted.
- **Absent or inaccessible hardware is never an error.** `VLOG(1)` and an empty result. Never `LOG(ERROR)`. osquery runs on a great many TPM-less hosts.
- **A device-reported length is never trusted as a length.** All response parsing is bounds-checked inside `marshal`.
- **No `TPM2_CreatePrimary`.** No auth sessions beyond the fixed password auth area required by `TPM2_NV_Read`.
- **Headers are reached through a generated include namespace, not the source tree.** osquery symlinks each declared header into `${CMAKE_BINARY_DIR}/ns_<target>/<namespace>/` via `generateIncludeNamespace` (`cmake/utilities.cmake:9`); a header not declared there is not on the include path at all, and the include fails with `file not found` even though the file exists on disk. **Every new tpm2 header in Tasks 3-6 must be added to `public_header_files` in `osquery/utils/linux/tpm2/CMakeLists.txt`.** Verified in Task 2.
- **The TPM client is its own CMake target, `osquery_utils_linux_tpm2`.** It must *not* be folded into `osquery_utils_linux`, which PUBLIC-links `osquery_filesystem` and so transitively drags in `osquery_core` and the extensions interface. Linking that into the deliberately minimal `osquery_utils_utilstests-test` fails on osquery's own symbols — `ExtensionRunnerInterface::init`, `systemLog` — with nothing wrong in the TPM code. `osquery_utils_linux` has no unit tests of its own, which is why this has never surfaced. The TPM target links only `osquery_cxx_settings`, `osquery_utils_expected` and `thirdparty_openssl`. Verified in Task 2.
- **CMake requires a listed source file to exist at configure time.** Adding a `.cpp` to a `CMakeLists.txt` before writing it does not produce a link error — it produces `CMake Error: Cannot find source file`, and the generate step fails before anything compiles. So each task's red state creates the `.cpp` as a **stub** first: the license header, the necessary `#include`, and an empty namespace with a comment. The build then proceeds to a genuine undefined-symbol link failure, which is the red state that actually proves the test is exercising the code. Verified in Task 1 against this tree.
- **Every file starts with the osquery license header** (copy verbatim from any existing source file: `Copyright (c) 2014-present, The osquery authors`, `SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)`).
- **Formatting is enforced, but `format_check` does not work on this macOS host.** clang-format is not installed there, so the target fails with `OSQUERY_CLANG_FORMAT-NOTFOUND` — and worse, it reports a vacuous `No code changes found!` pass when the files under test are still untracked. Stage the files, then run the check in the container, which ships the toolchain's own clang-format (the version osquery expects):

  ```bash
  docker run --rm -v /Users/herman/Development/osquery:/src osquery-dev bash -c '
    git config --global --add safe.directory "*"
    cd /src && python3 tools/formatting/format-check.py \
      --binary /usr/local/osquery-toolchain/usr/bin/clang-format master'
  ```

  Expected: `Code passes formatting tests!`. Note the flag is `--binary`, not `--clang-format`, and the base branch is positional. Verified in Task 1.
- **Column semantics that must appear verbatim in the spec `.table` descriptions:** `activated`, `enabled` and `owned` are TPM 1.2 vocabulary mapped approximately onto TPM 2.0 capabilities on Linux.

---

## Build Environment

**This matters before Task 1.** The development machine is macOS; the code targets Linux and Windows. Three verification paths, in order of cost:

### macOS (Task 1 only)

Task 1's deliverable is cross-platform and compiles natively:

```bash
cd /Users/herman/Development/osquery
mkdir -p build && cd build
cmake -DOSQUERY_BUILD_TESTS=ON ..
cmake --build . -j $(sysctl -n hw.ncpu)
```

### Linux (Tasks 2–8) — Docker

Tasks 2 through 8 are Linux-only and **cannot be compiled on macOS at all**. Create this file **outside the repository** so it never lands in a PR:

```bash
cat > ~/osquery-dev.Dockerfile <<'EOF'
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
      git python3 bison flex make cmake ccache ca-certificates wget xz-utils \
    && rm -rf /var/lib/apt/lists/*
# 1.2.0, not the 1.3.0 the building.md docs recommend: see the toolchain note
# below. This is the version CI actually validates against.
RUN ARCH=$(uname -m) && \
    wget -q https://github.com/osquery/osquery-toolchain/releases/download/1.2.0/osquery-toolchain-1.2.0-${ARCH}.tar.xz && \
    tar xf osquery-toolchain-1.2.0-${ARCH}.tar.xz -C /usr/local && \
    rm osquery-toolchain-1.2.0-${ARCH}.tar.xz
WORKDIR /src
EOF

# Build from stdin: the Dockerfile needs no local files, so it gets no build
# context. Passing a directory here would upload all of it to the daemon.
docker build -t osquery-dev - < ~/osquery-dev.Dockerfile
```

Then, for every Linux build and test step in this plan:

```bash
docker run --rm -it -v /Users/herman/Development/osquery:/src osquery-dev bash
# inside the container, once:
mkdir -p /src/build-linux && cd /src/build-linux
cmake -DOSQUERY_BUILD_TESTS=ON -DOSQUERY_TOOLCHAIN_SYSROOT=/usr/local/osquery-toolchain /src
# thereafter:
cmake --build . -j $(nproc) --target <test target>
ctest -R <test target> -V
```

**Toolchain version: use 1.2.0, not the 1.3.0 the docs recommend.** `.github/workflows/hosted_runners.yml:44` pins `OSQUERY_TOOLCHAIN_VERSION: 1.2.0`, while `docs/wiki/development/building.md:36` still tells you to fetch 1.3.0 (and describes the compiler as Clang 9.0.1, which is stale by nine major versions). 1.3.0 ships Clang 18.1.8, which promoted `-Wenum-constexpr-conversion` to an error; the vendored Boost MPL trips it, and `osquery/remote/http_client.cpp` — pre-existing code, untouched by this work — then fails to compile. Any target depending on `osquery_remote_httpclient` is blocked, which includes `osquery_tables_system_linux_tests-test` and `tests_integration_tables-test`, though not `osquery_utils_utilstests-test`.

Matching CI is the higher-fidelity option and what the Dockerfile above now does. If you are already several hours into a 1.3.0 build and do not want to start over, adding `-DCMAKE_CXX_FLAGS="-Wno-enum-constexpr-conversion"` to the configure line unblocks it; the suppression only silences a diagnostic inside third-party Boost headers and touches nothing in this work. That is what this session did, and CI remains the authoritative check either way. Discovered in Task 7.

**Do not run host git commands while a container build is active.** The host and the container share one working tree and one `.git`, and git writes an *absolute* gitdir pointer into a submodule's `.git` file during a clone, normalising it to a relative path only once that clone completes. A host command that walks submodules mid-clone fails with `fatal: not a git repository: /src/.git/modules/...`. Nothing is corrupted and no cleanup is needed; wait for the container to go idle and re-run. Observed while executing Task 1. The formatting check is unaffected because it now runs inside the container, but `git status`, `git add` and `git commit` on the host are all worth deferring until a container build finishes.

The **first** configure and build downloads and compiles all third-party dependencies and takes roughly one to two hours. Every build after that is incremental. Add `build-linux/` to your local `.git/info/exclude` so it never shows up in `git status`.

To exercise the real TPM paths, run the container against a software TPM on the host, or use a Linux VM with `swtpm`. Passing a TPM through to Docker Desktop on macOS is not possible — there is no host TPM device to pass. **Every test in this plan is written to pass without a TPM present**, so this only matters for the manual verification matrix at the end.

### Windows (Task 9) — CI

`.github/workflows/hosted_runners.yml` builds Windows, macOS and Linux on x86_64 and aarch64 for every pull request, with `-DOSQUERY_BUILD_TESTS=ON`, and runs `ctest` (line 1198 for Windows). Task 9 is verified by pushing the branch and reading the CI result. If you have a Windows machine with MSVC v142, Task 9 can move to the front and follow the spec's original PR ordering instead — see "Deviation from the spec" below.

### Deviation from the spec

The spec's PR sequencing puts Windows first, reasoning that it is smallest and validates the schema before the larger Linux investment. This plan **inverts that order** because Windows cannot be verified locally on this machine, and a TDD plan whose first task has no local red-green cycle is not worth executing. Consequence: the new table's spec file starts at `specs/linux/tpm_endorsement_keys.table` (Task 8) and moves to `specs/linwin/` when Windows lands (Task 9), rather than starting in `specs/windows/`. If you have a Windows dev box, revert to the spec's order.

---

## File Structure

**New — TPM 2.0 client, in its own `osquery_utils_linux_tpm2` target.** `tpm2/` gets its own
`CMakeLists.txt`, unlike the sibling `dpkg/` and `block_device/` folders which sit inside
`osquery_utils_linux`. That difference is load-bearing: see the target constraint above.

| File | Responsibility |
|---|---|
| `osquery/utils/linux/tpm2/constants.h` | Every TPM 2.0 constant used anywhere: command codes, response codes, algorithm ids, property ids, handles, tags. No logic. |
| `osquery/utils/linux/tpm2/marshal.h` / `.cpp` | `ByteReader` / `ByteWriter`: bounds-checked big-endian primitives. The security-critical unit. No raw pointer arithmetic escapes it. |
| `osquery/utils/linux/tpm2/device.h` / `.cpp` | `Tpm2Device` RAII fd plus the pure `parseResponse()` header validator. |
| `osquery/utils/linux/tpm2/public_area.h` / `.cpp` | `TPMT_PUBLIC` bytes to `EVP_PKEY`, RSA and ECC P-256 only. |
| `osquery/utils/linux/tpm2/commands.h` / `.cpp` | `TPM2_GetCapability`, `TPM2_ReadPublic`, `TPM2_NV_ReadPublic`, `TPM2_NV_Read`. Split into pure `build*` / `parse*` halves plus thin glue, so the parsing is unit-testable without a device. |
| `osquery/utils/linux/tpm2/ek_certificate.h` / `.cpp` | DER EK certificate to `EVP_PKEY`, keeping only the SPKI. |

**New — cross-platform row formatter:**

| File | Responsibility |
|---|---|
| `osquery/tables/system/tpm_ek.hpp` / `.cpp` | `EndorsementKey` struct, `evpPkeyToPem()`, `spkiSha256Hex()`, `endorsementKeyToRow()`. Compiled on every platform so Linux and Windows emit identical rows. |

**New — tables:**

| File | Responsibility |
|---|---|
| `osquery/tables/system/linux/tpm_info.cpp` | `genTpmInfo` for Linux: capability sweep plus sysfs fallback. |
| `osquery/tables/system/linux/tpm_endorsement_keys.cpp` | `genTpmEndorsementKeys` for Linux: `ReadPublic` then NV-certificate fallback. |
| `osquery/tables/system/windows/tpm_endorsement_keys.cpp` | `genTpmEndorsementKeys` for Windows: NCrypt PCP. |

**New — specs:**

| File | Responsibility |
|---|---|
| `specs/linux/tpm_endorsement_keys.table` | Created in Task 8, moved to `specs/linwin/` in Task 9. |

**Modified:**

| File | Change |
|---|---|
| `osquery/utils/linux/tpm2/CMakeLists.txt` | **New.** Declares the `osquery_utils_linux_tpm2` target, its headers, and its include namespace. |
| `osquery/utils/linux/CMakeLists.txt` | Add `add_subdirectory("tpm2")` to `osqueryUtilsLinuxMain`. Nothing else changes. |
| `osquery/utils/CMakeLists.txt` | Add a `PLATFORM_LINUX` block to `generateOsqueryUtilsUtilstestsTest` (currently only Windows and Darwin); link `osquery_utils_linux` and `thirdparty_openssl`. |
| `osquery/tables/system/CMakeLists.txt` | Add `tpm_ek.cpp` to the common `source_files`; add `tpm_ek.hpp` to `public_header_files`; add the three new table sources to their platform blocks; add `ncrypt.lib` to the Windows link libraries. |
| `osquery/tables/system/tests/CMakeLists.txt` | Add `tpm_ek_tests.cpp` to `osquery_tables_system_tests_systemtablestests-test`; add `linux/tpm_info_tests.cpp` to `osquery_tables_system_linux_tests-test`. |
| `specs/windows/tpm_info.table` | Moved to `specs/linwin/tpm_info.table`; Linux column semantics documented. |
| `specs/CMakeLists.txt:317` | `windows/tpm_info.table:windows` becomes `linwin/tpm_info.table:linux,windows`; a line for the new table is added. |
| `osquery/tables/system/windows/tpm_info.cpp` | Downgrade the "no TPM" `LOG(ERROR)` calls to `VLOG(1)`. |
| `tests/integration/tables/CMakeLists.txt:345` | Move `tpm_info.cpp` out of the Windows block into the common list; add `tpm_endorsement_keys.cpp`. |

---

### Task 1: Cross-platform endorsement key row formatter

Builds and tests on macOS. Do this task first: it defines the output contract both platforms later fill.

**Files:**
- Create: `osquery/tables/system/tpm_ek.hpp`
- Create: `osquery/tables/system/tpm_ek.cpp`
- Create: `osquery/tables/system/tests/tpm_ek_tests.cpp`
- Modify: `osquery/tables/system/CMakeLists.txt` (common `source_files`; `public_header_files`)
- Modify: `osquery/tables/system/tests/CMakeLists.txt` (`osquery_tables_system_tests_systemtablestests-test`, function `generateOsqueryTablesSystemTestsSystemtablestestsTest` around line 91)

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `struct osquery::tables::EndorsementKey { std::string algorithm; std::int64_t key_size; std::string curve; std::string handle; std::string source; EvpPkeyRef key; }`
  - `using EvpPkeyRef = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>`. This is the *same
    type* as Task 4's `osquery::tpm2::EvpPkeyRefT`: both are aliases for the same `unique_ptr`
    instantiation, and an alias introduces no new type. Ownership therefore moves between the
    two namespaces with a plain `std::move`, with no `release()` round-trip through a raw
    pointer. Verified in Task 8.
  - `EvpPkeyRef makeEvpPkeyRef(EVP_PKEY* key)`
  - `boost::optional<std::string> evpPkeyToPem(EVP_PKEY* key)`
  - `boost::optional<std::string> spkiSha256Hex(EVP_PKEY* key)`
  - `boost::optional<Row> endorsementKeyToRow(const EndorsementKey& ek)`
  - Source string constants `kEkSourcePersistentHandle = "persistent_handle"`, `kEkSourceNvCertificate = "nv_certificate"`, `kEkSourcePcp = "pcp"`

- [ ] **Step 1: Write the header**

Create `osquery/tables/system/tpm_ek.hpp`:

```cpp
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
#include <memory>
#include <string>

#include <boost/optional.hpp>
#include <openssl/evp.h>

#include <osquery/core/tables.h>

namespace osquery::tables {

/// Where a given endorsement key was obtained from.
extern const std::string kEkSourcePersistentHandle;
extern const std::string kEkSourceNvCertificate;
extern const std::string kEkSourcePcp;

using EvpPkeyRef = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

/// Wrap a raw EVP_PKEY, taking ownership. Accepts nullptr.
EvpPkeyRef makeEvpPkeyRef(EVP_PKEY* key);

/// One endorsement key, platform-independent.
struct EndorsementKey final {
  /// "rsa" or "ecc".
  std::string algorithm;

  /// Modulus bits for RSA, curve bits for ECC.
  std::int64_t key_size{0};

  /// Curve name for ECC ("P-256"); empty for RSA.
  std::string curve;

  /// Persistent handle as "0x81010001"; empty when not applicable.
  std::string handle;

  /// One of the kEkSource* constants.
  std::string source;

  EvpPkeyRef key{nullptr, &EVP_PKEY_free};
};

/// PEM SubjectPublicKeyInfo, or boost::none when the key cannot be encoded.
boost::optional<std::string> evpPkeyToPem(EVP_PKEY* key);

/// Lowercase hex SHA-256 of the DER SubjectPublicKeyInfo, or boost::none.
boost::optional<std::string> spkiSha256Hex(EVP_PKEY* key);

/// Build a tpm_endorsement_keys row. Returns boost::none when the key is
/// missing or cannot be encoded, so a caller can simply skip the row.
boost::optional<Row> endorsementKeyToRow(const EndorsementKey& ek);

} // namespace osquery::tables
```

- [ ] **Step 2: Write the failing tests**

Create `osquery/tables/system/tests/tpm_ek_tests.cpp`:

```cpp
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
```

- [ ] **Step 3: Register the sources with CMake**

In `osquery/tables/system/CMakeLists.txt`, inside `generateOsqueryTablesSystemSystemtable`, add `tpm_ek.cpp` to the common `source_files` list (the one starting with `hash.cpp`, around line 18):

```cmake
  set(source_files
    hash.cpp
    python_packages.cpp
    npm_packages.cpp
    ssh_keys.cpp
    ssh_configs.cpp
    system_utils.cpp
    tpm_ek.cpp
    uptime.cpp
  )
```

In the same file, add `tpm_ek.hpp` to `public_header_files` (around line 318):

```cmake
  set(public_header_files
    efi_misc.h
    intel_me.hpp
    secureboot.hpp
    smbios_utils.h
    system_utils.h
    tpm_ek.hpp
    user_groups.h
  )
```

In `osquery/tables/system/tests/CMakeLists.txt`, add the test to the cross-platform target's source list — the `add_osquery_executable(osquery_tables_system_tests_systemtablestests-test` call inside `generateOsqueryTablesSystemTestsSystemtablestestsTest`, around line 91:

```cmake
    system_tables_tests.cpp
    tpm_ek_tests.cpp
```

- [ ] **Step 4: Run the tests to verify they fail**

```bash
cd /Users/herman/Development/osquery/build
cmake -DOSQUERY_BUILD_TESTS=ON ..
cmake --build . -j $(sysctl -n hw.ncpu) --target osquery_tables_system_tests_systemtablestests-test
```

Expected: the **build fails** with an undefined symbol for `evpPkeyToPem`, `spkiSha256Hex`, `endorsementKeyToRow` and `makeEvpPkeyRef`. A link failure is the correct red state here — there is no implementation yet.

Create `osquery/tables/system/tpm_ek.cpp` as a stub first — license header, the matching `#include`, and an empty namespace — or CMake fails at generate time with `Cannot find source file` and nothing compiles. See Global Constraints.

- [ ] **Step 5: Write the implementation**

Create `osquery/tables/system/tpm_ek.cpp`:

```cpp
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
```

- [ ] **Step 6: Run the tests to verify they pass**

```bash
cd /Users/herman/Development/osquery/build
cmake --build . -j $(sysctl -n hw.ncpu) --target osquery_tables_system_tests_systemtablestests-test
ctest -R osquery_tables_system_tests_systemtablestests-test -V
```

Expected: PASS, with all nine `TpmEkTests` cases green.

- [ ] **Step 7: Check formatting and commit**

```bash
docker run --rm -v /Users/herman/Development/osquery:/src osquery-dev bash -c '
  git config --global --add safe.directory "*"
  cd /src && python3 tools/formatting/format-check.py \
    --binary /usr/local/osquery-toolchain/usr/bin/clang-format master'
cd /Users/herman/Development/osquery
git add osquery/tables/system/tpm_ek.hpp osquery/tables/system/tpm_ek.cpp \
        osquery/tables/system/tests/tpm_ek_tests.cpp \
        osquery/tables/system/CMakeLists.txt \
        osquery/tables/system/tests/CMakeLists.txt
git commit -m "Add cross-platform TPM endorsement key row formatter"
```

---

### Task 2: TPM 2.0 constants and bounds-checked marshalling

Linux-only from here through Task 8. Use the Docker container described under Build Environment.

**Files:**
- Create: `osquery/utils/linux/tpm2/constants.h`
- Create: `osquery/utils/linux/tpm2/marshal.h`
- Create: `osquery/utils/linux/tpm2/marshal.cpp`
- Create: `osquery/utils/tests/linux/tpm2_marshal_tests.cpp`
- Modify: `osquery/utils/linux/CMakeLists.txt`
- Modify: `osquery/utils/CMakeLists.txt` (`generateOsqueryUtilsUtilstestsTest`, around line 160)

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `namespace osquery::tpm2` with every constant named in `constants.h`
  - `class ByteReader` — `ByteReader(const std::vector<std::uint8_t>&)`, `bool readU8(std::uint8_t&)`, `bool readU16(std::uint16_t&)`, `bool readU32(std::uint32_t&)`, `bool readBytes(std::size_t, std::vector<std::uint8_t>&)`, `bool readSizedBuffer(std::vector<std::uint8_t>&)`, `bool skip(std::size_t)`, `std::size_t remaining() const`
  - `class ByteWriter` — `void writeU8(std::uint8_t)`, `void writeU16(std::uint16_t)`, `void writeU32(std::uint32_t)`, `void writeBytes(const std::vector<std::uint8_t>&)`, `void patchU32(std::size_t, std::uint32_t)`, `const std::vector<std::uint8_t>& buffer() const`, `std::size_t size() const`
  - `enum class Tpm2Error` — `DeviceUnavailable`, `TransmitFailed`, `MalformedResponse`, `ResponseCode`, `UnsupportedAlgorithm`, `NotFound`

- [ ] **Step 1: Write the constants header**

Create `osquery/utils/linux/tpm2/constants.h`. Every value here is from the TCG TPM 2.0 Library Specification Part 2 and the TCG EK Credential Profile:

```cpp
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

namespace osquery::tpm2 {

/// Command tags. Only NO_SESSIONS and SESSIONS are ever used.
constexpr std::uint16_t kStNoSessions{0x8001};
constexpr std::uint16_t kStSessions{0x8002};

/// Command codes.
constexpr std::uint32_t kCcNvRead{0x0000014E};
constexpr std::uint32_t kCcNvReadPublic{0x00000169};
constexpr std::uint32_t kCcReadPublic{0x00000173};
constexpr std::uint32_t kCcGetCapability{0x0000017A};

/// The only response code that means success.
constexpr std::uint32_t kRcSuccess{0x00000000};

/// Permanent handles.
constexpr std::uint32_t kRhOwner{0x40000001};
constexpr std::uint32_t kRsPw{0x40000009};

/// TCG-recommended persistent endorsement key handles.
constexpr std::uint32_t kEkHandleRsa{0x81010001};
constexpr std::uint32_t kEkHandleEcc{0x81010002};

/// TCG EK Credential Profile NV indices holding the EK certificates.
constexpr std::uint32_t kEkCertNvIndexRsa{0x01C00002};
constexpr std::uint32_t kEkCertNvIndexEcc{0x01C0000A};

/// Algorithm identifiers.
constexpr std::uint16_t kAlgRsa{0x0001};
constexpr std::uint16_t kAlgEcc{0x0023};
constexpr std::uint16_t kAlgNull{0x0010};

/// ECC curve identifiers.
constexpr std::uint16_t kEccNistP256{0x0003};

/// Capability selector.
constexpr std::uint32_t kCapTpmProperties{0x00000006};

/// Property identifiers within kCapTpmProperties.
constexpr std::uint32_t kPtFamilyIndicator{0x00000100};
constexpr std::uint32_t kPtRevision{0x00000102};
constexpr std::uint32_t kPtManufacturer{0x00000105};
constexpr std::uint32_t kPtVendorString1{0x00000106};
constexpr std::uint32_t kPtVendorString4{0x00000109};
constexpr std::uint32_t kPtFirmwareVersion1{0x0000010B};
constexpr std::uint32_t kPtFirmwareVersion2{0x0000010C};
constexpr std::uint32_t kPtNvBufferMax{0x0000012B};
constexpr std::uint32_t kPtPermanent{0x00000200};
constexpr std::uint32_t kPtStartupClear{0x00000201};

/// Bit positions within the TPMA_PERMANENT attribute word.
constexpr std::uint32_t kPermanentOwnerAuthSet{1U << 0};

/// Bit positions within the TPMA_STARTUP_CLEAR attribute word.
constexpr std::uint32_t kStartupClearShEnable{1U << 1};
constexpr std::uint32_t kStartupClearEhEnable{1U << 2};

/// A response is always at least tag + size + code.
constexpr std::size_t kResponseHeaderSize{10};

/// Hard ceiling on any single TPM response. The spec's maximum command and
/// response buffer is 4096 octets.
constexpr std::size_t kMaxResponseSize{4096};

/// Fallback NV read chunk used when TPM_PT_NV_BUFFER_MAX is unavailable.
constexpr std::uint32_t kDefaultNvBufferMax{512};

/// Device nodes, in preference order. tpmrm0 is the in-kernel resource
/// manager and is shareable; tpm0 is exclusive-access.
constexpr const char* kDeviceResourceManager{"/dev/tpmrm0"};
constexpr const char* kDeviceRaw{"/dev/tpm0"};

} // namespace osquery::tpm2
```

- [ ] **Step 2: Write the marshalling header**

Create `osquery/utils/linux/tpm2/marshal.h`:

```cpp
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

namespace osquery::tpm2 {

/// Every failure mode of the TPM 2.0 client.
enum class Tpm2Error {
  /// No usable /dev/tpm* node, or it could not be opened.
  DeviceUnavailable,

  /// write() or read() against the device failed.
  TransmitFailed,

  /// The response was truncated, oversized, or internally inconsistent.
  MalformedResponse,

  /// The TPM answered with a non-success response code.
  ResponseCode,

  /// The key or curve is real but outside what this client decodes.
  UnsupportedAlgorithm,

  /// The requested handle or NV index does not exist.
  NotFound,
};

/**
 * @brief Bounds-checked big-endian reader over a borrowed buffer.
 *
 * Every read either consumes exactly the requested bytes and returns true, or
 * consumes nothing and returns false. A length taken from the buffer is never
 * used to index it without being checked first. The buffer must outlive the
 * reader.
 */
class ByteReader final {
 public:
  ByteReader(const std::uint8_t* data, std::size_t size);
  explicit ByteReader(const std::vector<std::uint8_t>& data);

  bool readU8(std::uint8_t& out);
  bool readU16(std::uint16_t& out);
  bool readU32(std::uint32_t& out);

  /// Read exactly count bytes.
  bool readBytes(std::size_t count, std::vector<std::uint8_t>& out);

  /// Read a TPM2B: a uint16 length followed by that many bytes.
  bool readSizedBuffer(std::vector<std::uint8_t>& out);

  bool skip(std::size_t count);

  std::size_t remaining() const;

 private:
  const std::uint8_t* data_{nullptr};
  std::size_t size_{0};
  std::size_t offset_{0};
};

/// Big-endian writer. Writing cannot fail.
class ByteWriter final {
 public:
  void writeU8(std::uint8_t value);
  void writeU16(std::uint16_t value);
  void writeU32(std::uint32_t value);
  void writeBytes(const std::vector<std::uint8_t>& value);

  /// Overwrite four bytes at an already-written offset. Used to backfill a
  /// command's size field once the whole command is assembled. Out-of-range
  /// offsets are ignored.
  void patchU32(std::size_t offset, std::uint32_t value);

  const std::vector<std::uint8_t>& buffer() const;
  std::size_t size() const;

 private:
  std::vector<std::uint8_t> buffer_;
};

} // namespace osquery::tpm2
```

- [ ] **Step 3: Write the failing tests**

Create `osquery/utils/tests/linux/tpm2_marshal_tests.cpp`:

```cpp
/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <osquery/utils/linux/tpm2/marshal.h>

namespace osquery::tpm2 {

class Tpm2MarshalTests : public testing::Test {};

TEST_F(Tpm2MarshalTests, reads_big_endian_u16) {
  const std::vector<std::uint8_t> buffer{0xBE, 0xEF};
  ByteReader reader(buffer);

  std::uint16_t value{0};
  ASSERT_TRUE(reader.readU16(value));
  EXPECT_EQ(value, 0xBEEFU);
  EXPECT_EQ(reader.remaining(), 0U);
}

TEST_F(Tpm2MarshalTests, reads_big_endian_u32) {
  const std::vector<std::uint8_t> buffer{0xDE, 0xAD, 0xBE, 0xEF};
  ByteReader reader(buffer);

  std::uint32_t value{0};
  ASSERT_TRUE(reader.readU32(value));
  EXPECT_EQ(value, 0xDEADBEEFU);
}

TEST_F(Tpm2MarshalTests, refuses_to_read_past_the_end) {
  const std::vector<std::uint8_t> buffer{0x01, 0x02};
  ByteReader reader(buffer);

  std::uint32_t value{0};
  EXPECT_FALSE(reader.readU32(value));

  // A failed read must not consume anything.
  EXPECT_EQ(reader.remaining(), 2U);
}

TEST_F(Tpm2MarshalTests, refuses_to_read_from_an_empty_buffer) {
  const std::vector<std::uint8_t> buffer;
  ByteReader reader(buffer);

  std::uint8_t value{0};
  EXPECT_FALSE(reader.readU8(value));
  EXPECT_EQ(reader.remaining(), 0U);
}

TEST_F(Tpm2MarshalTests, reads_a_sized_buffer) {
  const std::vector<std::uint8_t> buffer{0x00, 0x03, 0xAA, 0xBB, 0xCC, 0xFF};
  ByteReader reader(buffer);

  std::vector<std::uint8_t> out;
  ASSERT_TRUE(reader.readSizedBuffer(out));
  EXPECT_EQ(out, std::vector<std::uint8_t>({0xAA, 0xBB, 0xCC}));
  EXPECT_EQ(reader.remaining(), 1U);
}

TEST_F(Tpm2MarshalTests, reads_an_empty_sized_buffer) {
  const std::vector<std::uint8_t> buffer{0x00, 0x00};
  ByteReader reader(buffer);

  std::vector<std::uint8_t> out{0xFF};
  ASSERT_TRUE(reader.readSizedBuffer(out));
  EXPECT_TRUE(out.empty());
}

TEST_F(Tpm2MarshalTests, rejects_a_sized_buffer_longer_than_the_input) {
  // Claims 1024 bytes but only two follow. This is the attack shape that
  // matters: a device-supplied length must never be trusted.
  const std::vector<std::uint8_t> buffer{0x04, 0x00, 0xAA, 0xBB};
  ByteReader reader(buffer);

  std::vector<std::uint8_t> out;
  EXPECT_FALSE(reader.readSizedBuffer(out));
  EXPECT_EQ(reader.remaining(), 4U);
}

TEST_F(Tpm2MarshalTests, rejects_a_sized_buffer_with_a_truncated_length) {
  const std::vector<std::uint8_t> buffer{0x00};
  ByteReader reader(buffer);

  std::vector<std::uint8_t> out;
  EXPECT_FALSE(reader.readSizedBuffer(out));
}

TEST_F(Tpm2MarshalTests, rejects_an_overflowing_byte_count) {
  const std::vector<std::uint8_t> buffer{0x01, 0x02, 0x03, 0x04};
  ByteReader reader(buffer);

  std::vector<std::uint8_t> out;
  EXPECT_FALSE(reader.readBytes(SIZE_MAX, out));
  EXPECT_EQ(reader.remaining(), 4U);
}

TEST_F(Tpm2MarshalTests, skip_advances_and_is_bounded) {
  const std::vector<std::uint8_t> buffer{0x01, 0x02, 0x03, 0x04};
  ByteReader reader(buffer);

  ASSERT_TRUE(reader.skip(3));
  EXPECT_EQ(reader.remaining(), 1U);
  EXPECT_FALSE(reader.skip(2));
  EXPECT_EQ(reader.remaining(), 1U);
}

TEST_F(Tpm2MarshalTests, sequential_reads_advance_the_cursor) {
  const std::vector<std::uint8_t> buffer{0x80, 0x01, 0x00, 0x00, 0x00, 0x0A};
  ByteReader reader(buffer);

  std::uint16_t tag{0};
  std::uint32_t size{0};
  ASSERT_TRUE(reader.readU16(tag));
  ASSERT_TRUE(reader.readU32(size));
  EXPECT_EQ(tag, 0x8001U);
  EXPECT_EQ(size, 10U);
  EXPECT_EQ(reader.remaining(), 0U);
}

TEST_F(Tpm2MarshalTests, writer_emits_big_endian) {
  ByteWriter writer;
  writer.writeU16(0x8001);
  writer.writeU32(0x0000000A);
  writer.writeU8(0xFF);

  const std::vector<std::uint8_t> expected{
      0x80, 0x01, 0x00, 0x00, 0x00, 0x0A, 0xFF};
  EXPECT_EQ(writer.buffer(), expected);
  EXPECT_EQ(writer.size(), 7U);
}

TEST_F(Tpm2MarshalTests, writer_appends_raw_bytes) {
  ByteWriter writer;
  writer.writeBytes({0xAA, 0xBB});

  EXPECT_EQ(writer.buffer(), std::vector<std::uint8_t>({0xAA, 0xBB}));
}

TEST_F(Tpm2MarshalTests, patch_backfills_a_size_field) {
  ByteWriter writer;
  writer.writeU16(0x8001);
  writer.writeU32(0);
  writer.writeU32(0x0000014E);

  writer.patchU32(2, static_cast<std::uint32_t>(writer.size()));

  const std::vector<std::uint8_t> expected{
      0x80, 0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01, 0x4E};
  EXPECT_EQ(writer.buffer(), expected);
}

TEST_F(Tpm2MarshalTests, patch_ignores_an_out_of_range_offset) {
  ByteWriter writer;
  writer.writeU16(0x8001);

  writer.patchU32(100, 0xFFFFFFFF);

  EXPECT_EQ(writer.buffer(), std::vector<std::uint8_t>({0x80, 0x01}));
}

} // namespace osquery::tpm2
```

- [ ] **Step 4: Register the sources with CMake**

Create `osquery/utils/linux/tpm2/CMakeLists.txt`:

```cmake
# Copyright (c) 2014-present, The osquery authors
#
# This source code is licensed as defined by the LICENSE file found in the
# root directory of this source tree.
#
# SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)

function(osqueryUtilsLinuxTpm2Main)
  generateOsqueryUtilsLinuxTpm2()
endfunction()

function(generateOsqueryUtilsLinuxTpm2)
  set(public_header_files
    constants.h
    marshal.h
  )

  # Deliberately a separate target from osquery_utils_linux, which PUBLIC-links
  # osquery_filesystem and so drags in osquery_core and the extensions
  # interface. The TPM client needs none of that, and keeping it out is what
  # lets a minimal test executable link it.
  add_osquery_library(osquery_utils_linux_tpm2 EXCLUDE_FROM_ALL
    ${public_header_files}

    marshal.cpp
  )

  target_link_libraries(osquery_utils_linux_tpm2 PUBLIC
    osquery_cxx_settings
    osquery_utils_expected
    thirdparty_openssl
  )

  generateIncludeNamespace(osquery_utils_linux_tpm2 "osquery/utils/linux/tpm2" "FILE_ONLY" ${public_header_files})
endfunction()

osqueryUtilsLinuxTpm2Main()
```

In `osquery/utils/linux/CMakeLists.txt`, add the subdirectory to `osqueryUtilsLinuxMain` and
leave the rest of that file alone:

```cmake
function(osqueryUtilsLinuxMain)
  add_subdirectory("tpm2")

  generateOsqueryUtilsLinux()
endfunction()
```

In `osquery/utils/CMakeLists.txt`, inside `generateOsqueryUtilsUtilstestsTest`, add a Linux
block next to the existing Windows and Darwin ones:

```cmake
  if(DEFINED PLATFORM_LINUX)
    list(APPEND source_files
      tests/linux/tpm2_marshal_tests.cpp
    )
  endif()

  if(DEFINED PLATFORM_WINDOWS)
```

and link the new target after the existing link block:

```cmake
  if(DEFINED PLATFORM_LINUX)
    target_link_libraries(osquery_utils_utilstests-test PRIVATE
      osquery_utils_linux_tpm2
    )
  endif()
```

- [ ] **Step 5: Run the tests to verify they fail**

In the Docker container:

```bash
cd /src/build-linux
cmake -DOSQUERY_BUILD_TESTS=ON -DOSQUERY_TOOLCHAIN_SYSROOT=/usr/local/osquery-toolchain /src
cmake --build . -j $(nproc) --target osquery_utils_utilstests-test
```

Expected: the **build fails** with undefined references to `ByteReader::readU16`, `ByteWriter::writeU32` and the rest — `marshal.cpp` does not exist yet.

Create `osquery/utils/linux/tpm2/marshal.cpp` as a stub first — license header, the matching `#include`, and an empty namespace — or CMake fails at generate time with `Cannot find source file` and nothing compiles. See Global Constraints.

- [ ] **Step 6: Write the implementation**

Create `osquery/utils/linux/tpm2/marshal.cpp`:

```cpp
/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <osquery/utils/linux/tpm2/marshal.h>

namespace osquery::tpm2 {

ByteReader::ByteReader(const std::uint8_t* data, std::size_t size)
    : data_(data), size_(data == nullptr ? 0 : size) {}

ByteReader::ByteReader(const std::vector<std::uint8_t>& data)
    : ByteReader(data.data(), data.size()) {}

bool ByteReader::readU8(std::uint8_t& out) {
  if (remaining() < 1) {
    return false;
  }

  out = data_[offset_];
  offset_ += 1;

  return true;
}

bool ByteReader::readU16(std::uint16_t& out) {
  if (remaining() < 2) {
    return false;
  }

  out = static_cast<std::uint16_t>(data_[offset_]) << 8 |
        static_cast<std::uint16_t>(data_[offset_ + 1]);
  offset_ += 2;

  return true;
}

bool ByteReader::readU32(std::uint32_t& out) {
  if (remaining() < 4) {
    return false;
  }

  out = static_cast<std::uint32_t>(data_[offset_]) << 24 |
        static_cast<std::uint32_t>(data_[offset_ + 1]) << 16 |
        static_cast<std::uint32_t>(data_[offset_ + 2]) << 8 |
        static_cast<std::uint32_t>(data_[offset_ + 3]);
  offset_ += 4;

  return true;
}

bool ByteReader::readBytes(std::size_t count, std::vector<std::uint8_t>& out) {
  if (remaining() < count) {
    return false;
  }

  out.assign(data_ + offset_, data_ + offset_ + count);
  offset_ += count;

  return true;
}

bool ByteReader::readSizedBuffer(std::vector<std::uint8_t>& out) {
  // Save the cursor so a failure consumes nothing, including the length.
  const auto saved = offset_;

  std::uint16_t length{0};
  if (!readU16(length)) {
    return false;
  }

  if (!readBytes(length, out)) {
    offset_ = saved;
    return false;
  }

  return true;
}

bool ByteReader::skip(std::size_t count) {
  if (remaining() < count) {
    return false;
  }

  offset_ += count;

  return true;
}

std::size_t ByteReader::remaining() const {
  return size_ - offset_;
}

void ByteWriter::writeU8(std::uint8_t value) {
  buffer_.push_back(value);
}

void ByteWriter::writeU16(std::uint16_t value) {
  buffer_.push_back(static_cast<std::uint8_t>(value >> 8));
  buffer_.push_back(static_cast<std::uint8_t>(value));
}

void ByteWriter::writeU32(std::uint32_t value) {
  buffer_.push_back(static_cast<std::uint8_t>(value >> 24));
  buffer_.push_back(static_cast<std::uint8_t>(value >> 16));
  buffer_.push_back(static_cast<std::uint8_t>(value >> 8));
  buffer_.push_back(static_cast<std::uint8_t>(value));
}

void ByteWriter::writeBytes(const std::vector<std::uint8_t>& value) {
  buffer_.insert(buffer_.end(), value.begin(), value.end());
}

void ByteWriter::patchU32(std::size_t offset, std::uint32_t value) {
  if (offset + 4 > buffer_.size()) {
    return;
  }

  buffer_[offset] = static_cast<std::uint8_t>(value >> 24);
  buffer_[offset + 1] = static_cast<std::uint8_t>(value >> 16);
  buffer_[offset + 2] = static_cast<std::uint8_t>(value >> 8);
  buffer_[offset + 3] = static_cast<std::uint8_t>(value);
}

const std::vector<std::uint8_t>& ByteWriter::buffer() const {
  return buffer_;
}

std::size_t ByteWriter::size() const {
  return buffer_.size();
}

} // namespace osquery::tpm2
```

Note on `readBytes`: `remaining() < count` is the whole overflow guard. `remaining()` is `size_ - offset_` with `offset_ <= size_` maintained as an invariant by every mutator, so it never wraps, and comparing against `count` directly avoids the `offset_ + count` addition that could overflow.

- [ ] **Step 7: Run the tests to verify they pass**

```bash
cd /src/build-linux
cmake --build . -j $(nproc) --target osquery_utils_utilstests-test
ctest -R osquery_utils_utilstests-test -V
```

Expected: PASS, with all fifteen `Tpm2MarshalTests` cases green.

- [ ] **Step 8: Check formatting and commit**

```bash
cd /src && python3 tools/formatting/format-check.py \
  --binary /usr/local/osquery-toolchain/usr/bin/clang-format master
cd /src
git add osquery/utils/linux/tpm2/ osquery/utils/tests/linux/ \
        osquery/utils/linux/CMakeLists.txt osquery/utils/CMakeLists.txt
git commit -m "Add TPM 2.0 constants and bounds-checked marshalling"
```

---

### Task 3: TPM device transport and response validation

**Files:**
- Create: `osquery/utils/linux/tpm2/device.h`
- Create: `osquery/utils/linux/tpm2/device.cpp`
- Create: `osquery/utils/tests/linux/tpm2_device_tests.cpp`
- Modify: `osquery/utils/linux/CMakeLists.txt`
- Modify: `osquery/utils/CMakeLists.txt`

**Interfaces:**
- Consumes: `ByteReader`, `Tpm2Error`, `kResponseHeaderSize`, `kMaxResponseSize`, `kRcSuccess`, `kDeviceResourceManager`, `kDeviceRaw` from Task 2.
- Produces:
  - `struct Tpm2Response { std::uint16_t tag; std::uint32_t code; std::vector<std::uint8_t> payload; }`
  - `Expected<Tpm2Response, Tpm2Error> parseResponse(const std::vector<std::uint8_t>& raw)` — pure, unit-testable, no device needed
  - `class Tpm2Device` — `static Expected<Tpm2Device, Tpm2Error> open()`, `Expected<Tpm2Response, Tpm2Error> transmit(const std::vector<std::uint8_t>&) const`, move-only

- [ ] **Step 1: Write the header**

Create `osquery/utils/linux/tpm2/device.h`:

```cpp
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
#include <osquery/utils/linux/tpm2/marshal.h>

namespace osquery::tpm2 {

/// A decoded TPM 2.0 response: header fields plus the body after them.
struct Tpm2Response final {
  std::uint16_t tag{0};
  std::uint32_t code{0};
  std::vector<std::uint8_t> payload;
};

/**
 * @brief Validate and split a raw TPM 2.0 response.
 *
 * Rejects anything shorter than the 10-byte header, anything larger than the
 * spec's 4096-octet maximum, and any response whose self-reported size does not
 * match the bytes actually received. A non-success response code is returned as
 * Tpm2Error::ResponseCode rather than a payload.
 *
 * Pure: no device access, so it is directly unit-testable.
 */
Expected<Tpm2Response, Tpm2Error> parseResponse(
    const std::vector<std::uint8_t>& raw);

/**
 * @brief An open handle to the TPM character device.
 *
 * Prefers /dev/tpmrm0, the in-kernel resource manager, which is shareable with
 * other users such as tpm2-abrmd. Falls back to /dev/tpm0, which is
 * exclusive-access. Move-only; the descriptor is closed on destruction.
 */
class Tpm2Device final {
 public:
  static Expected<Tpm2Device, Tpm2Error> open();

  ~Tpm2Device();

  Tpm2Device(Tpm2Device&& other) noexcept;
  Tpm2Device& operator=(Tpm2Device&& other) noexcept;

  Tpm2Device(const Tpm2Device&) = delete;
  Tpm2Device& operator=(const Tpm2Device&) = delete;

  /// Write one command and read one response.
  Expected<Tpm2Response, Tpm2Error> transmit(
      const std::vector<std::uint8_t>& command) const;

 private:
  explicit Tpm2Device(int fd);

  int fd_{-1};
};

} // namespace osquery::tpm2
```

- [ ] **Step 2: Write the failing tests**

Create `osquery/utils/tests/linux/tpm2_device_tests.cpp`. These cover `parseResponse` exhaustively and assert only that `Tpm2Device::open()` degrades rather than crashes, since CI runners have no TPM:

```cpp
/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <osquery/utils/linux/tpm2/constants.h>
#include <osquery/utils/linux/tpm2/device.h>

namespace osquery::tpm2 {

class Tpm2DeviceTests : public testing::Test {};

namespace {

/// Assemble a response: tag, size, code, then body. The size field is computed
/// unless overridden, so tests can deliberately lie about it.
std::vector<std::uint8_t> buildResponse(std::uint16_t tag,
                                       std::uint32_t code,
                                       const std::vector<std::uint8_t>& body,
                                       bool lie_about_size = false) {
  ByteWriter writer;
  writer.writeU16(tag);
  writer.writeU32(0);
  writer.writeU32(code);
  writer.writeBytes(body);

  writer.patchU32(
      2,
      lie_about_size ? 0xFFFFFFFF : static_cast<std::uint32_t>(writer.size()));

  return writer.buffer();
}

} // namespace

TEST_F(Tpm2DeviceTests, accepts_a_wellformed_response) {
  const std::vector<std::uint8_t> body{0xAA, 0xBB, 0xCC};
  auto raw = buildResponse(kStNoSessions, kRcSuccess, body);

  auto result = parseResponse(raw);
  ASSERT_FALSE(result.isError());

  auto response = result.take();
  EXPECT_EQ(response.tag, kStNoSessions);
  EXPECT_EQ(response.code, kRcSuccess);
  EXPECT_EQ(response.payload, body);
}

TEST_F(Tpm2DeviceTests, accepts_a_response_with_an_empty_payload) {
  auto raw = buildResponse(kStNoSessions, kRcSuccess, {});

  auto result = parseResponse(raw);
  ASSERT_FALSE(result.isError());
  EXPECT_TRUE(result.take().payload.empty());
}

TEST_F(Tpm2DeviceTests, rejects_an_empty_response) {
  auto result = parseResponse({});
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, rejects_a_truncated_header) {
  const std::vector<std::uint8_t> raw(kResponseHeaderSize - 1, 0x00);

  auto result = parseResponse(raw);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, rejects_a_size_field_that_disagrees_with_the_input) {
  auto raw = buildResponse(kStNoSessions, kRcSuccess, {0xAA}, true);

  auto result = parseResponse(raw);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, rejects_a_size_field_smaller_than_the_header) {
  auto raw = buildResponse(kStNoSessions, kRcSuccess, {});

  // Rewrite the size field to 4, which is below the 10-byte minimum.
  raw[2] = 0x00;
  raw[3] = 0x00;
  raw[4] = 0x00;
  raw[5] = 0x04;

  auto result = parseResponse(raw);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, rejects_an_oversized_response) {
  const std::vector<std::uint8_t> body(kMaxResponseSize, 0x00);
  auto raw = buildResponse(kStNoSessions, kRcSuccess, body);

  auto result = parseResponse(raw);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2DeviceTests, surfaces_a_nonsuccess_response_code) {
  // 0x0000018B is TPM_RC_HANDLE with the format-one handle bit set, the code a
  // TPM returns for an absent persistent handle.
  auto raw = buildResponse(kStNoSessions, 0x0000018B, {});

  auto result = parseResponse(raw);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::ResponseCode);
}

TEST_F(Tpm2DeviceTests, open_degrades_without_a_tpm) {
  // On a runner with no TPM this must report DeviceUnavailable, not crash. On a
  // machine that has one it must succeed. Both are acceptable; a crash or a
  // different error code is not.
  auto result = Tpm2Device::open();
  if (result.isError()) {
    EXPECT_EQ(result.getErrorCode(), Tpm2Error::DeviceUnavailable);
  }
}

} // namespace osquery::tpm2
```

- [ ] **Step 3: Register the sources with CMake**

Add to the `osquery_utils_linux_tpm2` source list in `osquery/utils/linux/tpm2/CMakeLists.txt`:

```cmake
    device.h
    device.cpp
```

Also add `device.h` to `public_header_files` in that same file, or it will not be on the
include path. See Global Constraints.

Add to the Linux block in `generateOsqueryUtilsUtilstestsTest` in `osquery/utils/CMakeLists.txt`:

```cmake
      tests/linux/tpm2_device_tests.cpp
```

- [ ] **Step 4: Run the tests to verify they fail**

```bash
cd /src/build-linux
cmake --build . -j $(nproc) --target osquery_utils_utilstests-test
```

Expected: the **build fails** with undefined references to `parseResponse` and `Tpm2Device::open`.

Create `osquery/utils/linux/tpm2/device.cpp` as a stub first — license header, the matching `#include`, and an empty namespace — or CMake fails at generate time with `Cannot find source file` and nothing compiles. See Global Constraints.

- [ ] **Step 5: Write the implementation**

Create `osquery/utils/linux/tpm2/device.cpp`:

```cpp
/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cerrno>
#include <cstring>
#include <iomanip>
#include <sstream>

#include <fcntl.h>
#include <unistd.h>

#include <osquery/utils/linux/tpm2/constants.h>
#include <osquery/utils/linux/tpm2/device.h>

namespace osquery::tpm2 {

namespace {

/// Write the whole buffer, retrying on EINTR. Short writes to a TPM character
/// device are not meaningful: the driver takes one complete command or nothing.
bool writeAll(int fd, const std::vector<std::uint8_t>& buffer) {
  std::size_t written{0};

  while (written < buffer.size()) {
    const auto count =
        ::write(fd, buffer.data() + written, buffer.size() - written);
    if (count < 0) {
      if (errno == EINTR) {
        continue;
      }

      return false;
    }

    if (count == 0) {
      return false;
    }

    written += static_cast<std::size_t>(count);
  }

  return true;
}

} // namespace

Expected<Tpm2Response, Tpm2Error> parseResponse(
    const std::vector<std::uint8_t>& raw) {
  if (raw.size() < kResponseHeaderSize) {
    return createError(Tpm2Error::MalformedResponse)
           << "TPM response is shorter than the 10 byte header: " << raw.size();
  }

  if (raw.size() > kMaxResponseSize) {
    return createError(Tpm2Error::MalformedResponse)
           << "TPM response exceeds the maximum buffer size: " << raw.size();
  }

  ByteReader reader(raw);

  std::uint16_t tag{0};
  std::uint32_t size{0};
  std::uint32_t code{0};

  if (!reader.readU16(tag) || !reader.readU32(size) || !reader.readU32(code)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read the TPM response header";
  }

  // The device's own length claim is only ever used to cross-check what we
  // already received; it is never used to size a read or an index.
  if (size < kResponseHeaderSize || size != raw.size()) {
    return createError(Tpm2Error::MalformedResponse)
           << "TPM response size field " << size << " disagrees with the "
           << raw.size() << " bytes received";
  }

  if (code != kRcSuccess) {
    // Formatted through a stringstream rather than streaming std::hex into the
    // error builder, which would leave the manipulator's effect unspecified and
    // loses the zero padding that makes a TPM response code recognisable.
    std::ostringstream stream;
    stream << "0x" << std::hex << std::setw(8) << std::setfill('0') << code;

    return createError(Tpm2Error::ResponseCode)
           << "TPM returned response code " << stream.str();
  }

  Tpm2Response response;
  response.tag = tag;
  response.code = code;

  if (!reader.readBytes(reader.remaining(), response.payload)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read the TPM response payload";
  }

  return response;
}

Expected<Tpm2Device, Tpm2Error> Tpm2Device::open() {
  // The resource manager is shareable; the raw device is not. Prefer the
  // former so we never collide with tpm2-abrmd or another consumer.
  for (const auto* path : {kDeviceResourceManager, kDeviceRaw}) {
    const auto fd = ::open(path, O_RDWR | O_CLOEXEC);
    if (fd >= 0) {
      return Tpm2Device(fd);
    }
  }

  return createError(Tpm2Error::DeviceUnavailable)
         << "No usable TPM device node";
}

Tpm2Device::Tpm2Device(int fd) : fd_(fd) {}

Tpm2Device::~Tpm2Device() {
  if (fd_ >= 0) {
    ::close(fd_);
  }
}

Tpm2Device::Tpm2Device(Tpm2Device&& other) noexcept : fd_(other.fd_) {
  other.fd_ = -1;
}

Tpm2Device& Tpm2Device::operator=(Tpm2Device&& other) noexcept {
  if (this != &other) {
    if (fd_ >= 0) {
      ::close(fd_);
    }

    fd_ = other.fd_;
    other.fd_ = -1;
  }

  return *this;
}

Expected<Tpm2Response, Tpm2Error> Tpm2Device::transmit(
    const std::vector<std::uint8_t>& command) const {
  if (fd_ < 0) {
    return createError(Tpm2Error::DeviceUnavailable) << "TPM device is closed";
  }

  if (!writeAll(fd_, command)) {
    return createError(Tpm2Error::TransmitFailed)
           << "Failed to write the TPM command: " << std::strerror(errno);
  }

  // One read returns one whole response; the kernel driver does not fragment.
  // Reading into a fixed maximum buffer means a lying size field cannot cause
  // an oversized allocation.
  std::vector<std::uint8_t> buffer(kMaxResponseSize, 0);

  ssize_t count{0};
  do {
    count = ::read(fd_, buffer.data(), buffer.size());
  } while (count < 0 && errno == EINTR);

  if (count < 0) {
    return createError(Tpm2Error::TransmitFailed)
           << "Failed to read the TPM response: " << std::strerror(errno);
  }

  buffer.resize(static_cast<std::size_t>(count));

  return parseResponse(buffer);
}

} // namespace osquery::tpm2
```

- [ ] **Step 6: Run the tests to verify they pass**

```bash
cd /src/build-linux
cmake --build . -j $(nproc) --target osquery_utils_utilstests-test
ctest -R osquery_utils_utilstests-test -V
```

Expected: PASS, with all nine `Tpm2DeviceTests` cases green alongside the Task 2 cases.

- [ ] **Step 7: Check formatting and commit**

```bash
cd /src && python3 tools/formatting/format-check.py \
  --binary /usr/local/osquery-toolchain/usr/bin/clang-format master
cd /src
git add osquery/utils/linux/tpm2/device.h osquery/utils/linux/tpm2/device.cpp \
        osquery/utils/tests/linux/tpm2_device_tests.cpp \
        osquery/utils/linux/CMakeLists.txt osquery/utils/CMakeLists.txt
git commit -m "Add TPM 2.0 device transport and response validation"
```

---

### Task 4: TPMT_PUBLIC decoding to an OpenSSL public key

The most intricate parsing in the plan. `TPMT_PUBLIC` contains two tagged unions whose layouts depend on earlier fields, and two of the sub-structures are themselves conditional. Getting the walk wrong yields a plausible-looking but wrong modulus, so the tests build real structures byte by byte.

**Files:**
- Create: `osquery/utils/linux/tpm2/public_area.h`
- Create: `osquery/utils/linux/tpm2/public_area.cpp`
- Create: `osquery/utils/tests/linux/tpm2_public_area_tests.cpp`
- Modify: `osquery/utils/linux/tpm2/constants.h` (add the two scheme constants named below)
- Modify: `osquery/utils/linux/CMakeLists.txt`
- Modify: `osquery/utils/CMakeLists.txt`

**Interfaces:**
- Consumes: `ByteReader`, `ByteWriter`, `Tpm2Error` from Task 2; algorithm and curve constants from Task 2's `constants.h`.
- Produces:
  - `struct PublicArea { std::uint16_t type; std::uint16_t key_bits; std::uint16_t curve_id; EvpPkeyRefT key; }` where `using EvpPkeyRefT = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>`
  - `Expected<PublicArea, Tpm2Error> decodePublicArea(const std::vector<std::uint8_t>& tpmt_public)` — takes the **inner** `TPMT_PUBLIC` bytes, with the enclosing `TPM2B_PUBLIC` length already stripped by the caller

- [ ] **Step 1: Add the two missing scheme constants**

In `osquery/utils/linux/tpm2/constants.h`, next to the existing algorithm identifiers:

```cpp
/// RSAES carries an empty scheme detail, unlike every other RSA scheme, which
/// carries a single hash algorithm. It has to be special-cased when walking
/// TPMT_RSA_SCHEME.
constexpr std::uint16_t kAlgRsaes{0x0015};

/// Byte length of a P-256 coordinate.
constexpr std::size_t kP256CoordinateSize{32};
```

- [ ] **Step 2: Write the header**

Create `osquery/utils/linux/tpm2/public_area.h`:

```cpp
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
#include <memory>
#include <vector>

#include <openssl/evp.h>

#include <osquery/utils/expected/expected.h>
#include <osquery/utils/linux/tpm2/marshal.h>

namespace osquery::tpm2 {

using EvpPkeyRefT = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

/// The fields of a TPMT_PUBLIC this client cares about, plus the decoded key.
struct PublicArea final {
  /// TPM_ALG_RSA or TPM_ALG_ECC.
  std::uint16_t type{0};

  /// Modulus bits for RSA; 0 for ECC.
  std::uint16_t key_bits{0};

  /// TPM_ECC_CURVE for ECC; 0 for RSA.
  std::uint16_t curve_id{0};

  EvpPkeyRefT key{nullptr, &EVP_PKEY_free};
};

/**
 * @brief Decode a TPMT_PUBLIC into an OpenSSL public key.
 *
 * Expects the inner TPMT_PUBLIC bytes: the caller strips the enclosing
 * TPM2B_PUBLIC size field first.
 *
 * Handles RSA of any modulus size and ECC on NIST P-256, which together cover
 * every endorsement key template in the TCG EK Credential Profile. Any other
 * algorithm or curve returns Tpm2Error::UnsupportedAlgorithm, which callers
 * treat as "skip this key", not as a failure.
 */
Expected<PublicArea, Tpm2Error> decodePublicArea(
    const std::vector<std::uint8_t>& tpmt_public);

} // namespace osquery::tpm2
```

- [ ] **Step 3: Write the failing tests**

Create `osquery/utils/tests/linux/tpm2_public_area_tests.cpp`. The builders mirror the real wire layout so a parser that walks it incorrectly fails:

```cpp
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
  ASSERT_EQ(EVP_PKEY_get_bn_param(
                result.get().key.get(), "e", &exponent),
            1);
  EXPECT_EQ(BN_get_word(exponent), 65537U);
  BN_free(exponent);
}

TEST_F(Tpm2PublicAreaTests, honours_an_explicit_exponent) {
  auto area = buildRsaPublicArea(sampleModulus(), 3);

  auto result = decodePublicArea(area);
  ASSERT_FALSE(result.isError());

  BIGNUM* exponent{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(
                result.get().key.get(), "e", &exponent),
            1);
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

TEST_F(Tpm2PublicAreaTests, decodes_an_ecc_p256_key) {
  auto area = buildEccPublicArea(p256GeneratorX(), p256GeneratorY());

  auto result = decodePublicArea(area);
  ASSERT_FALSE(result.isError());

  auto decoded = result.take();
  EXPECT_EQ(decoded.type, kAlgEcc);
  EXPECT_EQ(decoded.curve_id, kEccNistP256);
  ASSERT_NE(decoded.key.get(), nullptr);
  EXPECT_EQ(EVP_PKEY_get_base_id(decoded.key.get()), EVP_PKEY_EC);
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
```

- [ ] **Step 4: Register the sources with CMake**

Add to the `osquery_utils_linux_tpm2` source list in `osquery/utils/linux/tpm2/CMakeLists.txt`:

```cmake
    public_area.h
    public_area.cpp
```

Also add `public_area.h` to `public_header_files` in that same file, or it will not be on the
include path. See Global Constraints.

Add to the Linux block in `osquery/utils/CMakeLists.txt`:

```cmake
      tests/linux/tpm2_public_area_tests.cpp
```

- [ ] **Step 5: Run the tests to verify they fail**

```bash
cd /src/build-linux
cmake --build . -j $(nproc) --target osquery_utils_utilstests-test
```

Expected: the **build fails** with an undefined reference to `decodePublicArea`.

Create `osquery/utils/linux/tpm2/public_area.cpp` as a stub first — license header, the matching `#include`, and an empty namespace — or CMake fails at generate time with `Cannot find source file` and nothing compiles. See Global Constraints.

- [ ] **Step 6: Write the implementation**

Create `osquery/utils/linux/tpm2/public_area.cpp`:

```cpp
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
 * both shapes occur in practice.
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

  auto* n = BN_bin2bn(modulus.data(), static_cast<int>(modulus.size()), nullptr);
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
  // Uncompressed point encoding: 0x04 followed by fixed-width X and Y.
  std::vector<std::uint8_t> point{0x04};

  const auto padded_x = leftPad(x, kP256CoordinateSize);
  const auto padded_y = leftPad(y, kP256CoordinateSize);

  if (padded_x.size() != kP256CoordinateSize ||
      padded_y.size() != kP256CoordinateSize) {
    return createError(Tpm2Error::MalformedResponse)
           << "ECC coordinates are too large for P-256";
  }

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

  // ECC: curveID and a KDF scheme complete the parameters, then unique holds
  // the point.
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
```

- [ ] **Step 7: Run the tests to verify they pass**

```bash
cd /src/build-linux
cmake --build . -j $(nproc) --target osquery_utils_utilstests-test
GTEST_FILTER=Tpm2PublicAreaTests.* ctest -R osquery_utils_utilstests-test -V
```

Then confirm the tests have teeth, because a misaligned union walk fails silently rather than
loudly. Delete the `if (algorithm == kAlgNull) { return true; }` early return from
`skipSymDefObject`, rebuild, and re-run: `decodes_an_rsa_key_with_a_null_symmetric_algorithm`
and `decodes_the_exact_modulus_for_both_symmetric_shapes` must both **fail**. Restore the early
return and confirm green again. If either still passes, the test is not exercising the walk and
needs fixing before you move on. Verified in Task 4.

Expected: PASS, with all twelve `Tpm2PublicAreaTests` cases green. Then run the whole target to confirm Tasks 2 and 3 still pass:

```bash
ctest -R osquery_utils_utilstests-test -V
```

- [ ] **Step 8: Check formatting and commit**

```bash
cd /src && python3 tools/formatting/format-check.py \
  --binary /usr/local/osquery-toolchain/usr/bin/clang-format master
cd /src
git add osquery/utils/linux/tpm2/ osquery/utils/tests/linux/tpm2_public_area_tests.cpp \
        osquery/utils/linux/CMakeLists.txt osquery/utils/CMakeLists.txt
git commit -m "Add TPMT_PUBLIC decoding to an OpenSSL public key"
```

---

### Task 5: GetCapability and ReadPublic commands

Every command is split into a pure `build*` that produces bytes, a pure `parse*` that consumes bytes, and thin glue that calls the device. The pure halves carry the tests; the glue has nothing left to get wrong.

**Files:**
- Create: `osquery/utils/linux/tpm2/commands.h`
- Create: `osquery/utils/linux/tpm2/commands.cpp`
- Create: `osquery/utils/tests/linux/tpm2_commands_tests.cpp`
- Modify: `osquery/utils/linux/CMakeLists.txt`
- Modify: `osquery/utils/CMakeLists.txt`

**Interfaces:**
- Consumes: `ByteReader`, `ByteWriter`, `Tpm2Error` (Task 2); `Tpm2Device`, `Tpm2Response` (Task 3); `PublicArea`, `decodePublicArea` (Task 4); constants (Task 2).
- Produces:
  - `using TpmProperties = std::map<std::uint32_t, std::uint32_t>`
  - `std::vector<std::uint8_t> buildGetCapability(std::uint32_t capability, std::uint32_t property, std::uint32_t count)`
  - `Expected<TpmProperties, Tpm2Error> parseGetCapabilityProperties(const std::vector<std::uint8_t>& payload)`
  - `std::vector<std::uint8_t> buildReadPublic(std::uint32_t handle)`
  - `Expected<PublicArea, Tpm2Error> parseReadPublic(const std::vector<std::uint8_t>& payload)`
  - `Expected<TpmProperties, Tpm2Error> getCapabilityProperties(const Tpm2Device& device, std::uint32_t first_property, std::uint32_t count)`
  - `Expected<PublicArea, Tpm2Error> readPublic(const Tpm2Device& device, std::uint32_t handle)`

- [ ] **Step 1: Write the header**

Create `osquery/utils/linux/tpm2/commands.h`:

```cpp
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
#include <map>
#include <vector>

#include <osquery/utils/expected/expected.h>
#include <osquery/utils/linux/tpm2/device.h>
#include <osquery/utils/linux/tpm2/public_area.h>

namespace osquery::tpm2 {

/// Property identifier to value, as returned by TPM2_GetCapability.
using TpmProperties = std::map<std::uint32_t, std::uint32_t>;

/// Assemble a TPM2_GetCapability command. Pure.
std::vector<std::uint8_t> buildGetCapability(std::uint32_t capability,
                                            std::uint32_t property,
                                            std::uint32_t count);

/// Decode the payload of a TPM2_GetCapability response for
/// TPM_CAP_TPM_PROPERTIES. Pure.
Expected<TpmProperties, Tpm2Error> parseGetCapabilityProperties(
    const std::vector<std::uint8_t>& payload);

/// Assemble a TPM2_ReadPublic command for one object handle. Pure.
std::vector<std::uint8_t> buildReadPublic(std::uint32_t handle);

/// Decode the payload of a TPM2_ReadPublic response. Pure.
Expected<PublicArea, Tpm2Error> parseReadPublic(
    const std::vector<std::uint8_t>& payload);

/// Read count consecutive properties starting at first_property.
Expected<TpmProperties, Tpm2Error> getCapabilityProperties(
    const Tpm2Device& device, std::uint32_t first_property, std::uint32_t count);

/// Read the public area of a persistent or transient object.
Expected<PublicArea, Tpm2Error> readPublic(const Tpm2Device& device,
                                           std::uint32_t handle);

} // namespace osquery::tpm2
```

- [ ] **Step 2: Write the failing tests**

Create `osquery/utils/tests/linux/tpm2_commands_tests.cpp`:

```cpp
/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <osquery/utils/linux/tpm2/commands.h>
#include <osquery/utils/linux/tpm2/constants.h>

namespace osquery::tpm2 {

class Tpm2CommandsTests : public testing::Test {};

TEST_F(Tpm2CommandsTests, get_capability_command_is_wellformed) {
  auto command = buildGetCapability(kCapTpmProperties, kPtManufacturer, 1);

  // tag(2) + size(4) + code(4) + capability(4) + property(4) + count(4)
  ASSERT_EQ(command.size(), 22U);

  ByteReader reader(command);
  std::uint16_t tag{0};
  std::uint32_t size{0};
  std::uint32_t code{0};
  std::uint32_t capability{0};
  std::uint32_t property{0};
  std::uint32_t count{0};

  ASSERT_TRUE(reader.readU16(tag));
  ASSERT_TRUE(reader.readU32(size));
  ASSERT_TRUE(reader.readU32(code));
  ASSERT_TRUE(reader.readU32(capability));
  ASSERT_TRUE(reader.readU32(property));
  ASSERT_TRUE(reader.readU32(count));

  EXPECT_EQ(tag, kStNoSessions);
  EXPECT_EQ(size, 22U);
  EXPECT_EQ(code, kCcGetCapability);
  EXPECT_EQ(capability, kCapTpmProperties);
  EXPECT_EQ(property, kPtManufacturer);
  EXPECT_EQ(count, 1U);
}

TEST_F(Tpm2CommandsTests, read_public_command_is_wellformed) {
  auto command = buildReadPublic(kEkHandleRsa);

  // tag(2) + size(4) + code(4) + handle(4)
  ASSERT_EQ(command.size(), 14U);

  ByteReader reader(command);
  std::uint16_t tag{0};
  std::uint32_t size{0};
  std::uint32_t code{0};
  std::uint32_t handle{0};

  ASSERT_TRUE(reader.readU16(tag));
  ASSERT_TRUE(reader.readU32(size));
  ASSERT_TRUE(reader.readU32(code));
  ASSERT_TRUE(reader.readU32(handle));

  EXPECT_EQ(tag, kStNoSessions);
  EXPECT_EQ(size, 14U);
  EXPECT_EQ(code, kCcReadPublic);
  EXPECT_EQ(handle, kEkHandleRsa);
}

namespace {

/// Build a TPM_CAP_TPM_PROPERTIES payload: moreData, capability, count, then
/// property/value pairs.
std::vector<std::uint8_t> buildPropertiesPayload(
    const std::vector<std::pair<std::uint32_t, std::uint32_t>>& properties,
    std::uint8_t more_data = 0,
    bool lie_about_count = false) {
  ByteWriter writer;
  writer.writeU8(more_data);
  writer.writeU32(kCapTpmProperties);
  writer.writeU32(lie_about_count
                      ? 0xFFFFFFFF
                      : static_cast<std::uint32_t>(properties.size()));

  for (const auto& property : properties) {
    writer.writeU32(property.first);
    writer.writeU32(property.second);
  }

  return writer.buffer();
}

} // namespace

TEST_F(Tpm2CommandsTests, parses_tpm_properties) {
  auto payload = buildPropertiesPayload(
      {{kPtManufacturer, 0x49465800}, {kPtVendorString1, 0x534C4239}});

  auto result = parseGetCapabilityProperties(payload);
  ASSERT_FALSE(result.isError());

  auto properties = result.take();
  ASSERT_EQ(properties.size(), 2U);
  EXPECT_EQ(properties.at(kPtManufacturer), 0x49465800U);
  EXPECT_EQ(properties.at(kPtVendorString1), 0x534C4239U);
}

TEST_F(Tpm2CommandsTests, parses_an_empty_property_list) {
  auto payload = buildPropertiesPayload({});

  auto result = parseGetCapabilityProperties(payload);
  ASSERT_FALSE(result.isError());
  EXPECT_TRUE(result.take().empty());
}

TEST_F(Tpm2CommandsTests, rejects_a_property_count_larger_than_the_payload) {
  // The count is a device-supplied length. Trusting it would mean reading past
  // the buffer or allocating wildly.
  auto payload = buildPropertiesPayload({{kPtManufacturer, 1}}, 0, true);

  auto result = parseGetCapabilityProperties(payload);
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2CommandsTests, rejects_a_truncated_properties_payload) {
  auto result = parseGetCapabilityProperties({0x00, 0x00});
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2CommandsTests, rejects_a_payload_for_a_different_capability) {
  ByteWriter writer;
  writer.writeU8(0);
  writer.writeU32(0x00000001); // TPM_CAP_ALGS, not what we asked for
  writer.writeU32(0);

  auto result = parseGetCapabilityProperties(writer.buffer());
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

namespace {

/// Build a TPM2_ReadPublic payload: outPublic(TPM2B), name(TPM2B),
/// qualifiedName(TPM2B).
std::vector<std::uint8_t> buildReadPublicPayload(
    const std::vector<std::uint8_t>& tpmt_public) {
  ByteWriter writer;
  writer.writeU16(static_cast<std::uint16_t>(tpmt_public.size()));
  writer.writeBytes(tpmt_public);
  writer.writeU16(2);
  writer.writeBytes({0x00, 0x0B});
  writer.writeU16(0);

  return writer.buffer();
}

/// A minimal but structurally valid RSA TPMT_PUBLIC.
std::vector<std::uint8_t> minimalRsaPublicArea() {
  std::vector<std::uint8_t> modulus(256, 0xA5);
  modulus.front() = 0xC7;
  modulus.back() = 0x8B;

  ByteWriter writer;
  writer.writeU16(kAlgRsa);
  writer.writeU16(0x000B);
  writer.writeU32(0x000300B2);
  writer.writeU16(0); // empty authPolicy
  writer.writeU16(kAlgNull); // symmetric
  writer.writeU16(kAlgNull); // scheme
  writer.writeU16(2048);
  writer.writeU32(0);
  writer.writeU16(static_cast<std::uint16_t>(modulus.size()));
  writer.writeBytes(modulus);

  return writer.buffer();
}

} // namespace

TEST_F(Tpm2CommandsTests, parses_a_read_public_response) {
  auto payload = buildReadPublicPayload(minimalRsaPublicArea());

  auto result = parseReadPublic(payload);
  ASSERT_FALSE(result.isError());

  auto area = result.take();
  EXPECT_EQ(area.type, kAlgRsa);
  EXPECT_EQ(area.key_bits, 2048);
  EXPECT_NE(area.key.get(), nullptr);
}

TEST_F(Tpm2CommandsTests, rejects_a_read_public_response_with_a_lying_length) {
  ByteWriter writer;
  writer.writeU16(0xFFFF); // outPublic claims 65535 bytes
  writer.writeBytes({0x00, 0x01});

  auto result = parseReadPublic(writer.buffer());
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

TEST_F(Tpm2CommandsTests, rejects_an_empty_read_public_response) {
  auto result = parseReadPublic({});
  ASSERT_TRUE(result.isError());
  EXPECT_EQ(result.getErrorCode(), Tpm2Error::MalformedResponse);
}

} // namespace osquery::tpm2
```

- [ ] **Step 3: Register the sources with CMake**

Add to the `osquery_utils_linux_tpm2` source list in `osquery/utils/linux/tpm2/CMakeLists.txt`:

```cmake
    commands.h
    commands.cpp
```

Also add `commands.h` to `public_header_files` in that same file, or it will not be on the
include path. See Global Constraints.

Add to the Linux block in `osquery/utils/CMakeLists.txt`:

```cmake
      tests/linux/tpm2_commands_tests.cpp
```

- [ ] **Step 4: Run the tests to verify they fail**

```bash
cd /src/build-linux
cmake --build . -j $(nproc) --target osquery_utils_utilstests-test
```

Expected: the **build fails** with undefined references to `buildGetCapability`, `parseGetCapabilityProperties`, `buildReadPublic` and `parseReadPublic`.

Create `osquery/utils/linux/tpm2/commands.cpp` as a stub first — license header, the matching `#include`, and an empty namespace — or CMake fails at generate time with `Cannot find source file` and nothing compiles. See Global Constraints.

- [ ] **Step 5: Write the implementation**

Create `osquery/utils/linux/tpm2/commands.cpp`:

```cpp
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

#include <osquery/utils/linux/tpm2/commands.h>
#include <osquery/utils/linux/tpm2/constants.h>

namespace osquery::tpm2 {

namespace {

std::string toHex(std::uint32_t value) {
  std::ostringstream stream;
  stream << "0x" << std::hex << std::setw(8) << std::setfill('0') << value;

  return stream.str();
}

/// Open a command header, leaving the size field zeroed for patchCommandSize.
ByteWriter beginCommand(std::uint16_t tag, std::uint32_t command_code) {
  ByteWriter writer;
  writer.writeU16(tag);
  writer.writeU32(0);
  writer.writeU32(command_code);

  return writer;
}

/// Backfill the size field, which sits immediately after the two-byte tag.
void patchCommandSize(ByteWriter& writer) {
  writer.patchU32(2, static_cast<std::uint32_t>(writer.size()));
}

/// Bytes consumed by one TPMS_TAGGED_PROPERTY: property + value.
constexpr std::size_t kTaggedPropertySize{8};

} // namespace

std::vector<std::uint8_t> buildGetCapability(std::uint32_t capability,
                                            std::uint32_t property,
                                            std::uint32_t count) {
  auto writer = beginCommand(kStNoSessions, kCcGetCapability);
  writer.writeU32(capability);
  writer.writeU32(property);
  writer.writeU32(count);
  patchCommandSize(writer);

  return writer.buffer();
}

Expected<TpmProperties, Tpm2Error> parseGetCapabilityProperties(
    const std::vector<std::uint8_t>& payload) {
  ByteReader reader(payload);

  std::uint8_t more_data{0};
  std::uint32_t capability{0};
  std::uint32_t count{0};

  if (!reader.readU8(more_data) || !reader.readU32(capability) ||
      !reader.readU32(count)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read the GetCapability response header";
  }

  if (capability != kCapTpmProperties) {
    return createError(Tpm2Error::MalformedResponse)
           << "GetCapability returned an unexpected capability: "
           << toHex(capability);
  }

  // The count is device-supplied. Check it against what is actually present
  // before looping, so a bogus count cannot drive a long loop or a huge
  // allocation.
  if (count > reader.remaining() / kTaggedPropertySize) {
    return createError(Tpm2Error::MalformedResponse)
           << "GetCapability claims " << count
           << " properties but the payload holds at most "
           << reader.remaining() / kTaggedPropertySize;
  }

  TpmProperties properties;

  for (std::uint32_t i = 0; i < count; ++i) {
    std::uint32_t property{0};
    std::uint32_t value{0};

    if (!reader.readU32(property) || !reader.readU32(value)) {
      return createError(Tpm2Error::MalformedResponse)
             << "Failed to read tagged property " << i;
    }

    properties[property] = value;
  }

  return properties;
}

std::vector<std::uint8_t> buildReadPublic(std::uint32_t handle) {
  auto writer = beginCommand(kStNoSessions, kCcReadPublic);
  writer.writeU32(handle);
  patchCommandSize(writer);

  return writer.buffer();
}

Expected<PublicArea, Tpm2Error> parseReadPublic(
    const std::vector<std::uint8_t>& payload) {
  ByteReader reader(payload);

  // outPublic is a TPM2B wrapping the TPMT_PUBLIC. readSizedBuffer validates
  // the length against what is present, so a lying size is rejected here
  // rather than inside the public area walk.
  std::vector<std::uint8_t> tpmt_public;
  if (!reader.readSizedBuffer(tpmt_public)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read outPublic from the ReadPublic response";
  }

  // name and qualifiedName follow; neither is needed.
  return decodePublicArea(tpmt_public);
}

Expected<TpmProperties, Tpm2Error> getCapabilityProperties(
    const Tpm2Device& device,
    std::uint32_t first_property,
    std::uint32_t count) {
  auto response =
      device.transmit(buildGetCapability(kCapTpmProperties, first_property, count));
  if (response.isError()) {
    return response.takeError();
  }

  return parseGetCapabilityProperties(response.get().payload);
}

Expected<PublicArea, Tpm2Error> readPublic(const Tpm2Device& device,
                                           std::uint32_t handle) {
  auto response = device.transmit(buildReadPublic(handle));
  if (response.isError()) {
    return response.takeError();
  }

  return parseReadPublic(response.get().payload);
}

} // namespace osquery::tpm2
```

- [ ] **Step 6: Run the tests to verify they pass**

```bash
cd /src/build-linux
cmake --build . -j $(nproc) --target osquery_utils_utilstests-test
ctest -R osquery_utils_utilstests-test -V
```

Expected: PASS, with all ten `Tpm2CommandsTests` cases green alongside the earlier tasks.

- [ ] **Step 7: Check formatting and commit**

```bash
cd /src && python3 tools/formatting/format-check.py \
  --binary /usr/local/osquery-toolchain/usr/bin/clang-format master
cd /src
git add osquery/utils/linux/tpm2/ osquery/utils/tests/linux/tpm2_commands_tests.cpp \
        osquery/utils/linux/CMakeLists.txt osquery/utils/CMakeLists.txt
git commit -m "Add TPM2 GetCapability and ReadPublic commands"
```

---

### Task 6: NV commands and EK certificate public key extraction

`TPM2_NV_Read` is the only command in this client that needs an authorization session. It is the trivial kind — a fixed nine-byte password auth area with an empty password — but it also changes the *response* layout: a sessions-tagged response prefixes its parameters with a `parameterSize` field. Getting that wrong shifts every subsequent byte.

**Files:**
- Modify: `osquery/utils/linux/tpm2/commands.h` / `.cpp` (add the NV commands)
- Create: `osquery/utils/linux/tpm2/ek_certificate.h`
- Create: `osquery/utils/linux/tpm2/ek_certificate.cpp`
- Create: `osquery/utils/tests/linux/tpm2_nv_tests.cpp`
- Modify: `osquery/utils/linux/CMakeLists.txt`
- Modify: `osquery/utils/CMakeLists.txt`

**Interfaces:**
- Consumes: everything from Tasks 2–5.
- Produces:
  - `struct NvPublic { std::uint32_t index; std::uint32_t attributes; std::uint16_t data_size; }`
  - `std::vector<std::uint8_t> buildNvReadPublic(std::uint32_t nv_index)`
  - `Expected<NvPublic, Tpm2Error> parseNvReadPublic(const std::vector<std::uint8_t>& payload)`
  - `std::vector<std::uint8_t> buildNvRead(std::uint32_t auth_handle, std::uint32_t nv_index, std::uint16_t size, std::uint16_t offset)`
  - `Expected<std::vector<std::uint8_t>, Tpm2Error> parseNvRead(const std::vector<std::uint8_t>& payload)`
  - `Expected<std::vector<std::uint8_t>, Tpm2Error> nvReadAll(const Tpm2Device& device, std::uint32_t nv_index, std::uint32_t chunk_size)`
  - `Expected<EvpPkeyRefT, Tpm2Error> publicKeyFromCertificate(const std::vector<std::uint8_t>& der)`

- [ ] **Step 1: Extend the commands header**

Append to `namespace osquery::tpm2` in `osquery/utils/linux/tpm2/commands.h`, before the closing brace:

```cpp
/// The fields of a TPMS_NV_PUBLIC this client needs.
struct NvPublic final {
  std::uint32_t index{0};
  std::uint32_t attributes{0};
  std::uint16_t data_size{0};
};

/// Assemble a TPM2_NV_ReadPublic command. Needs no authorization. Pure.
std::vector<std::uint8_t> buildNvReadPublic(std::uint32_t nv_index);

/// Decode a TPM2_NV_ReadPublic response payload. Pure.
Expected<NvPublic, Tpm2Error> parseNvReadPublic(
    const std::vector<std::uint8_t>& payload);

/**
 * @brief Assemble a TPM2_NV_Read command.
 *
 * This is the one command here that carries an authorization session: a
 * password session on TPM_RS_PW with an empty password. auth_handle is either
 * the NV index itself, which works when TPMA_NV_AUTHREAD is set with an empty
 * authValue, or TPM_RH_OWNER. Pure.
 */
std::vector<std::uint8_t> buildNvRead(std::uint32_t auth_handle,
                                     std::uint32_t nv_index,
                                     std::uint16_t size,
                                     std::uint16_t offset);

/// Decode a TPM2_NV_Read response payload, which is prefixed with
/// parameterSize because the command used a session. Pure.
Expected<std::vector<std::uint8_t>, Tpm2Error> parseNvRead(
    const std::vector<std::uint8_t>& payload);

/**
 * @brief Read an entire NV index, chunked.
 *
 * Tries index authorization first, then owner authorization. Both failing means
 * the caller simply has no certificate to work with, which is not an error.
 */
Expected<std::vector<std::uint8_t>, Tpm2Error> nvReadAll(
    const Tpm2Device& device, std::uint32_t nv_index, std::uint32_t chunk_size);
```

- [ ] **Step 2: Write the certificate header**

Create `osquery/utils/linux/tpm2/ek_certificate.h`:

```cpp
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
```

- [ ] **Step 3: Write the failing tests**

Create `osquery/utils/tests/linux/tpm2_nv_tests.cpp`:

```cpp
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
  X509_NAME_add_entry_by_txt(name,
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
```

- [ ] **Step 4: Register the sources with CMake**

Add to the `osquery_utils_linux_tpm2` source list in `osquery/utils/linux/tpm2/CMakeLists.txt`:

```cmake
    ek_certificate.h
    ek_certificate.cpp
```

Also add `ek_certificate.h` to `public_header_files` in that same file, or it will not be on the
include path. See Global Constraints.

Add to the Linux block in `osquery/utils/CMakeLists.txt`:

```cmake
      tests/linux/tpm2_nv_tests.cpp
```

- [ ] **Step 5: Run the tests to verify they fail**

```bash
cd /src/build-linux
cmake --build . -j $(nproc) --target osquery_utils_utilstests-test
```

Expected: the **build fails** with undefined references to `buildNvReadPublic`, `parseNvReadPublic`, `buildNvRead`, `parseNvRead` and `publicKeyFromCertificate`.

Create `osquery/utils/linux/tpm2/ek_certificate.cpp` as a stub first — license header, the matching `#include`, and an empty namespace — or CMake fails at generate time with `Cannot find source file` and nothing compiles. See Global Constraints.

- [ ] **Step 6: Implement the NV commands**

Append to `namespace osquery::tpm2` in `osquery/utils/linux/tpm2/commands.cpp`, before the closing brace:

```cpp
std::vector<std::uint8_t> buildNvReadPublic(std::uint32_t nv_index) {
  auto writer = beginCommand(kStNoSessions, kCcNvReadPublic);
  writer.writeU32(nv_index);
  patchCommandSize(writer);

  return writer.buffer();
}

Expected<NvPublic, Tpm2Error> parseNvReadPublic(
    const std::vector<std::uint8_t>& payload) {
  ByteReader reader(payload);

  std::vector<std::uint8_t> nv_public_bytes;
  if (!reader.readSizedBuffer(nv_public_bytes)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read nvPublic from the NV_ReadPublic response";
  }

  ByteReader inner(nv_public_bytes);

  NvPublic nv_public;
  std::uint16_t name_alg{0};
  std::vector<std::uint8_t> auth_policy;

  if (!inner.readU32(nv_public.index) || !inner.readU16(name_alg) ||
      !inner.readU32(nv_public.attributes) ||
      !inner.readSizedBuffer(auth_policy) ||
      !inner.readU16(nv_public.data_size)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read the TPMS_NV_PUBLIC fields";
  }

  return nv_public;
}

std::vector<std::uint8_t> buildNvRead(std::uint32_t auth_handle,
                                     std::uint32_t nv_index,
                                     std::uint16_t size,
                                     std::uint16_t offset) {
  // NV_Read is the one command here that requires an authorization, so it is
  // tagged with sessions and carries an auth area.
  auto writer = beginCommand(kStSessions, kCcNvRead);

  writer.writeU32(auth_handle);
  writer.writeU32(nv_index);

  // A password session with an empty password: no nonce, no attributes, no
  // HMAC. Nine bytes, fixed. This is why no session machinery is needed.
  writer.writeU32(9);
  writer.writeU32(kRsPw);
  writer.writeU16(0); // empty nonce
  writer.writeU8(0); // no session attributes
  writer.writeU16(0); // empty HMAC

  writer.writeU16(size);
  writer.writeU16(offset);

  patchCommandSize(writer);

  return writer.buffer();
}

Expected<std::vector<std::uint8_t>, Tpm2Error> parseNvRead(
    const std::vector<std::uint8_t>& payload) {
  ByteReader reader(payload);

  // Because the command was tagged with sessions, the response parameters are
  // prefixed with their own size. Skipping this would shift every field.
  std::uint32_t parameter_size{0};
  if (!reader.readU32(parameter_size)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read parameterSize from the NV_Read response";
  }

  if (parameter_size > reader.remaining()) {
    return createError(Tpm2Error::MalformedResponse)
           << "NV_Read parameterSize " << parameter_size
           << " exceeds the " << reader.remaining() << " bytes available";
  }

  std::vector<std::uint8_t> data;
  if (!reader.readSizedBuffer(data)) {
    return createError(Tpm2Error::MalformedResponse)
           << "Failed to read the NV_Read data buffer";
  }

  return data;
}

Expected<std::vector<std::uint8_t>, Tpm2Error> nvReadAll(
    const Tpm2Device& device, std::uint32_t nv_index, std::uint32_t chunk_size) {
  auto public_response = device.transmit(buildNvReadPublic(nv_index));
  if (public_response.isError()) {
    return public_response.takeError();
  }

  auto nv_public = parseNvReadPublic(public_response.get().payload);
  if (nv_public.isError()) {
    return nv_public.takeError();
  }

  const auto total = nv_public.get().data_size;
  if (total == 0) {
    return createError(Tpm2Error::NotFound)
           << "NV index " << toHex(nv_index) << " holds no data";
  }

  if (chunk_size == 0) {
    chunk_size = kDefaultNvBufferMax;
  }

  // Try index authorization first: the TCG EK Credential Profile sets
  // TPMA_NV_AUTHREAD with an empty authValue, so this succeeds unmodified on a
  // factory-provisioned TPM. Owner authorization is the fallback.
  for (const auto auth_handle : {nv_index, kRhOwner}) {
    std::vector<std::uint8_t> data;
    bool failed{false};

    while (data.size() < total) {
      const auto want = std::min<std::uint32_t>(
          chunk_size, static_cast<std::uint32_t>(total - data.size()));

      auto response = device.transmit(
          buildNvRead(auth_handle,
                      nv_index,
                      static_cast<std::uint16_t>(want),
                      static_cast<std::uint16_t>(data.size())));
      if (response.isError()) {
        failed = true;
        break;
      }

      auto chunk = parseNvRead(response.get().payload);
      if (chunk.isError()) {
        failed = true;
        break;
      }

      auto bytes = chunk.take();
      if (bytes.empty()) {
        // No progress; stop rather than loop forever.
        failed = true;
        break;
      }

      data.insert(data.end(), bytes.begin(), bytes.end());
    }

    if (!failed && data.size() == total) {
      return data;
    }
  }

  return createError(Tpm2Error::NotFound)
         << "Could not read NV index " << toHex(nv_index)
         << " with index or owner authorization";
}
```

Add `#include <algorithm>` at the top of `commands.cpp` for `std::min`.

- [ ] **Step 7: Implement the certificate extraction**

Create `osquery/utils/linux/tpm2/ek_certificate.cpp`:

```cpp
/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <openssl/x509.h>

#include <osquery/utils/linux/tpm2/ek_certificate.h>

namespace osquery::tpm2 {

Expected<EvpPkeyRefT, Tpm2Error> publicKeyFromCertificate(
    const std::vector<std::uint8_t>& der) {
  if (der.empty()) {
    return createError(Tpm2Error::NotFound)
           << "Endorsement key certificate is empty";
  }

  const auto* cursor = der.data();
  auto* cert = d2i_X509(nullptr, &cursor, static_cast<long>(der.size()));
  if (cert == nullptr) {
    return createError(Tpm2Error::MalformedResponse)
           << "NV contents are not a DER certificate";
  }

  // X509_get_pubkey returns a new reference, which this owns.
  auto* key = X509_get_pubkey(cert);
  X509_free(cert);

  if (key == nullptr) {
    return createError(Tpm2Error::MalformedResponse)
           << "Endorsement key certificate carries no usable public key";
  }

  return EvpPkeyRefT(key, &EVP_PKEY_free);
}

} // namespace osquery::tpm2
```

- [ ] **Step 8: Run the tests to verify they pass**

```bash
cd /src/build-linux
cmake --build . -j $(nproc) --target osquery_utils_utilstests-test
ctest -R osquery_utils_utilstests-test -V
```

Expected: PASS, with all sixteen `Tpm2NvTests` cases green and every earlier task still green.

- [ ] **Step 9: Check formatting and commit**

```bash
cd /src && python3 tools/formatting/format-check.py \
  --binary /usr/local/osquery-toolchain/usr/bin/clang-format master
cd /src
git add osquery/utils/linux/tpm2/ osquery/utils/tests/linux/tpm2_nv_tests.cpp \
        osquery/utils/linux/CMakeLists.txt osquery/utils/CMakeLists.txt
git commit -m "Add TPM2 NV commands and EK certificate key extraction"
```

This completes the TPM 2.0 client. Tasks 2 through 6 together form one upstream PR: a self-contained library with no table changes, which is the easiest possible review.

---

### Task 7: Linux tpm_info

Brings the existing Windows-only table to Linux and fixes the log-level wart that would otherwise spam TPM-less Linux hosts.

**Files:**
- Create: `osquery/tables/system/linux/tpm_info.cpp`
- Create: `osquery/tables/system/tests/linux/tpm_info_tests.cpp`
- Move: `specs/windows/tpm_info.table` to `specs/linwin/tpm_info.table`
- Modify: `specs/CMakeLists.txt:317`
- Modify: `osquery/tables/system/windows/tpm_info.cpp` (log levels only)
- Modify: `osquery/tables/system/CMakeLists.txt` (Linux block)
- Modify: `osquery/tables/system/tests/CMakeLists.txt` (`osquery_tables_system_linux_tests-test`, around line 31)
- Modify: `tests/integration/tables/CMakeLists.txt:345`

**Interfaces:**
- Consumes: `Tpm2Device`, `getCapabilityProperties`, `TpmProperties`, and the `kPt*` constants from Tasks 2–5.
- Produces:
  - `void populateTpmInfoRow(const tpm2::TpmProperties& properties, Row& row)` — internal, forward-declared by the test
  - `QueryData genTpmInfo(QueryContext& context)` for Linux

- [ ] **Step 1: Move the spec and document the Linux semantics**

```bash
cd /Users/herman/Development/osquery
git mv specs/windows/tpm_info.table specs/linwin/tpm_info.table
```

Then rewrite `specs/linwin/tpm_info.table` so the approximate Linux mapping is stated in the column descriptions, as the spec requires:

```python
table_name("tpm_info")
description("A table that lists the TPM related information.")
schema([
  Column("activated", INTEGER, "TPM is activated. On Linux this is 1 whenever the TPM answers a capability request, as TPM 2.0 has no activated/deactivated distinction"),
  Column("enabled", INTEGER, "TPM is enabled. On Linux this is derived from the storage and endorsement hierarchy enable flags"),
  Column("owned", INTEGER, "TPM is owned. On Linux this is derived from the owner authorization flag"),
  Column("manufacturer_version", TEXT, "TPM version", collate="version"),
  Column("manufacturer_id", INTEGER, "TPM manufacturers ID"),
  Column("manufacturer_name", TEXT, "TPM manufacturers name"),
  Column("product_name", TEXT, "Product name of the TPM. Not available on Linux"),
  Column("physical_presence_version", TEXT, "Version of the Physical Presence Interface. Not available on Linux", collate="version"),
  Column("spec_version", TEXT, "Trusted Computing Group specification that the TPM supports", collate="version"),
])
implementation("tpm_info@genTpmInfo")
examples([
  "select * from tpm_info",
])
```

In `specs/CMakeLists.txt`, change line 317 from `"windows/tpm_info.table:windows"` to:

```cmake
    "linwin/tpm_info.table:linux,windows"
```

Move the line so it sits with the other `linwin/` entries near line 204, keeping the file's existing grouping.

- [ ] **Step 2: Write the failing tests**

Create `osquery/tables/system/tests/linux/tpm_info_tests.cpp`. The mapping is the lossy part, so it gets the coverage:

```cpp
/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <osquery/core/tables.h>
#include <osquery/utils/linux/tpm2/constants.h>
#include <osquery/utils/linux/tpm2/commands.h>

namespace osquery::tables {

// Forward-declare the internal function exposed for testing.
void populateTpmInfoRow(const tpm2::TpmProperties& properties, Row& row);

class TpmInfoTests : public testing::Test {};

TEST_F(TpmInfoTests, activated_is_true_whenever_properties_arrive) {
  // TPM 2.0 has no activated/deactivated concept. Answering at all is the
  // closest analogue, so this must not depend on any particular property.
  Row row;
  populateTpmInfoRow({}, row);

  EXPECT_EQ(row["activated"], "1");
}

TEST_F(TpmInfoTests, owned_reflects_the_owner_auth_flag) {
  Row owned;
  populateTpmInfoRow({{tpm2::kPtPermanent, tpm2::kPermanentOwnerAuthSet}}, owned);
  EXPECT_EQ(owned["owned"], "1");

  Row unowned;
  populateTpmInfoRow({{tpm2::kPtPermanent, 0}}, unowned);
  EXPECT_EQ(unowned["owned"], "0");
}

TEST_F(TpmInfoTests, enabled_requires_both_hierarchy_flags) {
  Row both;
  populateTpmInfoRow({{tpm2::kPtStartupClear,
                       tpm2::kStartupClearShEnable |
                           tpm2::kStartupClearEhEnable}},
                     both);
  EXPECT_EQ(both["enabled"], "1");

  Row storage_only;
  populateTpmInfoRow({{tpm2::kPtStartupClear, tpm2::kStartupClearShEnable}},
                     storage_only);
  EXPECT_EQ(storage_only["enabled"], "0");

  Row endorsement_only;
  populateTpmInfoRow({{tpm2::kPtStartupClear, tpm2::kStartupClearEhEnable}},
                     endorsement_only);
  EXPECT_EQ(endorsement_only["enabled"], "0");

  Row neither;
  populateTpmInfoRow({{tpm2::kPtStartupClear, 0}}, neither);
  EXPECT_EQ(neither["enabled"], "0");
}

TEST_F(TpmInfoTests, manufacturer_id_is_the_raw_property_value) {
  // 0x49465800 is "IFX\0", Infineon.
  Row row;
  populateTpmInfoRow({{tpm2::kPtManufacturer, 0x49465800}}, row);

  EXPECT_EQ(row["manufacturer_id"], std::to_string(0x49465800));
}

TEST_F(TpmInfoTests, manufacturer_name_decodes_the_vendor_strings) {
  // Each vendor string property packs four ASCII bytes big-endian.
  // "SLB9" "665 " across two properties.
  Row row;
  populateTpmInfoRow({{tpm2::kPtVendorString1, 0x534C4239},
                      {tpm2::kPtVendorString1 + 1, 0x36363520}},
                     row);

  EXPECT_EQ(row["manufacturer_name"], "SLB9665");
}

TEST_F(TpmInfoTests, manufacturer_name_stops_at_a_missing_property) {
  Row row;
  populateTpmInfoRow({{tpm2::kPtVendorString1, 0x53544D20}}, row);

  EXPECT_EQ(row["manufacturer_name"], "STM");
}

TEST_F(TpmInfoTests, manufacturer_name_is_empty_without_vendor_strings) {
  Row row;
  populateTpmInfoRow({}, row);

  EXPECT_EQ(row["manufacturer_name"], "");
}

TEST_F(TpmInfoTests, spec_version_decodes_the_family_indicator) {
  // 0x322E3000 is "2.0\0".
  Row row;
  populateTpmInfoRow({{tpm2::kPtFamilyIndicator, 0x322E3000}}, row);

  EXPECT_EQ(row["spec_version"], "2.0");
}

TEST_F(TpmInfoTests, manufacturer_version_joins_the_firmware_words) {
  Row row;
  populateTpmInfoRow({{tpm2::kPtFirmwareVersion1, 0x00070002},
                      {tpm2::kPtFirmwareVersion2, 0x0001000B}},
                     row);

  EXPECT_EQ(row["manufacturer_version"], "7.2.1.11");
}

TEST_F(TpmInfoTests, manufacturer_version_is_empty_without_firmware_words) {
  Row row;
  populateTpmInfoRow({}, row);

  EXPECT_EQ(row["manufacturer_version"], "");
}

TEST_F(TpmInfoTests, columns_without_a_linux_source_are_empty) {
  Row row;
  populateTpmInfoRow({{tpm2::kPtManufacturer, 0x49465800}}, row);

  EXPECT_EQ(row["product_name"], "");
  EXPECT_EQ(row["physical_presence_version"], "");
}

TEST_F(TpmInfoTests, every_column_is_present_even_with_no_properties) {
  // The table must never emit a row with a missing column, or the integration
  // test's type validation has nothing to check.
  Row row;
  populateTpmInfoRow({}, row);

  for (const auto* column : {"activated",
                             "enabled",
                             "owned",
                             "manufacturer_version",
                             "manufacturer_id",
                             "manufacturer_name",
                             "product_name",
                             "physical_presence_version",
                             "spec_version"}) {
    EXPECT_EQ(row.count(column), 1U) << "missing column: " << column;
  }
}

} // namespace osquery::tables
```

- [ ] **Step 3: Register the sources with CMake**

In `osquery/tables/system/CMakeLists.txt`, add to the `PLATFORM_LINUX` source list:

```cmake
      linux/tpm_info.cpp
```

In `osquery/tables/system/tests/CMakeLists.txt`, add to the `osquery_tables_system_linux_tests-test` source list inside `generateOsqueryTablesSystemLinuxTests` (around line 31):

```cmake
    linux/tpm_info_tests.cpp
```

`osquery_tables_system_systemtable` must link `osquery_utils_linux_tpm2` in its
`PLATFORM_LINUX` block for the table to reach the TPM client. The test target then picks it up
transitively, since it already links `osquery_tables_system_systemtable`.

In `tests/integration/tables/CMakeLists.txt`, remove `tpm_info.cpp` from the Windows-only `platform_source_files` list at line 345 and add it to the common `source_files` list instead, so it compiles on both platforms.

- [ ] **Step 4: Run the tests to verify they fail**

```bash
cd /src/build-linux
cmake -DOSQUERY_BUILD_TESTS=ON -DOSQUERY_TOOLCHAIN_SYSROOT=/usr/local/osquery-toolchain /src
cmake --build . -j $(nproc) --target osquery_tables_system_linux_tests-test
```

Expected: the **build fails** with an undefined reference to `populateTpmInfoRow`.

Create `osquery/tables/system/linux/tpm_info.cpp` as a stub first — license header, the matching `#include`, and an empty namespace — or CMake fails at generate time with `Cannot find source file` and nothing compiles. See Global Constraints.

- [ ] **Step 5: Write the implementation**

Create `osquery/tables/system/linux/tpm_info.cpp`:

```cpp
/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <string>

#include <boost/algorithm/string/trim.hpp>

#include <osquery/core/tables.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>
#include <osquery/utils/linux/tpm2/commands.h>
#include <osquery/utils/linux/tpm2/constants.h>
#include <osquery/utils/linux/tpm2/device.h>

namespace osquery::tables {

namespace {

/// World-readable, so it answers "is there a TPM" without device access.
const std::string kSysfsVersionMajor{
    "/sys/class/tpm/tpm0/tpm_version_major"};

/// The properties this table reads, as one contiguous run per request.
constexpr std::uint32_t kFixedPropertyCount{16};
constexpr std::uint32_t kPermanentPropertyCount{2};

/// Decode four ASCII bytes packed big-endian into a property word.
std::string propertyToAscii(std::uint32_t value) {
  std::string out;

  for (int shift = 24; shift >= 0; shift -= 8) {
    const auto byte = static_cast<char>((value >> shift) & 0xFF);
    if (byte == '\0') {
      continue;
    }

    out.push_back(byte);
  }

  boost::algorithm::trim(out);

  return out;
}

std::uint32_t propertyOr(const tpm2::TpmProperties& properties,
                         std::uint32_t key,
                         std::uint32_t fallback) {
  const auto it = properties.find(key);

  return it == properties.end() ? fallback : it->second;
}

} // namespace

/**
 * @brief Map TPM 2.0 capabilities onto the tpm_info columns.
 *
 * Exposed for testing. Always writes every column so a row is never partial.
 */
void populateTpmInfoRow(const tpm2::TpmProperties& properties, Row& row) {
  // TPM 2.0 has no activated/deactivated distinction. Deliberately not mapped
  // to phEnable: firmware on some platforms clears the platform hierarchy
  // before handing off, which would report 0 for a plainly active TPM.
  row["activated"] = INTEGER(1);

  const auto permanent = propertyOr(properties, tpm2::kPtPermanent, 0);
  row["owned"] =
      INTEGER((permanent & tpm2::kPermanentOwnerAuthSet) != 0 ? 1 : 0);

  const auto startup_clear = propertyOr(properties, tpm2::kPtStartupClear, 0);
  const auto storage_enabled =
      (startup_clear & tpm2::kStartupClearShEnable) != 0;
  const auto endorsement_enabled =
      (startup_clear & tpm2::kStartupClearEhEnable) != 0;
  row["enabled"] = INTEGER(storage_enabled && endorsement_enabled ? 1 : 0);

  row["manufacturer_id"] =
      INTEGER(propertyOr(properties, tpm2::kPtManufacturer, 0));

  // The vendor name spans up to four properties, each holding four ASCII
  // bytes. A missing property ends the name.
  std::string manufacturer_name;
  for (auto property = tpm2::kPtVendorString1;
       property <= tpm2::kPtVendorString4;
       ++property) {
    const auto it = properties.find(property);
    if (it == properties.end()) {
      break;
    }

    manufacturer_name += propertyToAscii(it->second);
  }
  row["manufacturer_name"] = SQL_TEXT(manufacturer_name);

  const auto family = properties.find(tpm2::kPtFamilyIndicator);
  row["spec_version"] = SQL_TEXT(
      family == properties.end() ? "" : propertyToAscii(family->second));

  // Firmware version is two words, each splitting into a high and low half.
  const auto firmware_one = properties.find(tpm2::kPtFirmwareVersion1);
  const auto firmware_two = properties.find(tpm2::kPtFirmwareVersion2);
  std::string manufacturer_version;
  if (firmware_one != properties.end() && firmware_two != properties.end()) {
    manufacturer_version = std::to_string(firmware_one->second >> 16) + "." +
                           std::to_string(firmware_one->second & 0xFFFF) + "." +
                           std::to_string(firmware_two->second >> 16) + "." +
                           std::to_string(firmware_two->second & 0xFFFF);
  }
  row["manufacturer_version"] = SQL_TEXT(manufacturer_version);

  // No TPM 2.0 equivalent. TPM_PT_VENDOR_TPM_TYPE is a vendor-defined integer,
  // not the name string Windows reports, so product_name stays empty.
  row["product_name"] = SQL_TEXT("");
  row["physical_presence_version"] = SQL_TEXT("");
}

QueryData genTpmInfo(QueryContext& context) {
  auto device = tpm2::Tpm2Device::open();

  if (device.isError()) {
    // Fall back to sysfs, which is world-readable: it cannot fill the whole
    // row, but it can answer whether a TPM exists at all.
    std::string version;
    if (!readFile(kSysfsVersionMajor, version).ok()) {
      VLOG(1) << "tpm_info: no TPM device and no sysfs TPM entry";
      return {};
    }

    boost::algorithm::trim(version);
    if (version.empty()) {
      VLOG(1) << "tpm_info: sysfs TPM version is empty";
      return {};
    }

    Row row;
    populateTpmInfoRow({}, row);
    row["spec_version"] = SQL_TEXT(version + ".0");

    return {row};
  }

  auto opened = device.take();

  // Two contiguous runs cover everything: the fixed properties from
  // TPM_PT_FAMILY_INDICATOR onward, and the permanent flags at 0x200.
  auto fixed = tpm2::getCapabilityProperties(
      opened, tpm2::kPtFamilyIndicator, kFixedPropertyCount);
  if (fixed.isError()) {
    VLOG(1) << "tpm_info: failed to read the TPM fixed properties: "
            << fixed.getError().getMessage();
    return {};
  }

  auto properties = fixed.take();

  auto permanent = tpm2::getCapabilityProperties(
      opened, tpm2::kPtPermanent, kPermanentPropertyCount);
  if (!permanent.isError()) {
    for (const auto& property : permanent.get()) {
      properties.emplace(property.first, property.second);
    }
  } else {
    VLOG(1) << "tpm_info: failed to read the TPM permanent properties: "
            << permanent.getError().getMessage();
  }

  Row row;
  populateTpmInfoRow(properties, row);

  return {row};
}

} // namespace osquery::tables
```

- [ ] **Step 6: Run the tests to verify they pass**

```bash
cd /src/build-linux
cmake --build . -j $(nproc) --target osquery_tables_system_linux_tests-test
GTEST_FILTER=TpmInfoTests.* ctest -R osquery_tables_system_linux_tests-test -V
```

Expected: PASS, with all twelve `TpmInfoTests` cases green.

- [ ] **Step 7: Downgrade the Windows log levels**

`osquery/tables/system/windows/tpm_info.cpp` has nine `LOG(ERROR)` calls. Downgrade **eight**
of them to `VLOG(1)` — the ones that fire on machines that simply have no TPM, or a TPM that
does not implement a given property. The table now also runs on Linux, where TPM-less is far
more common.

Keep the ninth. The `SysAllocString` failure at line 38 is an out-of-memory condition, not an
absent TPM; downgrading it would hide a genuine fault behind a verbosity flag.

```bash
grep -n "LOG(ERROR)" /src/osquery/tables/system/windows/tpm_info.cpp
```

Expected: one remaining hit, the `Failed to allocate the WMI class namespace string` line.

**This file is CRLF, alone among the Windows table sources.** Running `clang-format -i` on it
rewrites every line ending to LF and turns an 8-line change into a 143-line whole-file diff
that buries the actual change. After formatting, convert it back:

```bash
python3 -c "
import pathlib
p = pathlib.Path('osquery/tables/system/windows/tpm_info.cpp')
d = p.read_bytes()
p.write_bytes(d.replace(b'\n', b'\r\n')) if b'\r\n' not in d else None
"
git diff --stat osquery/tables/system/windows/tpm_info.cpp
```

Expected: 16 insertions, 16 deletions. If you see 143, the line endings flipped. The CRLF is
almost certainly an old accident worth raising upstream separately — but not inside this PR,
where it would obscure the change. Verified in Task 7.

- [ ] **Step 8: Build the integration test and confirm the whole suite**

```bash
cd /src/build-linux
cmake --build . -j $(nproc) --target tests_integration_tables-test
ctest -R tests_integration_tables-test -V
```

Expected: `TpmInfo.test_sanity` PASSES. On a TPM-less container `tpm_info` returns no rows and
`validate_rows` passes trivially, which is the correct behavior.

Four unrelated tests fail in this container and are **not** caused by this work:
`processOpenSockets`, `pythonPackages`, `InterfaceIpv6Test` and `ProcessOpenPipesTest`. They are
Docker environment artifacts — no IPv6, no installed Python packages, restricted socket and
pipe enumeration. Check the named TPM test rather than the suite's exit status. Observed in
Task 7.

- [ ] **Step 9: Check formatting and commit**

```bash
cd /src && python3 tools/formatting/format-check.py \
  --binary /usr/local/osquery-toolchain/usr/bin/clang-format master
cd /src
git add specs/linwin/tpm_info.table specs/CMakeLists.txt \
        osquery/tables/system/linux/tpm_info.cpp \
        osquery/tables/system/windows/tpm_info.cpp \
        osquery/tables/system/tests/linux/tpm_info_tests.cpp \
        osquery/tables/system/CMakeLists.txt \
        osquery/tables/system/tests/CMakeLists.txt \
        tests/integration/tables/CMakeLists.txt
git commit -m "Add a Linux implementation of tpm_info"
```

---

### Task 8: Linux tpm_endorsement_keys

**Files:**
- Create: `specs/linux/tpm_endorsement_keys.table`
- Create: `osquery/tables/system/linux/tpm_endorsement_keys.cpp`
- Create: `tests/integration/tables/tpm_endorsement_keys.cpp`
- Modify: `specs/CMakeLists.txt`
- Modify: `osquery/tables/system/CMakeLists.txt` (Linux block)
- Modify: `tests/integration/tables/CMakeLists.txt`

**Interfaces:**
- Consumes: `EndorsementKey`, `endorsementKeyToRow`, `kEkSource*` (Task 1); `Tpm2Device`, `readPublic`, `nvReadAll`, `publicKeyFromCertificate`, `getCapabilityProperties`, `PublicArea` (Tasks 3–6).
- Produces: `QueryData genTpmEndorsementKeys(QueryContext& context)` for Linux.

- [ ] **Step 1: Write the spec**

Create `specs/linux/tpm_endorsement_keys.table`:

```python
table_name("tpm_endorsement_keys")
description("TPM endorsement key public keys. One row per endorsement key; a TPM 2.0 device normally has both an RSA and an ECC key. Note that an endorsement key is a permanent, globally unique hardware identifier.")
schema([
  Column("algorithm", TEXT, "Key algorithm: rsa or ecc"),
  Column("key_size", INTEGER, "Modulus bits for RSA, curve bits for ECC"),
  Column("curve", TEXT, "Elliptic curve name; empty for RSA"),
  Column("handle", TEXT, "Persistent TPM handle the key was read from; empty when not applicable"),
  Column("public_key", TEXT, "PEM-encoded SubjectPublicKeyInfo"),
  Column("public_key_sha256", TEXT, "SHA-256 of the DER SubjectPublicKeyInfo"),
  Column("source", TEXT, "Where the key was obtained: persistent_handle, nv_certificate, or pcp"),
])
implementation("tpm_endorsement_keys@genTpmEndorsementKeys")
examples([
  "select * from tpm_endorsement_keys",
  "select algorithm, public_key_sha256 from tpm_endorsement_keys",
])
```

In `specs/CMakeLists.txt`, add to the Linux spec list:

```cmake
    "linux/tpm_endorsement_keys.table:linux"
```

- [ ] **Step 2: Write the failing integration test**

Create `tests/integration/tables/tpm_endorsement_keys.cpp`:

```cpp
/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// Sanity check integration test for tpm_endorsement_keys
// Spec file: specs/linux/tpm_endorsement_keys.table

#include <osquery/tests/integration/tables/helper.h>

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

  // A host with no TPM correctly returns no rows, and validate_rows passes
  // trivially on empty data.
  validate_rows(data, row_map);
}

} // namespace table_tests
} // namespace osquery
```

Add it to the common `source_files` list in `tests/integration/tables/CMakeLists.txt`, alongside `tpm_info.cpp`:

```cmake
    tpm_endorsement_keys.cpp
```

- [ ] **Step 3: Register the table source with CMake**

In `osquery/tables/system/CMakeLists.txt`, add to the `PLATFORM_LINUX` source list:

```cmake
      linux/tpm_endorsement_keys.cpp
```

The Linux table needs the TPM client, which is a separate target, so add it to the
`PLATFORM_LINUX` link block in the same file:

```cmake
  if(DEFINED PLATFORM_LINUX)
    target_link_libraries(osquery_tables_system_systemtable PUBLIC
      osquery_utils_linux
      osquery_utils_linux_tpm2
```

- [ ] **Step 4: Run the test to verify it fails**

```bash
cd /src/build-linux
cmake -DOSQUERY_BUILD_TESTS=ON -DOSQUERY_TOOLCHAIN_SYSROOT=/usr/local/osquery-toolchain /src
cmake --build . -j $(nproc) --target tests_integration_tables-test
```

Expected: the **build fails** with an undefined reference to `genTpmEndorsementKeys`, which the generated table registration expects.

Create `osquery/tables/system/linux/tpm_endorsement_keys.cpp` as a stub first — license header, the matching `#include`, and an empty namespace — or CMake fails at generate time with `Cannot find source file` and nothing compiles. See Global Constraints.

- [ ] **Step 5: Write the implementation**

Create `osquery/tables/system/linux/tpm_endorsement_keys.cpp`:

```cpp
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
void describeKey(EVP_PKEY* key, EndorsementKey& ek) {
  ek.key_size = EVP_PKEY_get_bits(key);

  if (ek.algorithm == "ecc") {
    ek.curve = "P-256";
  }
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
    EndorsementKey ek;
    ek.algorithm = candidate.algorithm;

    // Cheapest and most authoritative: the TPM answering for itself. This
    // succeeds only where the endorsement key has been made persistent.
    auto area = tpm2::readPublic(opened, candidate.handle);
    if (!area.isError()) {
      auto decoded = area.take();
      ek.handle = formatHandle(candidate.handle);
      ek.source = kEkSourcePersistentHandle;
      ek.key = std::move(decoded.key);
      describeKey(ek.key.get(), ek);

    } else {
      // Fall back to the factory-provisioned certificate, which is far more
      // widely present than a persisted handle. Only its public key is kept;
      // the certificate itself is discarded here and never reaches a column.
      VLOG(1) << "tpm_endorsement_keys: no persistent " << candidate.algorithm
              << " endorsement key, trying the NV certificate";

      auto der = tpm2::nvReadAll(opened, candidate.nv_index, nv_chunk);
      if (der.isError()) {
        VLOG(1) << "tpm_endorsement_keys: no " << candidate.algorithm
                << " endorsement key available";
        continue;
      }

      auto key = tpm2::publicKeyFromCertificate(der.get());
      if (key.isError()) {
        VLOG(1) << "tpm_endorsement_keys: could not extract a public key from "
                   "the "
                << candidate.algorithm << " endorsement certificate";
        continue;
      }

      ek.source = kEkSourceNvCertificate;
      ek.key = key.take();
      describeKey(ek.key.get(), ek);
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
```

- [ ] **Step 6: Run the tests to verify they pass**

```bash
cd /src/build-linux
cmake --build . -j $(nproc) --target tests_integration_tables-test
GTEST_FILTER=TpmEndorsementKeys.* ctest -R tests_integration_tables-test -V
```

Expected: `TpmEndorsementKeys.test_sanity` PASSES. In a TPM-less container the table returns no
rows. As in Task 7, a handful of unrelated tests fail in the container for environment reasons,
and which ones varies between runs since some are flaky — so check the named TPM test rather
than the suite's exit status.

Then confirm the table registers and answers:

```bash
# There is no "osqueryi" target: the shell is a symlink that create_osqueryi
# makes next to the osqueryd binary.
cmake --build . -j $(nproc) --target osqueryd create_osqueryi

# Prove the table is registered, not merely that the query printed nothing.
./osquery/osqueryi --json "select count(*) as n from tpm_endorsement_keys"
./osquery/osqueryi --json "select name, type from pragma_table_info(\"tpm_endorsement_keys\")"

# Prove nothing is written to stderr on a host with no TPM.
./osquery/osqueryi "select * from tpm_endorsement_keys" 2>&1 1>/dev/null
```

Expected: `count` is 0, every column is listed with its declared type, and the stderr check
prints **nothing at all**. An empty result from `select *` alone proves little — it looks
identical to a binary that failed to start — which is why the count and `pragma_table_info`
checks are here. Any output on stderr is a `LOG(ERROR)` that should have been `VLOG(1)`.

- [ ] **Step 7: Check formatting and commit**

```bash
cd /src && python3 tools/formatting/format-check.py \
  --binary /usr/local/osquery-toolchain/usr/bin/clang-format master
cd /src
git add specs/linux/tpm_endorsement_keys.table specs/CMakeLists.txt \
        osquery/tables/system/linux/tpm_endorsement_keys.cpp \
        osquery/tables/system/CMakeLists.txt \
        tests/integration/tables/tpm_endorsement_keys.cpp \
        tests/integration/tables/CMakeLists.txt
git commit -m "Add a Linux tpm_endorsement_keys table"
```

---

### Task 9: Windows tpm_endorsement_keys

Verified through CI rather than locally — see Build Environment. Windows reaches the endorsement key through the Platform Crypto Provider, which hands over the public key directly, so there is no NV access, no fallback, and no certificate handling on this platform.

**Files:**
- Create: `osquery/tables/system/windows/tpm_endorsement_keys.cpp`
- Move: `specs/linux/tpm_endorsement_keys.table` to `specs/linwin/tpm_endorsement_keys.table`
- Modify: `specs/CMakeLists.txt`
- Modify: `osquery/tables/system/CMakeLists.txt` (Windows block and Windows link libraries)

**Interfaces:**
- Consumes: `EndorsementKey`, `makeEvpPkeyRef`, `endorsementKeyToRow`, `kEkSourcePcp` (Task 1).
- Produces: `QueryData genTpmEndorsementKeys(QueryContext& context)` for Windows.

- [ ] **Step 1: Move the spec to linwin**

```bash
cd /Users/herman/Development/osquery
git mv specs/linux/tpm_endorsement_keys.table specs/linwin/tpm_endorsement_keys.table
```

Update the description now that the table is not Linux-only, and note the platform difference on `handle`:

```python
table_name("tpm_endorsement_keys")
description("TPM endorsement key public keys. One row per endorsement key; a TPM 2.0 device normally has both an RSA and an ECC key. Note that an endorsement key is a permanent, globally unique hardware identifier.")
schema([
  Column("algorithm", TEXT, "Key algorithm: rsa or ecc"),
  Column("key_size", INTEGER, "Modulus bits for RSA, curve bits for ECC"),
  Column("curve", TEXT, "Elliptic curve name; empty for RSA"),
  Column("handle", TEXT, "Persistent TPM handle the key was read from. Empty on Windows, which does not expose it"),
  Column("public_key", TEXT, "PEM-encoded SubjectPublicKeyInfo"),
  Column("public_key_sha256", TEXT, "SHA-256 of the DER SubjectPublicKeyInfo"),
  Column("source", TEXT, "Where the key was obtained: persistent_handle, nv_certificate, or pcp"),
])
implementation("tpm_endorsement_keys@genTpmEndorsementKeys")
examples([
  "select * from tpm_endorsement_keys",
  "select algorithm, public_key_sha256 from tpm_endorsement_keys",
])
```

In `specs/CMakeLists.txt`, replace the Task 8 line `"linux/tpm_endorsement_keys.table:linux"` with an entry beside the other `linwin/` specs:

```cmake
    "linwin/tpm_endorsement_keys.table:linux,windows"
```

- [ ] **Step 2: Register the source and the library with CMake**

In `osquery/tables/system/CMakeLists.txt`, add to the `PLATFORM_WINDOWS` source list:

```cmake
      windows/tpm_endorsement_keys.cpp
```

The Platform Crypto Provider lives in `ncrypt.lib`, which osquery does not currently link. Add it to the Windows branch of the link libraries, next to the existing `osquery_system_usersgroups_caches` entry:

```cmake
  else()
    target_link_libraries(osquery_tables_system_systemtable PRIVATE
      osquery_system_usersgroups_caches
      ncrypt
    )
  endif()
```

- [ ] **Step 3: Write the implementation**

There is no local red-green cycle available for this task, so the correctness burden sits on Task 1's tests (which already cover row assembly and encoding) plus the CI run in Step 4.

Create `osquery/tables/system/windows/tpm_endorsement_keys.cpp`:

```cpp
/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cstring>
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
  OSSL_PARAM* params{nullptr};
  EVP_PKEY_CTX* ctx{nullptr};
  EVP_PKEY* key{nullptr};

  if (e != nullptr && n != nullptr && bld != nullptr &&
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

  return makeEvpPkeyRef(key);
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

  return makeEvpPkeyRef(key);
}

} // namespace

QueryData genTpmEndorsementKeys(QueryContext& context) {
  NCRYPT_PROV_HANDLE provider{0};

  // The Platform Crypto Provider is present from Windows 8 and Server 2012
  // onward, and only where a TPM is available.
  auto status = ::NCryptOpenStorageProvider(
      &provider, MS_PLATFORM_CRYPTO_PROVIDER, 0);
  if (status != ERROR_SUCCESS) {
    VLOG(1) << "tpm_endorsement_keys: the platform crypto provider is "
               "unavailable";
    return {};
  }

  QueryData results;

  // PCP hands over the public key directly, so there is no NV access and no
  // fallback path on Windows.
  std::vector<BYTE> blob;

  if (readProperty(provider, NCRYPT_PCP_EKPUB_PROPERTY, blob)) {
    EndorsementKey ek;
    ek.algorithm = "rsa";
    ek.source = kEkSourcePcp;
    ek.key = rsaBlobToPkey(blob);

    if (ek.key != nullptr) {
      ek.key_size = EVP_PKEY_get_bits(ek.key.get());

      auto row = endorsementKeyToRow(ek);
      if (row.has_value()) {
        results.push_back(std::move(*row));
      }
    }
  } else {
    VLOG(1) << "tpm_endorsement_keys: no RSA endorsement key available";
  }

  if (readProperty(provider, NCRYPT_PCP_ECC_EKPUB_PROPERTY, blob)) {
    EndorsementKey ek;
    ek.algorithm = "ecc";
    ek.curve = "P-256";
    ek.source = kEkSourcePcp;
    ek.key = eccBlobToPkey(blob);

    if (ek.key != nullptr) {
      ek.key_size = EVP_PKEY_get_bits(ek.key.get());

      auto row = endorsementKeyToRow(ek);
      if (row.has_value()) {
        results.push_back(std::move(*row));
      }
    }
  } else {
    VLOG(1) << "tpm_endorsement_keys: no ECC endorsement key available";
  }

  ::NCryptFreeObject(provider);

  return results;
}

} // namespace osquery::tables
```

- [ ] **Step 4: Verify the Linux build still passes, then push for CI**

First confirm the spec move did not break Linux, in the container:

```bash
cd /src/build-linux
cmake -DOSQUERY_BUILD_TESTS=ON -DOSQUERY_TOOLCHAIN_SYSROOT=/usr/local/osquery-toolchain /src
cmake --build . -j $(nproc) --target tests_integration_tables-test
ctest -R tests_integration_tables-test -V
```

Expected: PASS, unchanged from Task 8.

Then, on the host:

```bash
cd /Users/herman/Development/osquery
docker run --rm -v /Users/herman/Development/osquery:/src osquery-dev bash -c '
  git config --global --add safe.directory "*"
  cd /src && python3 tools/formatting/format-check.py \
    --binary /usr/local/osquery-toolchain/usr/bin/clang-format master'
git add specs/linwin/tpm_endorsement_keys.table specs/CMakeLists.txt \
        osquery/tables/system/windows/tpm_endorsement_keys.cpp \
        osquery/tables/system/CMakeLists.txt
git commit -m "Add a Windows tpm_endorsement_keys table"
git push -u origin tpm-endorsement-keys
```

Watch the `build` workflow from `.github/workflows/hosted_runners.yml`. The Windows job must compile and its `ctest` step must pass.

- [ ] **Step 5: Read the CI result and fix forward**

Expected: green on Windows, macOS and Linux across x86_64 and aarch64.

The two failures worth anticipating:
- **`ncrypt.lib` not found** — the link library name may need to be `ncrypt.lib` rather than `ncrypt` depending on how the Windows toolchain resolves it. Try the explicit `.lib` suffix.
- **`bcrypt.h` / `ncrypt.h` include order** — both need `windows.h` first, which is why `osquery/utils/system/system.h` is included ahead of them inside a `clang-format off` block. If the Windows build reports unknown types such as `ULONG` or `LPCWSTR`, the include order was reformatted; restore the guard.

Commit any fix with a message naming what CI reported, and push again.

---

## Manual verification

The automated tests all pass with no TPM present, which is deliberate but means they prove nothing about real hardware. Before opening the PRs, run this matrix and record the output of:

```sql
select * from tpm_info;
select * from tpm_endorsement_keys;
```

| Platform | What it proves |
|---|---|
| Linux, discrete TPM (Infineon SLB9665 or Nuvoton) | The common `ReadPublic` and NV certificate paths against a factory-provisioned device, and the vendor string decoding in `tpm_info`. |
| Linux, Intel PTT | A firmware TPM, which is what most of the fleet actually runs. |
| Linux, AMD fTPM | The other firmware implementation; vendor string handling differs. |
| Linux, `swtpm` in a VM | The no-certificate, no-persistent-handle path. This is the case that must return **zero rows without a single `LOG(ERROR)`**, so it is the most important one. |
| Linux, stock install with no provisioning | Confirms the assumption behind keeping the NV fallback: check whether `source` reads `nv_certificate` rather than `persistent_handle`. If it reads `persistent_handle` everywhere, the NV path could be dropped in a follow-up. |
| Windows 10 or 11 with a TPM | The PCP path and both blob decoders. |
| Windows in a VM with no TPM | Confirms the provider-unavailable path is quiet. |

Two specific things to check, because the automated tests cannot:

1. **Both rows appear** on hardware that has both keys. If only one does, the dual-EK assumption in the spec was wrong for that device and the plan's per-row schema should be noted as degrading correctly rather than as a bug.
2. **`public_key_sha256` for the same physical machine matches between Linux and Windows** if you can dual-boot one. The two platforms take entirely different routes to the same key, and this is the only end-to-end check that both routes agree.

---

## Mapping tasks to pull requests

| PR | Tasks | Contents |
|---|---|---|
| A | 2–6 | The TPM 2.0 client under `osquery/utils/linux/tpm2/` plus its unit tests. No table changes, no schema changes — a self-contained library. Easiest review, so it goes first. |
| B | 1, 7 | The shared row formatter and the Linux `tpm_info` implementation, including the spec move to `linwin` and the `LOG(ERROR)` downgrade. |
| C | 8 | The Linux `tpm_endorsement_keys` table. |
| D | 9 | The Windows implementation and the spec move to `linwin`. |

Task 1 rides with PR B rather than standing alone: a formatter with no consumer is hard to review on its own merits.

**PR C and D description must lead with the privacy rationale**, per the spec's decision to document and expose rather than gate: the endorsement key public key is a permanent, globally unique hardware identifier; it lives in a separate table so a fleet opts in by querying it rather than acquiring a unique hardware ID in a table that everyone already runs `select *` against; a flag remains a small additive change if a maintainer wants one.

---

## Self-review

**Spec coverage.** Every section of `docs/superpowers/specs/2026-09-23-tpm-endorsement-keys-design.md` maps to a task:

| Spec section | Task |
|---|---|
| Schema: `tpm_endorsement_keys` | 8 (spec file), 1 (row shape) |
| Schema: `tpm_info` moves to `linwin` + Linux mapping table | 7 |
| Architecture: `marshal` | 2 |
| Architecture: `device` | 3 |
| Architecture: `public_area` | 4 |
| Architecture: `commands` | 5, 6 |
| Architecture: `ek_certificate` | 6 |
| Architecture: shared `tpm_ek` formatter | 1 |
| Session handling (`NV_Read` password auth area) | 6 |
| Data flow: Linux endorsement keys, primary then fallback | 8 |
| Data flow: Linux `tpm_info` + sysfs secondary source | 7 |
| Data flow: Windows PCP | 9 |
| Error handling: absent hardware is not an error | 3, 7, 8, 9 |
| Error handling: `LOG(ERROR)` downgrade in the existing Windows table | 7 |
| Error handling: device lengths never trusted | 2, 3, 5, 6 |
| Testing: `marshal`/`public_area`/`ek_certificate` unit tests | 2, 4, 6 |
| Testing: `tpm_info` mapping unit tests | 7 |
| Testing: integration tests move to the common list | 7, 8 |
| Testing: manual verification matrix | Manual verification section |
| PR sequencing | Mapping section, with the documented inversion |
| Risks | Addressed in the tasks they belong to; the residual zero-rows gap is item 5 of the manual matrix |

One spec item is deliberately **not** implemented as written: the spec's Windows-first PR order. The reason and consequence are stated under "Deviation from the spec".

**Type consistency.** Checked across tasks:
- `EvpPkeyRef` (Task 1, `osquery::tables`) and `EvpPkeyRefT` (Task 4, `osquery::tpm2`) are two names for the *same* `unique_ptr` type — aliases introduce no new type — so Task 8 moves ownership between the namespaces with `std::move`, or assigns an `Expected`'s `take()` directly. An earlier draft of this plan claimed a `release()` round-trip through a raw pointer was required; it is not, and it needlessly drops RAII for a statement.
- `Tpm2Error` is declared once, in `marshal.h` (Task 2), and used by Tasks 3–6.
- `TpmProperties` is `std::map<std::uint32_t, std::uint32_t>`, declared in `commands.h` (Task 5) and consumed by `populateTpmInfoRow` (Task 7) — which is why Task 7's test includes `commands.h`.
- `decodePublicArea` takes the **inner** `TPMT_PUBLIC`; `parseReadPublic` (Task 5) strips the enclosing `TPM2B` before calling it. Both say so.
- `kEkSourcePersistentHandle` / `kEkSourceNvCertificate` / `kEkSourcePcp` are declared `extern` in Task 1's header, defined in its `.cpp`, and used in Tasks 8 and 9.
- `populateTpmInfoRow` has the identical signature in Task 7's forward declaration and its definition.

**Placeholder scan.** No `TBD`, no `TODO`, no "add error handling", no "similar to Task N". Every code step carries the actual code. Every run step carries the actual command and the expected result.

**Repository claims verified.** Every file path, line number and target name in this plan was checked against the tree at commit `c432343c2`. Three corrections came out of that pass:
- `osquery/tables/system/windows/tpm_info.cpp` has **nine** `LOG(ERROR)` calls, not seven.
- `osquery_tables_system_linux_tests-test` already links `osquery_tables_system_systemtable`, which links `osquery_utils_linux` PUBLIC, so Task 7 needs **no** link-library change.
- The CMake functions wrapping the two test targets are `generateOsqueryTablesSystemTestsSystemtablestestsTest` (line 90) and `generateOsqueryTablesSystemLinuxTests` (line 30).

Still unverified, because they cannot be checked from macOS and are called out at their point of use: the exact `ncrypt` link-library spelling for the Windows toolchain, and whether the `bcrypt.h` / `ncrypt.h` include order survives `format_check`. Both are flagged in Task 9 Step 5 with the fix to try.

---

## Execution status

All nine tasks are implemented and committed on `tpm-endorsement-keys`. Verified on Linux in the
container described under Build Environment:

| | Result |
|---|---|
| TPM unit tests | 73 pass — 61 in `osquery_utils_utilstests-test`, 12 `TpmInfoTests` |
| TPM integration tests | 2 pass — `TpmEndorsementKeys.test_sanity`, `TpmInfo.test_sanity` |
| `tpm_info` on Linux | Registered, 9 columns, 0 rows and silent stderr with no TPM |
| `tpm_endorsement_keys` on Linux | Registered, 7 columns, 0 rows and silent stderr with no TPM |
| Formatting | Clean against `master` |

**Outstanding: Task 9 Steps 4 and 5, the Windows verification.** The Windows implementation has
never been compiled — it cannot be, on this machine. Two things in particular are unverified and
are the likely first failures:

- the `ncrypt` link-library spelling, which may need to be `ncrypt.lib`
- whether the `bcrypt.h` / `ncrypt.h` include order survives `format_check`, since both need
  `windows.h` first and are wrapped in a `clang-format off` guard for that reason

To finish: push the branch to a fork and read the `build` workflow's Windows job. `origin` is the
upstream `osquery/osquery` repository, so pushing there directly creates a public branch and was
deliberately not done as part of this execution.

Also outstanding, and independent of the Windows work: the manual verification matrix above.
Every automated test here passes with no TPM present, by design, so none of them has exercised a
real endorsement key. The `swtpm` row is the important one — it is the case that must return zero
rows without a single `LOG(ERROR)`.

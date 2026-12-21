# TPM Endorsement Key exposure in osquery (Linux + Windows)

- **Date:** 2026-09-23
- **Status:** Approved design, pending implementation plan
- **Target:** Upstream osquery (`master`)

## Context

`tpm_info` is currently Windows-only. Its spec lives at `specs/windows/tpm_info.table`,
it is registered at `specs/CMakeLists.txt:317` as `windows/tpm_info.table:windows`, and it
is implemented in `osquery/tables/system/windows/tpm_info.cpp` as a single WMI query against
`root\cimv2\Security\MicrosoftTpm:Win32_Tpm`.

`Win32_Tpm` exposes no Endorsement Key property, so the EK is additive work regardless of
platform, not a modification of the existing query. On Linux there is no TPM table of any
kind: no `/dev/tpm*` access anywhere in the tree, and no `tpm2-tss` under
`libraries/cmake/source/`.

OpenSSL is available on every platform: `osquery/core/CMakeLists.txt:116` links
`thirdparty_openssl` into `osquery_core`, which `osquery_tables_system_systemtable` links
PUBLIC. The vendored version is 3.6.3 with `OPENSSL_API_COMPAT=10101`, so both the modern
`EVP_PKEY_fromdata` path and the OpenSSL 1.1.1-era APIs compile without deprecation noise.

## Goal

Expose the TPM Endorsement Key public key on Linux and Windows, in a form an Attestation CA
can consume during device enrollment, and bring `tpm_info` to Linux with its existing columns
populated.

EK certificates are deliberately not exposed. On Linux the NV certificate is still *read*,
because it is the more reliable source of the public key (see Decisions), but only its
SubjectPublicKeyInfo is kept — the certificate itself is discarded and never reaches a column.

## Non-goals

- TPM 1.2 support. `TPM_ReadPubek` only works on unowned devices and is effectively dead.
- Exposing EK certificates in any column.
- Attestation Identity Keys, quotes, PCR values, or the measured-boot event log.
- Deriving the EK via `TPM2_CreatePrimary`. See "Decisions" below.
- Vendoring `tpm2-tss`.
- Any refactor of the Windows WMI path beyond the log-level fix noted under Error handling.

## Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Consumer | Attestation enrollment | Requires real key material (PEM SPKI), not just a fingerprint. The consumer chains to a vendor root out of band, so the certificate itself need not be exposed. |
| Destination | Upstream PR | No new third-party dependencies; privacy addressed explicitly; work split into independently reviewable PRs. |
| TPM2 access | Hand-rolled marshalling | Follows from the upstream decision. `tpm2-tss` would need a new `libraries/cmake/source` formula, an autotools-to-CMake rewrite, a third-party archive, and x86_64 + aarch64 builds, to use only its `mu`/`sys`/`tcti-device` subset. |
| EK retrieval | `TPM2_ReadPublic` on persistent handles, falling back to the NV certificate's public key | Both are cheap. `TPM2_CreatePrimary` always produces a key but needs an auth session and a `FlushContext`, and RSA derivation from the endorsement seed takes seconds on discrete TPMs — unacceptable inside osquery's query thread. |
| EK certificates | Read on Linux, never exposed | The persistent EK handles are a *provisioning convention*, not something a TPM ships with: `tpm2_createek -c 0x81010001` has to have been run, and a stock Ubuntu or RHEL host has no persisted EK (systemd-cryptenroll uses an SRK at `0x81000001`, not the EK). Vendor EK certificates, by contrast, *are* factory-provisioned in NV on most discrete TPMs, Intel PTT, and AMD fTPM. Dropping the NV read entirely would make the table return zero rows on most stock Linux installs. Reading it and keeping only the SPKI preserves coverage at no schema cost. |
| Linux `tpm_info` scope | Full column mapping | `select * from tpm_info` returning all-NULL on Linux is a bug report waiting to happen. |
| Schema shape | New `tpm_endorsement_keys` table, one row per EK | A TPM 2.0 device normally has both an RSA-2048 and an ECC-P256 EK, each with its own handle, NV index, and Windows property. `tpm_info` is single-row, so columns there would mean ~6 mostly-NULL fields that do not extend to future templates. |
| Privacy | Document and expose; gate only if asked | The EK public key is a permanent, globally unique hardware identifier — precisely what TCG designed AIK indirection to avoid exposing. Precedent for unconditional exposure exists (`shadow` exposes password hashes). Putting it in a separate table means a fleet opts in by querying it, rather than acquiring a unique hardware ID in a table everyone already runs `select *` against. The rationale goes in the PR description so the discussion happens on our terms; adding a flag later is a small additive change. |

## Schema

### New: `specs/linwin/tpm_endorsement_keys.table`

One row per Endorsement Key. Zero rows on a host with no TPM.

| Column | Type | Notes |
|---|---|---|
| `algorithm` | TEXT | `rsa` or `ecc` |
| `key_size` | INTEGER | 2048 or 256 |
| `curve` | TEXT | `P-256`; NULL for RSA |
| `handle` | TEXT | e.g. `0x81010001`; NULL on Windows, which does not expose it |
| `public_key` | TEXT | PEM SubjectPublicKeyInfo |
| `public_key_sha256` | TEXT | Hex SHA-256 of the DER SPKI |
| `source` | TEXT | `persistent_handle`, `nv_certificate`, or `pcp` |

`source` records where the key actually came from. It exposes no certificate content, but the
two Linux sources have different trust properties — one is the TPM answering for itself, the
other is a factory-provisioned credential — and an ACA may reasonably care which it got.

### Changed: `tpm_info` moves to `linwin`

`specs/windows/tpm_info.table` becomes `specs/linwin/tpm_info.table`, and the registration
at `specs/CMakeLists.txt:317` becomes `linwin/tpm_info.table:linux,windows`. No column
changes.

Linux column mapping, from `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)`:

| Column | Linux source |
|---|---|
| `manufacturer_id` | `TPM_PT_MANUFACTURER` |
| `manufacturer_name` | `TPM_PT_VENDOR_STRING_1..4`, concatenated |
| `manufacturer_version` | `TPM_PT_FIRMWARE_VERSION_1` / `_2` |
| `spec_version` | `TPM_PT_FAMILY_INDICATOR` + `TPM_PT_REVISION` |
| `product_name` | NULL — `TPM_PT_VENDOR_TPM_TYPE` is a vendor-defined integer, not the name string Windows puts here |
| `owned` | `TPM_PT_PERMANENT.ownerAuthSet` |
| `enabled` | `TPM_PT_STARTUP_CLEAR.shEnable && ehEnable` |
| `activated` | `1` whenever the TPM answers `GetCapability` |
| `physical_presence_version` | NULL — no TPM 2.0 equivalent |

`activated`, `enabled` and `owned` are TPM 1.2 vocabulary with no exact 2.0 counterpart.
The mapping above is an approximation and must be stated verbatim in the spec's column
descriptions, because it is the part someone will file a bug about.

`activated` deliberately does not map to `TPM_PT_STARTUP_CLEAR.phEnable`. Firmware on some
platforms clears the platform hierarchy before handing off to the OS, which would report
`activated = 0` for a TPM that is plainly active and usable. Answering `GetCapability` at all
is the closest honest analogue of the 1.2 active/deactivated distinction.

## Architecture

The security-critical parsing is isolated into the smallest units, and the dependency arrow
never reverses: tables depend on utils, utils never know about `Row`.

### `osquery/utils/linux/tpm2/` — files added to the existing `osquery_utils_linux` target

That target (`osquery/utils/linux/CMakeLists.txt`) already holds `dpkg/` and
`block_device/` subdirectories, so `tpm2/` joins them rather than creating a new target.
It gains a `thirdparty_openssl` link.

| File | Responsibility | Depends on |
|---|---|---|
| `marshal.h/.cpp` | `ByteReader`/`ByteWriter`: bounds-checked big-endian primitives. Every read returns a status. No raw pointer arithmetic escapes this file. | — |
| `device.h/.cpp` | RAII fd. `open()` tries `/dev/tpmrm0`, then `/dev/tpm0`. `transmit(cmd) -> response` write-alls, reads, validates the 10-byte response header, caps size at 4096, and rejects a `responseSize` that disagrees with the bytes actually read. | marshal |
| `commands.h/.cpp` | `readPublic`, `nvReadPublic`, `nvRead` (chunked), `getCapabilityTpmProperties`. Each returns `Expected<T, TPM2Error>`. | device, marshal |
| `public_area.h/.cpp` | `TPMT_PUBLIC` to `EVP_PKEY`, for `TPM_ALG_RSA` and `TPM_ALG_ECC` P-256 only. Any other algorithm is *unsupported*, not an error. | marshal, OpenSSL |
| `ek_certificate.h/.cpp` | DER EK certificate to `EVP_PKEY`, taking the SPKI and discarding everything else. Linux-only, so it lives here rather than in the shared formatter. | OpenSSL |

### Session handling

Three of the four commands require no authorization and use `TPM_ST_NO_SESSIONS (0x8001)`
with no auth area:

| Command | Code | Auth |
|---|---|---|
| `TPM2_ReadPublic` | `0x00000173` | none |
| `TPM2_NV_ReadPublic` | `0x00000169` | none |
| `TPM2_GetCapability` | `0x0000017A` | none |
| `TPM2_NV_Read` | `0x0000014E` | **one session required** |

`TPM2_NV_Read` needs `TPM_ST_SESSIONS (0x8002)` and an auth area. It is the trivial kind:
a fixed 9-byte password session — `TPM_RS_PW (0x40000009)`, zero-length nonce, zero
attributes, zero-length HMAC. No HMAC computation, no nonce tracking, no salted or bound
sessions, and no `FlushContext`. This is the single biggest reason the marshalling layer
stays small enough to review.

Auth handle for `NV_Read`: try the NV index itself first, which works when `TPMA_NV_AUTHREAD`
is set with an empty authValue — the TCG EK Credential Profile default. On
`TPM_RC_NV_AUTHORIZATION` or `TPM_RC_AUTH_UNAVAILABLE`, retry with `TPM_RH_OWNER
(0x40000001)` and an empty password. If owner auth is set on the host, both fail and that
algorithm yields no row — a legitimate outcome rather than an error. Note this path is only
reached when `ReadPublic` already missed, so on a provisioned host it never runs.

### Shared across platforms: `osquery/tables/system/tpm_ek.{hpp,cpp}`

Added to the common `source_files` list in `osquery/tables/system/CMakeLists.txt`, not
platform-gated. Holds `evpPkeyToPem()`, `spkiSha256Hex()`, and the `tpm_endorsement_keys` row
assembly. Both platforms emit byte-identical output shapes because both go through this
formatter.

### Platform tables — orchestration only

- `osquery/tables/system/windows/tpm_endorsement_keys.cpp`, with a local `bcryptBlobToPkey()`
- `osquery/tables/system/linux/tpm_endorsement_keys.cpp`
- `osquery/tables/system/linux/tpm_info.cpp`

## Data flow

### Linux `tpm_endorsement_keys`

Two candidate descriptors drive one loop:

| | RSA | ECC |
|---|---|---|
| Persistent handle | `0x81010001` | `0x81010002` |
| NV certificate index | `0x01C00002` | `0x01C0000A` |

1. Open the device. Absent or `EACCES` gives an empty result.
2. `GetCapability(TPM_PT_NV_BUFFER_MAX)` once, to size NV chunking.
3. Per candidate, try the cheap authoritative source first: `ReadPublic(handle)` to
   `TPMT_PUBLIC` to `EVP_PKEY`, giving `source = persistent_handle` and a populated `handle`.
4. Only if `ReadPublic` fails — typically `TPM_RC_HANDLE`, meaning the EK was never
   persisted — fall back to the certificate: `NV_ReadPublic(index)` for `dataSize`, chunked
   `NV_Read` to DER, then SPKI to `EVP_PKEY`. The DER is discarded immediately. This gives
   `source = nv_certificate` and a NULL `handle`.
5. Neither source yields anything: no row for that algorithm.

Because the fallback is only attempted when the primary source missed, the two are never both
live for one candidate, and there is nothing to cross-check. The earlier design needed such a
check to guarantee a row's `certificate` matched its `public_key`; with no certificate column
that failure mode no longer exists.

### Linux `tpm_info`

Open the device, run one `GetCapability(TPM_CAP_TPM_PROPERTIES)` sweep over the properties
in the mapping table above, assemble one row.

Secondary source: when `/dev/tpm*` cannot be opened but `/sys/class/tpm/tpm0/tpm_version_major`
can — it is world-readable — still emit a row carrying `spec_version` alone. This makes the
table answer "does this host have a TPM at all" without privileged access.

When neither the device nor the sysfs attribute is readable, the result is empty. That matches
the Windows behavior of returning no rows when the WMI query fails.

### Windows `tpm_endorsement_keys`

`NCryptOpenStorageProvider(MS_PLATFORM_CRYPTO_PROVIDER)`, then the two-call
size-then-buffer pattern per property:

| Property | Yields |
|---|---|
| `NCRYPT_PCP_EKPUB_PROPERTY` | `BCRYPT_RSAKEY_BLOB` |
| `NCRYPT_PCP_ECC_EKPUB_PROPERTY` | `BCRYPT_ECCKEY_BLOB` |

PCP hands over the public key directly, so Windows needs no fallback and never touches NV.
`NCRYPT_PCP_EKCERT_PROPERTY` and `NCRYPT_PCP_EKNVCERT_PROPERTY` are not read. `source` is
always `pcp` and `handle` is always NULL.

Requires `ncrypt.lib` in the Windows link libraries in `osquery/tables/system/CMakeLists.txt`.
PCP requires Windows 8 or Server 2012 and later.

## Error handling

**Absent or inaccessible hardware is not an error.** `VLOG(1)` and an empty result, never
`LOG(ERROR)`. osquery runs on a great many TPM-less hosts, and error-log spam from a table
nobody queried is a real operational complaint.

This has a consequence for existing code. `osquery/tables/system/windows/tpm_info.cpp`
currently `LOG(ERROR)`s on every failure path, including "this machine has no TPM", and this
work makes that table run on Linux where TPM-less is far more common. Those calls are
downgraded to `VLOG(1)` as part of the Linux `tpm_info` PR: targeted, justified by the
change, and not a general refactor.

Remaining cases:

- Malformed responses are rejected inside `marshal` — bounded, `VLOG(1)`, never a crash.
  A `responseSize` reported by the device is never trusted as a length.
- A non-`TPM_RC_SUCCESS` response code becomes a `TPM2Error` carrying the hex code.
- An unsupported algorithm skips its row rather than failing the query.
- Per-algorithm independence: RSA failing does not suppress the ECC row, or vice versa. A
  single-EK device simply yields one row.

## Testing

Unit tests carry the real coverage, because CI runners have no TPM.

- `osquery/utils/tests/linux/tpm2_*.cpp` — `marshal` truncation and overflow; synthetic
  `TPMT_PUBLIC` blobs for RSA and ECC built by in-test helpers; malformed public areas
  (bad `unique` size, algorithm mismatch, size fields pointing past the buffer); response
  header validation; `ek_certificate` against a self-signed DER fixture plus truncated and
  non-certificate NV payloads. Modelled on
  `osquery/tables/system/tests/linux/secureboot_certificates_tests.cpp`, which
  forward-declares its internal parser and builds blobs in-test.
  Registering these requires a new `if(DEFINED PLATFORM_LINUX)` block in
  `generateOsqueryUtilsUtilstestsTest` in `osquery/utils/CMakeLists.txt`, which currently
  has only Windows and Darwin blocks.
- `osquery/tables/system/tests/linux/tpm_info_tests.cpp` — the capability-to-column mapping
  driven by synthetic `TPMS_CAPABILITY_DATA`, since that mapping is the lossy part most
  likely to regress.
- Integration tests: `tests/integration/tables/tpm_info.cpp` moves out of the Windows block
  at `tests/integration/tables/CMakeLists.txt:345` into the common list, and a new
  `tpm_endorsement_keys.cpp` joins it. Both type-check only; `validate_rows` passes
  trivially on empty data, which is correct on a TPM-less runner.

Manual verification matrix before the PRs go out: discrete TPM (Infineon or Nuvoton),
Intel PTT, AMD fTPM, and `swtpm` in a VM. `swtpm` is the one that exercises the
no-certificate path, so it is the important one.

## PR sequencing

A `linwin` spec cannot land without implementations on both platforms, so the new table
starts Windows-only and moves to `linwin` when the Linux side arrives.

| PR | Contents | Rough size |
|---|---|---|
| 1 | `specs/windows/tpm_endorsement_keys.table`, Windows implementation, shared `tpm_ek.{hpp,cpp}`, `ncrypt.lib`, Windows-gated integration test | small |
| 2 | `osquery/utils/linux/tpm2/` plus its unit tests. No table changes — a pure library, the easiest possible review | medium |
| 3 | Linux `tpm_info`: spec move to `linwin`, capability mapping, `LOG(ERROR)` downgrade, integration test moves to the common list, mapping unit tests | medium |
| 4 | Linux `tpm_endorsement_keys`: spec move to `linwin`, Linux implementation, integration test moves to the common list | medium |

Windows first because it is smallest, self-contained, and validates the schema against a
real consumer before the larger Linux investment.

Table documentation is generated from the specs by `tools/codegen/genwebsitejson.py`, so no
separate documentation work is needed.

## Risks

| Risk | Mitigation |
|---|---|
| A maintainer asks for flag-gating on privacy grounds | The privacy rationale leads the PR 1 description. A flag is a small additive change if demanded, and the separate-table shape already means querying is the opt-in. |
| Hand-rolled marshalling is the main review objection | No sessions beyond the fixed password auth area, all reads bounds-checked in a single file, heavy unit tests with truncation and overflow corpora. |
| The dual-EK assumption is wrong on some hardware | Confirm across the manual verification matrix. The per-row schema degrades correctly either way: a single-EK device simply yields one row. |
| `NV_Read` fails where owner auth is set | Handled: index auth, then owner auth, then give up. Where `ReadPublic` already succeeded this costs nothing, since NV is only touched as a fallback. Where it did not, the algorithm yields no row. |
| A TPM with neither a persisted EK nor a provisioned certificate yields no rows | The main residual gap, and accepted per the decision to exclude `TPM2_CreatePrimary`. Most affected: VMs and `swtpm`. If it proves common on real fleet hardware, a flag-gated derivation path is a contained follow-up. |

/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cstdio>

#include <boost/algorithm/string/trim.hpp>
#include <boost/filesystem.hpp>

#include <osquery/core/tables.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/system/linux/tpm_info.h>
#include <osquery/utils/conversions/split.h>
#include <osquery/utils/conversions/tryto.h>
#include <osquery/utils/linux/tpm2/commands.h>
#include <osquery/utils/linux/tpm2/constants.h>
#include <osquery/utils/linux/tpm2/device.h>

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

namespace {

const std::string kTpmClassDirectory{"/sys/class/tpm"};

// The first fixed (PT_FIXED) and variable (PT_VAR) TPM 2.0 property tags.
constexpr std::uint32_t kTpm2PtFixed{0x100};
constexpr std::uint32_t kTpm2PtVar{0x200};

// The fixed properties tpm_info reports: TPM_PT_FAMILY_INDICATOR (0x100)
// through TPM_PT_FIRMWARE_VERSION_2 (0x10C).
constexpr std::uint32_t kTpm2PtFixedCount{13};

using tpm2::kPermanentOwnerAuthSet;
using tpm2::kPtFamilyIndicator;
using tpm2::kPtFirmwareVersion1;
using tpm2::kPtFirmwareVersion2;
using tpm2::kPtLevel;
using tpm2::kPtManufacturer;
using tpm2::kPtPermanent;
using tpm2::kPtRevision;
using tpm2::kPtStartupClear;
using tpm2::kPtVendorString1;
using tpm2::kPtVendorString4;
using tpm2::kStartupClearEhEnable;
using tpm2::kStartupClearShEnable;

/// The four bytes of a TPM 2.0 string property, without NULs and padding.
std::string propertyString(std::uint32_t value) {
  std::string text;
  for (int shift = 24; shift >= 0; shift -= 8) {
    auto c = static_cast<char>((value >> shift) & 0xFF);
    if (c != '\0') {
      text.push_back(c);
    }
  }
  return text;
}

/// The printable part of a TPM-provided string, trimmed.
std::string printable(std::string text) {
  for (auto& c : text) {
    if (c < 0x20 || c > 0x7E) {
      c = ' ';
    }
  }
  boost::algorithm::trim(text);
  return text;
}

/// Reads a small sysfs attribute, trimmed. Empty if it does not exist.
std::string readAttribute(const fs::path& path) {
  std::string content;
  if (!pathExists(path).ok() || !readFile(path, content).ok()) {
    return "";
  }
  boost::algorithm::trim(content);
  return content;
}

/// The first of `dir/name` and `dir/device/name` that exists. Kernels before
/// 4.11 put the TPM attributes under the device, newer ones under the class
/// device (with links under the device kept for tpm0).
fs::path attributePath(const fs::path& dir, const std::string& name) {
  auto path = dir / name;
  if (pathExists(path).ok()) {
    return path;
  }
  return dir / "device" / name;
}

void genTpm2Info(const std::string& name, Row& row) {
  // Tpm2Device uses the kernel's resource manager (/dev/tpmrmN, Linux 4.12+),
  // never /dev/tpmN, which only one process may hold open at a time.
  auto device = tpm2::Tpm2Device::open(name);
  if (device.isError()) {
    VLOG(1) << "tpm_info: cannot open " << name << ": "
            << device.getError().getMessage();
    return;
  }

  tpm2::TpmProperties properties;
  auto status = tpm2::getCapabilityProperties(
      device.get(), kTpm2PtFixed, kTpm2PtFixedCount, properties);
  // A TPM that just failed a request, or sent a malformed response, isn't
  // sent another; the state columns then stay empty.
  if (!status.isError()) {
    status =
        tpm2::getCapabilityProperties(device.get(), kTpm2PtVar, 2, properties);
  }

  // Properties from responses that parsed before a failure are still the
  // TPM's own values, so they are reported; the columns they don't cover stay
  // empty.
  if (status.isError()) {
    VLOG(1) << "tpm_info: cannot read all the properties of " << name << ": "
            << status.getError().getMessage();
  }
  tpm2PropertiesToRow(properties, row);
}

void genTpm12Info(const fs::path& dir, const fs::path& caps, Row& row) {
  tpm12CapsToRow(readAttribute(caps), row);

  for (const auto& column :
       std::map<std::string, std::string>{{"enabled", "enabled"},
                                          {"active", "activated"},
                                          {"owned", "owned"}}) {
    auto value = readAttribute(attributePath(dir, column.first));
    if (value == "0" || value == "1") {
      row[column.second] = value;
    }
  }
}

} // namespace

void tpm2PropertiesToRow(const tpm2::TpmProperties& properties, Row& row) {
  auto const get = [&properties](std::uint32_t tag, std::uint32_t& value) {
    auto it = properties.find(tag);
    if (it == properties.end()) {
      return false;
    }
    value = it->second;
    return true;
  };

  std::uint32_t family = 0;
  std::uint32_t level = 0;
  std::uint32_t revision = 0;
  if (get(kPtFamilyIndicator, family) && get(kPtLevel, level) &&
      get(kPtRevision, revision)) {
    // The format Windows reports, e.g. "2.0, 0, 1.59".
    char text[64];
    std::snprintf(text,
                  sizeof(text),
                  "%s, %u, %u.%02u",
                  printable(propertyString(family)).c_str(),
                  level,
                  revision / 100,
                  revision % 100);
    row["spec_version"] = text;
  }

  std::uint32_t manufacturer = 0;
  if (get(kPtManufacturer, manufacturer)) {
    row["manufacturer_id"] = INTEGER(manufacturer);
    row["manufacturer_name"] = printable(propertyString(manufacturer));
  }

  std::string vendor;
  for (auto tag = kPtVendorString1; tag <= kPtVendorString4; ++tag) {
    std::uint32_t value = 0;
    if (get(tag, value)) {
      vendor += propertyString(value);
    }
  }
  row["product_name"] = printable(vendor);

  std::uint32_t firmware1 = 0;
  std::uint32_t firmware2 = 0;
  if (get(kPtFirmwareVersion1, firmware1) &&
      get(kPtFirmwareVersion2, firmware2)) {
    // The format Windows reports: the two 32-bit words as four 16-bit parts.
    char text[48];
    std::snprintf(text,
                  sizeof(text),
                  "%u.%u.%u.%u",
                  firmware1 >> 16,
                  firmware1 & 0xFFFF,
                  firmware2 >> 16,
                  firmware2 & 0xFFFF);
    row["manufacturer_version"] = text;
  }

  // TPM 2.0 has no separate enable and activate steps. Report the TPM as
  // enabled and activated when its storage and endorsement hierarchies are.
  std::uint32_t startup_clear = 0;
  if (get(kPtStartupClear, startup_clear)) {
    auto const enabled = (startup_clear & kStartupClearShEnable) != 0 &&
                         (startup_clear & kStartupClearEhEnable) != 0;
    row["enabled"] = INTEGER(enabled ? 1 : 0);
    row["activated"] = INTEGER(enabled ? 1 : 0);
  }

  std::uint32_t permanent = 0;
  if (get(kPtPermanent, permanent)) {
    row["owned"] = INTEGER((permanent & kPermanentOwnerAuthSet) != 0 ? 1 : 0);
  }
}

void tpm12CapsToRow(const std::string& caps, Row& row) {
  // Written by the kernel's caps_show:
  //   Manufacturer: 0x49465800
  //   TCG version: 1.2
  //   Firmware version: 3.17
  for (const auto& line : split(caps, "\n")) {
    auto const colon = line.find(':');
    if (colon == std::string::npos) {
      continue;
    }
    auto key = line.substr(0, colon);
    auto value = line.substr(colon + 1);
    boost::algorithm::trim(key);
    boost::algorithm::trim(value);

    if (key == "Manufacturer") {
      auto id = tryTo<std::uint32_t>(value, 16);
      if (id.isValue()) {
        row["manufacturer_id"] = INTEGER(id.get());
        row["manufacturer_name"] = printable(propertyString(id.get()));
      }
    } else if (key == "TCG version") {
      row["spec_version"] = value;
    } else if (key == "Firmware version") {
      row["manufacturer_version"] = value;
    }
  }
}

QueryData genTpmInfo(QueryContext& context) {
  QueryData results;

  boost::system::error_code ec;
  fs::directory_iterator it(kTpmClassDirectory, ec);
  if (ec) {
    // No TPM driver loaded, or no TPM.
    return results;
  }

  for (; it != fs::directory_iterator(); it.increment(ec)) {
    if (ec) {
      break;
    }
    auto const name = it->path().filename().string();
    if (name.rfind("tpm", 0) != 0 || name.size() == 3) {
      continue;
    }

    Row row;
    row["device"] = name;
    auto const dir = it->path();
    auto const caps = attributePath(dir, "caps");
    if (pathExists(caps).ok()) {
      // Only TPM 1.2 devices have a caps attribute.
      genTpm12Info(dir, caps, row);
    } else {
      // The fallback for when /dev/tpmrmN can't be read. genTpm2Info replaces
      // it with the full version (e.g. "2.0, 0, 1.83") when it can.
      if (readAttribute(dir / "tpm_version_major") == "2") {
        row["spec_version"] = "2.0";
      }
      genTpm2Info(name, row);
    }

    auto ppi = readAttribute(dir / "ppi" / "version");
    if (ppi.empty()) {
      ppi = readAttribute(dir / "device" / "ppi" / "version");
    }
    row["physical_presence_version"] = ppi;

    results.push_back(std::move(row));
  }

  return results;
}

} // namespace tables
} // namespace osquery

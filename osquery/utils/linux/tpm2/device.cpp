/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <iomanip>
#include <sstream>

#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

#include <osquery/utils/linux/tpm2/constants.h>
#include <osquery/utils/linux/tpm2/device.h>

namespace osquery::tpm2 {

namespace {

/// Write the whole buffer, retrying on EINTR. A short write to a TPM character
/// device is not meaningful: the driver takes one complete command or nothing.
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

std::vector<std::string> listTpmDevices(const std::string& class_dir) {
  std::vector<std::string> devices;

  auto* dir = ::opendir(class_dir.c_str());
  if (dir == nullptr) {
    return devices;
  }

  while (const auto* entry = ::readdir(dir)) {
    const std::string name{entry->d_name};
    if (!resourceManagerPath(name).empty()) {
      devices.push_back(name);
    }
  }

  ::closedir(dir);

  std::sort(devices.begin(), devices.end());

  return devices;
}

std::string resourceManagerPath(const std::string& device_name) {
  const std::string prefix{"tpm"};
  if (device_name.size() <= prefix.size() ||
      device_name.compare(0, prefix.size(), prefix) != 0) {
    return "";
  }

  const auto number = device_name.substr(prefix.size());
  const auto all_digits =
      std::all_of(number.begin(), number.end(), [](unsigned char c) {
        return std::isdigit(c) != 0;
      });
  if (!all_digits) {
    return "";
  }

  return "/dev/tpmrm" + number;
}

Expected<Tpm2Device, Tpm2Error> Tpm2Device::open(
    const std::string& device_name) {
  const auto path = resourceManagerPath(device_name);
  if (path.empty()) {
    return createError(Tpm2Error::DeviceUnavailable)
           << "Not a TPM device name: " << device_name;
  }

  const auto fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    return createError(Tpm2Error::DeviceUnavailable)
           << "Failed to open " << path << ": " << std::strerror(errno);
  }

  return Tpm2Device(fd);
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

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

/// Write one command. The kernel driver takes a whole command in one write, and
/// would take anything written after a short write as a new command, so a
/// short write is a failure.
Expected<Success, Tpm2Error> writeCommand(
    int fd, const std::vector<std::uint8_t>& command) {
  ssize_t written{0};
  do {
    written = ::write(fd, command.data(), command.size());
  } while (written < 0 && errno == EINTR);

  if (written < 0) {
    return createError(Tpm2Error::TransmitFailed)
           << "Failed to write the TPM command: " << std::strerror(errno);
  }

  if (static_cast<std::size_t>(written) != command.size()) {
    return createError(Tpm2Error::TransmitFailed)
           << "Short write to the TPM: " << written << " of " << command.size()
           << " bytes";
  }

  return Success{};
}

} // namespace

Expected<Tpm2Response, Tpm2Error> parseResponse(
    const std::vector<std::uint8_t>& raw, std::uint16_t command_tag) {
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

  // A TPM answers a failed command with TPM_ST_NO_SESSIONS whatever its tag,
  // so only a successful response has to match the command.
  if (tag != command_tag) {
    return createError(Tpm2Error::MalformedResponse)
           << "TPM response tag " << tag << " does not match the command's "
           << command_tag;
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

  std::uint16_t command_tag{0};
  if (!ByteReader(command).readU16(command_tag)) {
    return createError(Tpm2Error::TransmitFailed)
           << "TPM command is shorter than its tag";
  }

  auto written = writeCommand(fd_, command);
  if (written.isError()) {
    return written.takeError();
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

  return parseResponse(buffer, command_tag);
}

} // namespace osquery::tpm2

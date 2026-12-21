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
    device.h
    public_area.h
    commands.h
    ek_certificate.h
  )

  # Deliberately a separate target from osquery_utils_linux, which PUBLIC-links
  # osquery_filesystem and so drags in osquery_core and the extensions
  # interface. The TPM client needs none of that, and keeping it out is what
  # lets a minimal test executable link it.
  add_osquery_library(osquery_utils_linux_tpm2 EXCLUDE_FROM_ALL
    ${public_header_files}

    marshal.cpp
    device.cpp
    public_area.cpp
    commands.cpp
    ek_certificate.cpp
  )

  target_link_libraries(osquery_utils_linux_tpm2 PUBLIC
    osquery_cxx_settings
    osquery_utils_expected
    thirdparty_openssl
  )

  generateIncludeNamespace(osquery_utils_linux_tpm2 "osquery/utils/linux/tpm2" "FILE_ONLY" ${public_header_files})
endfunction()

osqueryUtilsLinuxTpm2Main()

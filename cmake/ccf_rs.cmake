# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

set(CCF_RS_DIR "${CCF_DIR}/src/rust")
set(CCF_RS_MANIFEST_PATH "${CCF_RS_DIR}/Cargo.toml")
set(CCF_RS_PACKAGE "ccf-rs")
set(CCF_RS_LIB "libccf_rs.a")
set(CCF_RS_LIB_BUILD_PATH "${CMAKE_BINARY_DIR}/${CCF_RS_LIB}")
set(CCF_RS_CARGO_TARGET_DIR "${CMAKE_BINARY_DIR}/cargo/build")
set(CCF_RS_COMBINED_OBJECT "${CCF_RS_CARGO_TARGET_DIR}/ccf_rs_combined.o")

# The TEE Attestation Verifier (tav), which verifies Intel TDX quotes,
# is its own repository, checked out beside this one. src/rust/Cargo.toml names
# the same location for its tdx-tav dependency.
#
# It is not upstream's 3rdparty/internal/tee-attestation-verification, which is
# also called TAV and verifies SEV-SNP reports. The two share the tav_ prefix and
# the <tav/...> include directory, but no symbol and no header: ours is only
# <tav/tav.h>. Cargo refuses to build ccf-rs if they ever define the same symbol.
get_filename_component(
  TAV_DIR
  "${CCF_DIR}/../tee-attestation-verifier"
  ABSOLUTE
)
if(NOT EXISTS "${TAV_DIR}/crates/tav-ffi/Cargo.toml")
  message(
    FATAL_ERROR
    "tav not found at ${TAV_DIR}. Clone tee-attestation-verifier "
    "into the directory that contains this CCF checkout."
  )
endif()

# The commit of tav that this version of CCF is tested with. To build with
# another one, or with a copy that has no git history, set TAV_COMMIT to that
# commit or to an empty string.
set(
  TAV_COMMIT
  "6b82bb452d4c9f685a0927368df97a78e0efdd80"
  CACHE STRING
  "Commit of tav to require, or empty to accept any"
)
if(TAV_COMMIT)
  execute_process(
    COMMAND
      git -c safe.directory=* -C "${TAV_DIR}" describe --always --dirty
      --abbrev=40 --exclude=*
    OUTPUT_VARIABLE TAV_FOUND
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
  )
  if(NOT TAV_FOUND STREQUAL TAV_COMMIT)
    message(
      FATAL_ERROR
      "${TAV_DIR} is at commit '${TAV_FOUND}', but this version of CCF needs "
      "tav ${TAV_COMMIT}. Check out that commit, or set -DTAV_COMMIT."
    )
  endif()
endif()

find_program(CARGO NAMES cargo REQUIRED)
find_program(RUSTC NAMES rustc REQUIRED)

# Multi-config generators (Visual Studio, Xcode, Ninja Multi-Config) choose the
# build type at build time, but Cargo profile selection happens at configure
# time. Reject them so the Rust library is never silently built with the wrong
# profile.
if(CMAKE_CONFIGURATION_TYPES)
  message(
    FATAL_ERROR
    "Multi-config generators are not supported for the Rust ccf-rs build. "
    "Use a single-config generator (e.g. -GNinja) and set CMAKE_BUILD_TYPE instead."
  )
endif()

# Map CMAKE_BUILD_TYPE to a Cargo profile. Debug uses the Cargo dev profile for
# faster compilation; all other build types use the release profile with LTO.
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
  set(CCF_RS_CARGO_PROFILE_FLAG "")
  set(CCF_RS_CARGO_PROFILE_DIR "debug")
  set(CCF_RS_CARGO_PROFILE_NAME "dev")
else()
  set(CCF_RS_CARGO_PROFILE_FLAG "--release")
  set(CCF_RS_CARGO_PROFILE_DIR "release")
  set(CCF_RS_CARGO_PROFILE_NAME "release")
endif()

message(
  STATUS
  "Rust ccf-rs: CMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE} -> Cargo profile '${CCF_RS_CARGO_PROFILE_NAME}'"
)

# This path depends on Cargo's default host-layout target/<profile> path. CMake
# intentionally reruns Cargo and lets Cargo decide whether the Rust inputs are dirty.
set(
  CCF_RS_CARGO_LIB_PATH
  "${CCF_RS_CARGO_TARGET_DIR}/${CCF_RS_CARGO_PROFILE_DIR}/${CCF_RS_LIB}"
)

# Reproducible builds: remap absolute paths in the binary. RUSTFLAGS applies to
# all crates, including dependencies.
set(
  CCF_RS_RUSTFLAGS
  "--remap-path-prefix=${CCF_DIR}=CCF --remap-path-prefix=$ENV{HOME}/.cargo=CARGO"
)

add_custom_target(
  cargo-build_ccf_rs
  BYPRODUCTS "${CCF_RS_LIB_BUILD_PATH}" "${CCF_RS_COMBINED_OBJECT}"
  COMMAND "${CMAKE_COMMAND}" -E make_directory "${CCF_RS_CARGO_TARGET_DIR}"
  COMMAND
    "${CMAKE_COMMAND}" -E env --unset=CARGO_BUILD_TARGET
    "RUSTFLAGS=${CCF_RS_RUSTFLAGS}" "CARGO_NET_RETRY=10" "CARGO_HTTP_TIMEOUT=60"
    "CC=${CMAKE_C_COMPILER}" "CXX=${CMAKE_CXX_COMPILER}" "AR=${CMAKE_AR}"
    "CARGO_BUILD_RUSTC=${RUSTC}" "${CARGO}" build --lib --package
    "${CCF_RS_PACKAGE}" --manifest-path "${CCF_RS_MANIFEST_PATH}" --target-dir
    "${CCF_RS_CARGO_TARGET_DIR}" ${CCF_RS_CARGO_PROFILE_FLAG} --locked
  COMMAND
    "${CMAKE_CXX_COMPILER}" -r -nostdlib -Wl,--whole-archive
    "${CCF_RS_CARGO_LIB_PATH}" -Wl,--no-whole-archive -o
    "${CCF_RS_COMBINED_OBJECT}"
  # Rust static libraries each contain the Rust runtime. Combine ccf-rs into a
  # single object, then keep only its C ABI symbols global so a Rust application
  # can link its own runtime without duplicate symbols.
  COMMAND
    "${CMAKE_OBJCOPY}" --wildcard "--keep-global-symbol=tav_*"
    "${CCF_RS_COMBINED_OBJECT}"
  COMMAND
    "${CMAKE_COMMAND}" "-DNM=${CMAKE_NM}" "-DOBJECT=${CCF_RS_COMBINED_OBJECT}"
    -P "${CCF_DIR}/cmake/verify_ccf_rs_exports.cmake"
  COMMAND "${CMAKE_COMMAND}" -E rm -f "${CCF_RS_LIB_BUILD_PATH}"
  COMMAND
    "${CMAKE_AR}" qc "${CCF_RS_LIB_BUILD_PATH}" "${CCF_RS_COMBINED_OBJECT}"
  COMMAND "${CMAKE_RANLIB}" "${CCF_RS_LIB_BUILD_PATH}"
  WORKING_DIRECTORY "${CCF_RS_DIR}"
  DEPENDS
    "${CCF_RS_MANIFEST_PATH}"
    "${CCF_RS_DIR}/Cargo.lock"
    "${CCF_RS_DIR}/rust-toolchain.toml"
    "${CCF_DIR}/3rdparty/internal/tee-attestation-verification/ffi/Cargo.toml"
    "${TAV_DIR}/Cargo.toml"
    "${TAV_DIR}/crates/tav-ffi/Cargo.toml"
  COMMENT
    "Building ${CCF_RS_PACKAGE} Rust static library (Cargo profile: ${CCF_RS_CARGO_PROFILE_NAME})"
  USES_TERMINAL
  VERBATIM
)

add_library(ccf_rs INTERFACE)
target_link_libraries(
  ccf_rs
  INTERFACE
    $<BUILD_INTERFACE:${CCF_RS_LIB_BUILD_PATH}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_PREFIX}/lib/${CCF_RS_LIB}>
    ssl
    crypto
)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_link_libraries(
    ccf_rs
    INTERFACE ${CMAKE_THREAD_LIBS_INIT} ${CMAKE_DL_LIBS} m
  )
endif()
add_dependencies(ccf_rs cargo-build_ccf_rs)

install(FILES "${CCF_RS_LIB_BUILD_PATH}" DESTINATION lib)
install(TARGETS ccf_rs EXPORT ccf)

cmake_minimum_required(VERSION 3.16)
project(r09_fuzzy_image_ffi_harness LANGUAGES C CXX)

set(CLAMAV_SOURCE_ROOT "" CACHE PATH "Read-only frozen R5 source root")
set(CLAMAV_BUILD_ROOT "" CACHE PATH "Existing frozen R5 Linux Release build root")
if(NOT IS_DIRECTORY "${CLAMAV_SOURCE_ROOT}/libclamav" OR
   NOT IS_DIRECTORY "${CLAMAV_BUILD_ROOT}/libclamav")
    message(FATAL_ERROR "Set CLAMAV_SOURCE_ROOT and CLAMAV_BUILD_ROOT to the frozen R5 paths")
endif()

add_executable(r09_fuzzy_image_ffi_harness r09_fuzzy_image_ffi_harness.c)
set_property(TARGET r09_fuzzy_image_ffi_harness PROPERTY LINKER_LANGUAGE CXX)
target_include_directories(r09_fuzzy_image_ffi_harness PRIVATE
    "${CLAMAV_SOURCE_ROOT}"
    "${CLAMAV_SOURCE_ROOT}/libclamav"
    "${CLAMAV_SOURCE_ROOT}/common"
    "${CLAMAV_SOURCE_ROOT}/libclammspack/mspack"
    "${CLAMAV_SOURCE_ROOT}/libclamunrar_iface"
    "${CLAMAV_SOURCE_ROOT}/libclamav_rust"
    "${CLAMAV_BUILD_ROOT}/libclamav"
    "${CLAMAV_BUILD_ROOT}"
    /usr/include/libxml2
    /usr/include/json-c
)
target_compile_definitions(r09_fuzzy_image_ffi_harness PRIVATE
    CLAMAV_LARGE_FILE_DEFAULTS=1
    HAVE_CONFIG_H
    HAVE_UNRAR
    THIS_IS_LIBCLAMAV
    clamav_staticLIB
)
target_link_options(r09_fuzzy_image_ffi_harness PRIVATE
    "-Wl,-rpath,${CLAMAV_BUILD_ROOT}/libclammspack"
)
target_link_libraries(r09_fuzzy_image_ffi_harness PRIVATE
    "${CLAMAV_BUILD_ROOT}/libclamav/libclamav_static.a"
    /usr/lib/x86_64-linux-gnu/librt.a
    m
    "${CLAMAV_BUILD_ROOT}/libclammspack/libclammspack.so.0.8.0"
    "${CLAMAV_BUILD_ROOT}/x86_64-unknown-linux-gnu/release/libclamav_rust.a"
    /usr/lib/x86_64-linux-gnu/libssl.so
    /usr/lib/x86_64-linux-gnu/libcrypto.so
    /usr/lib/x86_64-linux-gnu/libz.so
    /usr/lib/x86_64-linux-gnu/libbz2.so
    /usr/lib/x86_64-linux-gnu/libpcre2-8.so
    /usr/lib/x86_64-linux-gnu/libxml2.so
    /usr/lib/x86_64-linux-gnu/libjson-c.so
    "${CLAMAV_BUILD_ROOT}/libclamunrar_iface/libclamunrar_iface_static.a"
    "${CLAMAV_BUILD_ROOT}/libclamunrar/libclamunrar_static.a"
    c
    dl
    m
)

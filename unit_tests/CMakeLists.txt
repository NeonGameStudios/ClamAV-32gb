# Copyright (C) 2020-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

#
# Decrypt test files
#
add_subdirectory( input )

if(WIN32)
    add_definitions(-DWIN32_LEAN_AND_MEAN)
    add_definitions(-D_CRT_SECURE_NO_WARNINGS)
    add_definitions(-D_CRT_SECURE_NO_DEPRECATE)
    add_definitions(-D_CRT_NONSTDC_NO_DEPRECATE)

    # Windows compatibility headers
    include_directories(${CMAKE_SOURCE_DIR}/win32/compat)
endif()


if (ENABLE_UNRAR)
    add_definitions(-DHAVE_UNRAR)
endif()


add_definitions(-DTHIS_IS_LIBCLAMAV)

#
# Programs used by tests
#

# preprocessor defines for test programs
if(WIN32)
    file(TO_NATIVE_PATH ${CMAKE_CURRENT_BINARY_DIR} OBJDIR)
    string(REPLACE "\\" "\\\\" OBJDIR ${OBJDIR})
    file(TO_NATIVE_PATH ${CMAKE_CURRENT_SOURCE_DIR} SRCDIR)
    string(REPLACE "\\" "\\\\" SRCDIR ${SRCDIR})
else()
    set(OBJDIR ${CMAKE_CURRENT_BINARY_DIR})
    set(SRCDIR ${CMAKE_CURRENT_SOURCE_DIR})
endif()

if(ENABLE_APP)
    # check_fpu_endian is used by the clamscan tests
    add_executable(check_fpu_endian)
    target_sources(check_fpu_endian
        PRIVATE
            checks.h
            check_fpu_endian.c)
    target_link_libraries(check_fpu_endian
        PRIVATE
            ClamAV::libclamav
            libcheck::check)
    if(ENABLE_SHARED_LIB)
        target_link_libraries(check_fpu_endian
            PRIVATE
                ClamAV::libunrar_iface_iface)
    else()
        if (ENABLE_UNRAR)
            target_link_libraries(check_fpu_endian
                PRIVATE
                    ClamAV::libunrar_iface_static)
            endif()
    endif()
    if(LLVM_FOUND)
        target_link_directories( check_fpu_endian PUBLIC ${LLVM_LIBRARY_DIRS} )
        target_link_libraries( check_fpu_endian PUBLIC ${LLVM_LIBRARIES} )
    endif()
    target_include_directories(check_fpu_endian PRIVATE ${PROJECT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/libclamav ${CMAKE_BINARY_DIR})
    target_compile_definitions(check_fpu_endian PUBLIC OBJDIR="${OBJDIR}" SRCDIR="${SRCDIR}")

    # check_clamd is used by the clamd tests
    add_executable(check_clamd)
    add_dependencies(check_clamd tgt_clamd_test_inputs)
    target_sources(check_clamd
        PRIVATE
            check_clamd.c
            checks.h
            ${PROJECT_SOURCE_DIR}/clamd/largefile_admission.c
            ${PROJECT_SOURCE_DIR}/clamd/largefile_admission.h)
    target_link_libraries(check_clamd
        PRIVATE
            ClamAV::libclamav
            ClamAV::common
            libcheck::check)
    if(ENABLE_SHARED_LIB)
        target_link_libraries(check_clamd
            PRIVATE
                ClamAV::libunrar_iface_iface)
    else()
        if (ENABLE_UNRAR)
            target_link_libraries(check_clamd
                PRIVATE
                    ClamAV::libunrar_iface_static)
        endif()
    endif()
    if(LLVM_FOUND)
        target_link_directories( check_clamd PUBLIC ${LLVM_LIBRARY_DIRS} )
        target_link_libraries( check_clamd PUBLIC ${LLVM_LIBRARIES} )
    endif()
    target_include_directories(check_clamd PRIVATE ${PROJECT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/libclamav ${PROJECT_SOURCE_DIR}/clamd ${CMAKE_BINARY_DIR})
    target_compile_definitions(check_clamd PUBLIC OBJDIR="${OBJDIR}" SRCDIR="${SRCDIR}")
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_compile_definitions(check_clamd PRIVATE CLAMAV_TEST_LARGEFILE_IO_WRAP)
        target_link_options(check_clamd PRIVATE "-Wl,--wrap=fclose")
    endif()
endif()

#
# Test executables
#
# Tiny direct-cache observer cases. Separate translation units and disabled LTO
# preserve the syscall wrapper boundary. No scanner or large fixture is used.
# Missing build-header support is SKIPPED, never a supported positive pass;
# runtime denial/unavailability on a supported build fails the real-query case.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
   CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$" AND
   CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang)$")
    add_executable(check_ram_db_load_attestation
        check_ram_db_load_attestation.c
        ${PROJECT_SOURCE_DIR}/clamscan/ram_db_load_attestation.c
        ${PROJECT_SOURCE_DIR}/clamscan/ram_db_load_attestation.h)
    target_include_directories(check_ram_db_load_attestation PRIVATE
        ${PROJECT_SOURCE_DIR}/clamscan)
    target_link_libraries(check_ram_db_load_attestation PRIVATE OpenSSL::Crypto)
    add_test(NAME ram_db_load_attestation COMMAND check_ram_db_load_attestation)
    set_tests_properties(ram_db_load_attestation PROPERTIES
        TIMEOUT 30 RUN_SERIAL TRUE LABELS "ram;database;attestation")

    add_executable(check_ram_cache_observer
        check_ram_cache_observer.c
        ${PROJECT_SOURCE_DIR}/libclamav/ram_cache_observer.c)
    target_include_directories(check_ram_cache_observer PRIVATE
        ${CMAKE_BINARY_DIR} ${PROJECT_SOURCE_DIR}/libclamav)
    set_target_properties(check_ram_cache_observer PROPERTIES
        INTERPROCEDURAL_OPTIMIZATION FALSE)
    target_compile_options(check_ram_cache_observer PRIVATE "-fno-lto")
    target_link_options(check_ram_cache_observer PRIVATE "-fno-lto" "-Wl,--wrap=syscall")
    add_test(NAME ram_cache_observer COMMAND check_ram_cache_observer)
    set_tests_properties(ram_cache_observer PROPERTIES
        TIMEOUT 30 RUN_SERIAL TRUE SKIP_RETURN_CODE 77
        LABELS "ram;native;cache-observation")
endif()

# R28 source-only standalone ROI harness ports. These explicit build targets are
# excluded from the default build and are NOT registered as runnable CTests.
# Native startup pipes/ACK and retained-custody quarantine exit86 require a
# reviewed, source-bound external runner after the testing hold is lifted.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
   CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$" AND
   CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang)$")
    function(add_ram_owned_harness name)
        add_executable(${name} EXCLUDE_FROM_ALL
            ${name}.c
            ram_owned_startup.h
            ${PROJECT_SOURCE_DIR}/libclamav/ram_owned_input.c
            ${PROJECT_SOURCE_DIR}/libclamav/ram_cache_observer.c
            ${PROJECT_SOURCE_DIR}/libclamav/ram_swap_check.c)
        target_include_directories(${name} PRIVATE
            ${CMAKE_BINARY_DIR} ${PROJECT_SOURCE_DIR}/libclamav)
        target_compile_definitions(${name} PRIVATE _FILE_OFFSET_BITS=64)
        set_target_properties(${name} PROPERTIES
            INTERPROCEDURAL_OPTIMIZATION FALSE UNITY_BUILD FALSE)
        target_compile_options(${name} PRIVATE "-fno-lto")
        target_link_options(${name} PRIVATE "-fno-lto")
        foreach(roi_wrap IN LISTS ARGN)
            target_link_options(${name} PRIVATE "-Wl,--wrap=${roi_wrap}")
        endforeach()
        target_link_libraries(${name} PRIVATE OpenSSL::Crypto Threads::Threads ZLIB::ZLIB)
    endfunction()
    add_ram_owned_harness(check_ram_owned_admission
        cli_ram_cache_observe close fallocate fallocate64 pread pread64)
    add_ram_owned_harness(check_ram_owned_range
        cli_ram_cache_observe close pread pread64 EVP_DigestUpdate crc32
        EVP_MD_CTX_new EVP_md5 EVP_DigestFinal_ex EVP_sha1
        pthread_mutex_unlock pthread_mutex_trylock)
    add_ram_owned_harness(check_ram_owned_transform
        cli_ram_cache_observe close pread pread64 pwrite pwrite64
        ftruncate ftruncate64 pthread_mutex_unlock pthread_mutex_init
        pthread_mutex_destroy EVP_DigestUpdate)
    # Transport-only probe: no fixture, scanner, automatic build or CTest run.
    # A separately reviewed parent must drive bounded positive/negative cases.
    add_executable(check_ram_owned_startup EXCLUDE_FROM_ALL
        check_ram_owned_startup.c ram_owned_startup.h)
    target_compile_definitions(check_ram_owned_startup PRIVATE _FILE_OFFSET_BITS=64)
    set_target_properties(check_ram_owned_startup PROPERTIES
        INTERPROCEDURAL_OPTIMIZATION FALSE UNITY_BUILD FALSE)
    target_compile_options(check_ram_owned_startup PRIVATE "-fno-lto")
    target_link_options(check_ram_owned_startup PRIVATE "-fno-lto")

    # Runtime-only direct-alias ageing check. It must be launched as a
    # nonroot child of PID 1 by an externally bounded Linux control; do not
    # register it with CTest or include it in the default build.
    if(ENABLE_STATIC_LIB)
        add_executable(check_consumed_fmap_aging EXCLUDE_FROM_ALL
            check_consumed_fmap_aging.c)
        target_include_directories(check_consumed_fmap_aging PRIVATE
            ${CMAKE_BINARY_DIR} ${PROJECT_SOURCE_DIR}/libclamav)
        target_compile_definitions(check_consumed_fmap_aging PRIVATE
            _FILE_OFFSET_BITS=64)
        set_target_properties(check_consumed_fmap_aging PROPERTIES
            INTERPROCEDURAL_OPTIMIZATION FALSE UNITY_BUILD FALSE)
        target_compile_options(check_consumed_fmap_aging PRIVATE "-fno-lto")
        target_link_options(check_consumed_fmap_aging PRIVATE
            "-fno-lto" "-Wl,--wrap=madvise" "-Wl,--wrap=mmap")
        target_link_libraries(check_consumed_fmap_aging PRIVATE
            ClamAV::libclamav_static)
    endif()
endif()

add_executable(check_clamav)
target_sources(check_clamav
    PRIVATE
        checks.h
        check_bytecode.c
        check_clamav.c
        check_disasm.c
        check_htmlnorm.c
        check_jsnorm.c
        check_matchers.c
        check_regex.c
        check_str.c
        check_uniq.c
        ${PROJECT_SOURCE_DIR}/common/actions.c
        ${PROJECT_SOURCE_DIR}/common/misc.c
        ${PROJECT_SOURCE_DIR}/common/output.c
        ${PROJECT_SOURCE_DIR}/common/optparser.c
        ${PROJECT_SOURCE_DIR}/common/getopt.c)
target_link_libraries(check_clamav
    PRIVATE
        libcheck::check)
if(ENABLE_STATIC_LIB)
    # The unit tests exercise private parser entry points that are deliberately
    # hidden from libclamav's shared-library export set.  Prefer the static
    # target whenever it is available so shared+static test builds use the
    # same complete implementation as static-only test builds.
    target_link_libraries(check_clamav PRIVATE ClamAV::libclamav_static)
else()
    target_link_libraries(check_clamav PRIVATE ClamAV::libclamav)
endif()
if (ENABLE_UNRAR)
    if(ENABLE_SHARED_LIB)
        target_link_libraries(check_clamav
            PRIVATE
                ClamAV::libunrar_iface_iface)
    else()
        if (ENABLE_UNRAR)
            target_link_libraries(check_clamav
                PRIVATE
                    ClamAV::libunrar_iface_static)
        endif()
    endif()
endif()

if(LLVM_FOUND)
    target_link_directories( check_clamav PUBLIC ${LLVM_LIBRARY_DIRS} )
    target_link_libraries( check_clamav PUBLIC ${LLVM_LIBRARIES} )
endif()
target_include_directories(check_clamav PRIVATE ${PROJECT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/libclamav ${PROJECT_SOURCE_DIR}/common ${CMAKE_BINARY_DIR})
target_compile_definitions(check_clamav PUBLIC OBJDIR="${OBJDIR}" SRCDIR="${SRCDIR}")

# A targeted check_clamav build must carry the complete decrypted fixture set.
# Without this dependency, a fresh build can omit optional-backend fixtures
# even though the corresponding backend is enabled, making the harness fail
# before it reaches any library assertions.
add_dependencies(check_clamav tgt_clamd_test_inputs)
add_dependencies(check_clamav tgt_largefile_onenote_late_fixture)
# The AutoIt map and corpus cases read generated EA05/EA06 fixtures too.
# Their ALL target is not built when check_clamav is requested directly.
add_dependencies(check_clamav tgt_largefile_autoit_fixtures)

# Exercise the decompressor-construction failure contract with the exact
# external call sites used by libclamav. GNU ld's --wrap is deliberately
# limited to the Linux static-library test shape used by the sanitizer and
# supported-Linux qualification jobs; shared-library callers bind internally
# and cannot be fault-injected from this executable.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND ENABLE_STATIC_LIB)
    target_compile_definitions(check_clamav PRIVATE
        CLAMAV_TEST_MSPACK_CONSTRUCTOR_WRAP
        CLAMAV_TEST_FMAP_NEW_WRAP
        CLAMAV_TEST_FFI_ERROR_WRAP
        CLAMAV_TEST_MALLOC_WRAP
        CLAMAV_TEST_JSON_WRAP
        CLAMAV_TEST_JS_IO_WRAP
        CLAMAV_TEST_LSEEK_WRAP
        CLAMAV_TEST_MSXML_READER_WRAP
        CLAMAV_TEST_7Z_EXTRACT_WRAP
        CLAMAV_TEST_BYTECODE_CONTEXT_WRAP
        CLAMAV_TEST_BYTECODE_EXTRACT_WRAP
        CLAMAV_TEST_BYTECODE_PREPARE_WRAP
        CLAMAV_TEST_GETTIMEOFDAY_WRAP
        CLAMAV_TEST_PCRE_JOIN_WRAP)
    target_link_options(check_clamav PRIVATE
        "-Wl,--wrap=mspack_create_cab_decompressor"
        "-Wl,--wrap=mspack_create_chm_decompressor"
        "-Wl,--wrap=fmap_new"
        "-Wl,--wrap=fmap_check_empty"
        "-Wl,--wrap=json_object_array_add"
        "-Wl,--wrap=json_object_object_add"
        "-Wl,--wrap=cli_jsonarray"
        "-Wl,--wrap=cli_jsonbool"
        "-Wl,--wrap=cli_jsonint"
        "-Wl,--wrap=cli_jsonnull"
        "-Wl,--wrap=cli_jsonuint64"
        "-Wl,--wrap=cli_jsonstr"
        "-Wl,--wrap=evidence_add_indicator"
        "-Wl,--wrap=ffierror_free"
        "-Wl,--wrap=malloc"
        "-Wl,--wrap=calloc"
        "-Wl,--wrap=realloc"
        "-Wl,--wrap=cli_writen"
        "-Wl,--wrap=close"
        "-Wl,--wrap=fopen"
        "-Wl,--wrap=feof"
        "-Wl,--wrap=fclose"
        "-Wl,--wrap=ferror"
        "-Wl,--wrap=fgets"
        "-Wl,--wrap=fread"
        "-Wl,--wrap=cli_readn"
        "-Wl,--wrap=cl_update_hash"
        "-Wl,--wrap=cl_finish_hash"
        "-Wl,--wrap=cl_hash_init"
        "-Wl,--wrap=inflateInit_"
        "-Wl,--wrap=inflateInit2_"
        "-Wl,--wrap=inflateReset"
        "-Wl,--wrap=inflateEnd"
        "-Wl,--wrap=BZ2_bzDecompressInit"
        "-Wl,--wrap=BZ2_bzDecompressEnd"
        "-Wl,--wrap=nsis_BZ2_bzDecompressEnd"
        "-Wl,--wrap=adc_decompressEnd"
        "-Wl,--wrap=cli_LzmaInit"
        "-Wl,--wrap=cli_LzmaDecode"
        "-Wl,--wrap=cli_LzmaShutdown"
        "-Wl,--wrap=closedir"
        "-Wl,--wrap=readdir"
        "-Wl,--wrap=stat"
        "-Wl,--wrap=lseek"
        "-Wl,--wrap=xmlReaderForIO"
        "-Wl,--wrap=SzArEx_ExtractToStreamEx"
        "-Wl,--wrap=cli_magic_scan_desc"
        "-Wl,--wrap=cli_magic_scan_desc_type_reserved"
        "-Wl,--wrap=cli_magic_scan_nested_fmap_type"
        "-Wl,--wrap=cli_bytecode_context_alloc"
        "-Wl,--wrap=cli_bytecode_run"
        "-Wl,--wrap=cli_bytecode_context_destroy"
        "-Wl,--wrap=gettimeofday"
        "-Wl,--wrap=pthread_join")
    if(HAVE_STAT64)
        target_link_options(check_clamav PRIVATE "-Wl,--wrap=stat64")
    endif()
endif()
ADD_CUSTOM_COMMAND(TARGET check_clamav POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_SOURCE_DIR}/input/clamav.hdb ${CMAKE_CURRENT_BINARY_DIR}/input/.)

# The legacy signed CVD fixtures predate the strict TAR end-marker contract
# and contain an obsolete DSIG metadata line.  Generate a deterministic
# unsigned CUD for the public cl_load test while retaining signed-fixture
# coverage through the strict malformed-archive rejection test.
set(CVD_TEST_FIXTURE ${CMAKE_CURRENT_BINARY_DIR}/input/freshclam_testfiles/test-5-marker.cud)
add_custom_command(
    OUTPUT ${CVD_TEST_FIXTURE}
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/input/create_cvd_test_fixture.py
            --input ${CMAKE_CURRENT_SOURCE_DIR}/input/freshclam_testfiles/test-5.cvd
            --output ${CVD_TEST_FIXTURE}
    DEPENDS
        ${CMAKE_CURRENT_SOURCE_DIR}/input/create_cvd_test_fixture.py
        ${CMAKE_CURRENT_SOURCE_DIR}/input/freshclam_testfiles/test-5.cvd)
add_custom_target(tgt_cvd_test_fixture ALL DEPENDS ${CVD_TEST_FIXTURE})
add_dependencies(check_clamav tgt_cvd_test_fixture)

# The bytecode CVD fixture is also a legacy signed archive without the strict
# TAR end marker.  Use the same deterministic unsigned conversion so the
# bytecode loader tests exercise the current archive contract.
set(BYTECODE_TEST_FIXTURE ${CMAKE_CURRENT_BINARY_DIR}/input/bytecode_sigs/bytecode.cud)
add_custom_command(
    OUTPUT ${BYTECODE_TEST_FIXTURE}
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/input/create_cvd_test_fixture.py
            --input ${CMAKE_CURRENT_SOURCE_DIR}/input/bytecode_sigs/bytecode.cvd
            --output ${BYTECODE_TEST_FIXTURE}
    DEPENDS
        ${CMAKE_CURRENT_SOURCE_DIR}/input/create_cvd_test_fixture.py
        ${CMAKE_CURRENT_SOURCE_DIR}/input/bytecode_sigs/bytecode.cvd)
add_custom_target(tgt_bytecode_test_fixture ALL DEPENDS ${BYTECODE_TEST_FIXTURE})
add_dependencies(check_clamav tgt_bytecode_test_fixture)

# This target intentionally does not link libmilter. It exercises the exact
# arithmetic and zero-value policy used by clamav-milter even on builders
# where the optional sendmail development headers are unavailable.
add_executable(check_clamfi_quota
    check_clamfi_quota.c
    ${PROJECT_SOURCE_DIR}/clamav-milter/clamfi_quota.c)
target_include_directories(check_clamfi_quota
    PRIVATE
        ${CMAKE_BINARY_DIR}
        ${PROJECT_SOURCE_DIR}/libclamav
        ${PROJECT_SOURCE_DIR}/libclamunrar_iface
        ${PROJECT_SOURCE_DIR}/clamav-milter
        ${JSONC_INCLUDE_DIRS})
set_target_properties(check_clamfi_quota PROPERTIES COMPILE_FLAGS "${WARNCFLAGS}")

# A zero-worker on-access pool can accept permission events without ever
# producing a response. Exercise the actual bundled pool implementation so
# this configuration failure stays fail-closed and a normal one-worker pool
# still runs its queued work.
if(ENABLE_APP AND ENABLE_CLAMONACC AND UNIX)
    add_executable(check_onas_threadpool
        check_onas_threadpool.c
        ${PROJECT_SOURCE_DIR}/clamonacc/c-thread-pool/thpool.c)
    target_include_directories(check_onas_threadpool
        PRIVATE
            ${PROJECT_SOURCE_DIR}/clamonacc/c-thread-pool
            ${PROJECT_SOURCE_DIR}/common
            ${CMAKE_BINARY_DIR})
    target_link_libraries(check_onas_threadpool
        PRIVATE
            ClamAV::common
            Threads::Threads)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_compile_definitions(check_onas_threadpool PRIVATE
            CLAMAV_TEST_PTHREAD_CREATE_WRAP)
        target_link_options(check_onas_threadpool PRIVATE
            "-Wl,--wrap=pthread_create")
    endif()
    set_target_properties(check_onas_threadpool PROPERTIES COMPILE_FLAGS "${WARNCFLAGS}")
    add_test(NAME largefile_onaccess_threadpool COMMAND check_onas_threadpool
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(largefile_onaccess_threadpool PROPERTIES
        LABELS "largefile;release-controls"
        TIMEOUT 60)
    add_test(NAME largefile_onaccess_config_admission
        COMMAND sh "${CMAKE_SOURCE_DIR}/tools/largefile_onaccess_config_admission_test.sh"
            "$<TARGET_FILE:clamonacc>"
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(largefile_onaccess_config_admission PROPERTIES
        LABELS "largefile;release-controls"
        TIMEOUT 60)
endif()

# A clamd dispatch must reject a request if it cannot start the worker that
# would consume it. This exercises the actual daemon pool implementation and
# injects pthread_create() failure on Linux.
if(ENABLE_APP AND UNIX)
    add_executable(check_clamd_threadpool
        check_clamd_threadpool.c
        ${PROJECT_SOURCE_DIR}/clamd/thrmgr.c)
    target_include_directories(check_clamd_threadpool
        PRIVATE
            ${PROJECT_SOURCE_DIR}/clamd
            ${PROJECT_SOURCE_DIR}/common
            ${PROJECT_SOURCE_DIR}/libclamav
            ${CMAKE_BINARY_DIR})
    target_link_libraries(check_clamd_threadpool
        PRIVATE
            ClamAV::common
            Threads::Threads)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_compile_definitions(check_clamd_threadpool PRIVATE
            CLAMAV_TEST_PTHREAD_CREATE_WRAP)
        target_link_options(check_clamd_threadpool PRIVATE
            "-Wl,--wrap=pthread_create")
    endif()
    set_target_properties(check_clamd_threadpool PROPERTIES COMPILE_FLAGS "${WARNCFLAGS}")
    add_test(NAME largefile_clamd_threadpool COMMAND check_clamd_threadpool
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(largefile_clamd_threadpool PROPERTIES
        LABELS "largefile;release-controls"
        TIMEOUT 60)

    # A zero-progress write must fail immediately instead of spinning forever
    # while a clamd response or other daemon payload is being sent.
    add_executable(check_clamd_writen
        check_clamd_writen.c
        ${PROJECT_SOURCE_DIR}/clamd/clamd_others.c)
    target_include_directories(check_clamd_writen
        PRIVATE
            ${PROJECT_SOURCE_DIR}
            ${PROJECT_SOURCE_DIR}/clamd
            ${PROJECT_SOURCE_DIR}/common
            ${PROJECT_SOURCE_DIR}/libclamav
            ${CMAKE_BINARY_DIR})
    target_link_libraries(check_clamd_writen
        PRIVATE
            ClamAV::libclamav
            ClamAV::common
            Threads::Threads)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_compile_definitions(check_clamd_writen PRIVATE
            CLAMAV_TEST_WRITE_WRAP)
        target_link_options(check_clamd_writen PRIVATE
            "-Wl,--wrap=write"
            "-Wl,--wrap=malloc")
    endif()
    set_target_properties(check_clamd_writen PROPERTIES COMPILE_FLAGS "${WARNCFLAGS}")
    add_test(NAME largefile_clamd_writen COMMAND check_clamd_writen
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(largefile_clamd_writen PROPERTIES
        LABELS "largefile;release-controls"
        TIMEOUT 60)
endif()

# A configured milter must not continue with a non-null but unusable
# connection pool when its monitor thread cannot start.
if(ENABLE_APP AND ENABLE_MILTER AND UNIX)
    add_executable(check_milter_connpool
        check_milter_connpool.c
        ${PROJECT_SOURCE_DIR}/clamav-milter/connpool.c)
    target_include_directories(check_milter_connpool
        PRIVATE
            ${PROJECT_SOURCE_DIR}/clamav-milter
            ${PROJECT_SOURCE_DIR}/common
            ${CMAKE_BINARY_DIR})
    target_link_libraries(check_milter_connpool
        PRIVATE
            ClamAV::common
            Threads::Threads)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_compile_definitions(check_milter_connpool PRIVATE
            CLAMAV_TEST_PTHREAD_CREATE_WRAP)
        target_link_options(check_milter_connpool PRIVATE
            "-Wl,--wrap=pthread_create")
    endif()
    set_target_properties(check_milter_connpool PROPERTIES COMPILE_FLAGS "${WARNCFLAGS}")
    add_test(NAME largefile_milter_connpool COMMAND check_milter_connpool
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(largefile_milter_connpool PROPERTIES
        LABELS "largefile;release-controls"
        TIMEOUT 60)
endif()

# A file-backed SkipAuthenticated list must accept empty/comment-only files
# without writing before its regex buffer, and must size long entries safely.
if(ENABLE_APP AND ENABLE_MILTER AND UNIX)
    add_executable(check_milter_skipauth
        check_milter_skipauth.c
        ${PROJECT_SOURCE_DIR}/clamav-milter/allow_list.c)
    target_include_directories(check_milter_skipauth
        PRIVATE
            ${PROJECT_SOURCE_DIR}/clamav-milter
            ${PROJECT_SOURCE_DIR}/common
            ${PROJECT_SOURCE_DIR}/libclamav
            ${CMAKE_BINARY_DIR})
    target_link_libraries(check_milter_skipauth
        PRIVATE
            ClamAV::libclamav
            ClamAV::common)
    set_target_properties(check_milter_skipauth PROPERTIES COMPILE_FLAGS "${WARNCFLAGS}")
    add_test(NAME largefile_milter_skipauth COMMAND check_milter_skipauth
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(largefile_milter_skipauth PROPERTIES
        LABELS "largefile;release-controls"
        TIMEOUT 60)
endif()

#
# Paths to pass to our tests via environment variables
#
if(LLVM_FOUND)
    string(REPLACE "-l" "" LLVM_LIBRARIES_TRIMMED "${LLVM_LIBRARIES}")
    list(JOIN LLVM_LIBRARIES_TRIMMED "," LLVM_LIBS)
    list(JOIN LLVM_LIBRARY_DIRS "," LLVM_DIRS)
endif()

set(CVD_CERTS_DIR         ${CMAKE_SOURCE_DIR}/unit_tests/input/signing/verify)

if(WIN32)
    file(TO_NATIVE_PATH ${CMAKE_SOURCE_DIR}                                     SOURCE)
    file(TO_NATIVE_PATH ${CMAKE_BINARY_DIR}                                     BUILD)
    if(CLAMAV_TEST_TMP)
        set(TEST_TMP "${CLAMAV_TEST_TMP}")
    else()
        set(TEST_TMP "${CMAKE_CURRENT_BINARY_DIR}")
    endif()
    file(MAKE_DIRECTORY "${TEST_TMP}")
    file(TO_NATIVE_PATH "${TEST_TMP}"                                         TMP)

    set(NEW_PATH "$<TARGET_FILE_DIR:check_clamav>;$ENV{PATH}")

    file(TO_NATIVE_PATH $<TARGET_FILE:OpenSSL::SSL>                             LIBSSL)
    file(TO_NATIVE_PATH $<TARGET_FILE:OpenSSL::Crypto>                          LIBCRYPTO)
    file(TO_NATIVE_PATH $<TARGET_FILE:ZLIB::ZLIB>                               LIBZ)
    file(TO_NATIVE_PATH $<TARGET_FILE:BZip2::BZip2>                             LIBBZ2)
    file(TO_NATIVE_PATH $<TARGET_FILE:PCRE2::pcre2>                             LIBPCRE2)
    file(TO_NATIVE_PATH $<TARGET_FILE:LibXml2::LibXml2>                         LIBXML2)
    if(NOT ENABLE_LIBCLAMAV_ONLY)
        # libcurl not used by libclamav and so is not defined in libclamav-only mode.
        file(TO_NATIVE_PATH $<TARGET_FILE:CURL::libcurl>                            LIBCURL)
    endif()
    file(TO_NATIVE_PATH $<TARGET_FILE:JSONC::jsonc>                             LIBJSONC)
    file(TO_NATIVE_PATH $<TARGET_FILE:PThreadW32::pthreadw32>                   LIBPTHREADW32)
    file(TO_NATIVE_PATH $<TARGET_FILE:ClamAV::win32_compat>                     LIBWIN32COMPAT)

    if(ENABLE_STATIC_LIB)
        file(TO_NATIVE_PATH $<TARGET_FILE:clamav_static>                        LIBCLAMAV)
        if (ENABLE_UNRAR)
            file(TO_NATIVE_PATH $<TARGET_FILE:clamunrar_iface_static>           LIBCLAMUNRARIFACE)
            file(TO_NATIVE_PATH $<TARGET_FILE:clamunrar_static>                 LIBCLAMUNRAR)
        endif()
    else()
        file(TO_NATIVE_PATH $<TARGET_FILE:clamav>                               LIBCLAMAV)
    endif()
    file(TO_NATIVE_PATH $<TARGET_FILE:${LIBMSPACK}>                             LIBCLAMMSPACK)
    file(TO_NATIVE_PATH $<TARGET_FILE:check_clamav>                             CHECK_CLAMAV)
    if(ENABLE_APP)
        file(TO_NATIVE_PATH $<TARGET_FILE:check_clamd>                          CHECK_CLAMD)
        file(TO_NATIVE_PATH $<TARGET_FILE:check_fpu_endian>                     CHECK_FPU_ENDIAN)

        file(TO_NATIVE_PATH $<TARGET_FILE_DIR:check_clamav>/clambc.exe          CLAMBC)
        file(TO_NATIVE_PATH $<TARGET_FILE_DIR:check_clamav>/clamd.exe           CLAMD)
        file(TO_NATIVE_PATH $<TARGET_FILE_DIR:check_clamav>/clamdscan.exe       CLAMDSCAN)
        file(TO_NATIVE_PATH $<TARGET_FILE_DIR:check_clamav>/clamdtop.exe        CLAMDTOP)
        file(TO_NATIVE_PATH $<TARGET_FILE_DIR:check_clamav>/clamscan.exe        CLAMSCAN)
        file(TO_NATIVE_PATH $<TARGET_FILE_DIR:check_clamav>/clamsubmit.exe      CLAMSUBMIT)
        file(TO_NATIVE_PATH $<TARGET_FILE_DIR:check_clamav>/clamconf.exe        CLAMCONF)
        file(TO_NATIVE_PATH $<TARGET_FILE_DIR:check_clamav>/freshclam.exe       FRESHCLAM)
        file(TO_NATIVE_PATH $<TARGET_FILE_DIR:check_clamav>/sigtool.exe         SIGTOOL)
    endif()

    # Convert the CVD_CERTS_DIR to a native path for Windows (replacing forward slashes with backslashes).
    file(TO_NATIVE_PATH ${CVD_CERTS_DIR} CVD_CERTS_DIR)
else()
    set(LD_LIBRARY_PATH     $<TARGET_FILE_DIR:ClamAV::libclamav>:$<TARGET_FILE_DIR:${LIBMSPACK}>:$ENV{LD_LIBRARY_PATH})
    if(NOT ENABLE_LIBCLAMAV_ONLY)
        set(LD_LIBRARY_PATH $<TARGET_FILE_DIR:ClamAV::libfreshclam>:${LD_LIBRARY_PATH})
    endif()
    if (ENABLE_UNRAR)
        set(LD_LIBRARY_PATH ${LD_LIBRARY_PATH}:$<TARGET_FILE_DIR:ClamAV::libunrar_iface>:$<TARGET_FILE_DIR:ClamAV::libunrar>)
    endif()

    set(SOURCE             ${CMAKE_SOURCE_DIR})
    set(BUILD              ${CMAKE_BINARY_DIR})
    if(CLAMAV_TEST_TMP)
        set(TEST_TMP "${CLAMAV_TEST_TMP}")
    else()
        set(TEST_TMP "${CMAKE_CURRENT_BINARY_DIR}")
    endif()
    file(MAKE_DIRECTORY "${TEST_TMP}")
    set(TMP                "${TEST_TMP}")

    set(NEW_PATH "$ENV{PATH}")

    set(LIBSSL             $<TARGET_FILE:OpenSSL::SSL>)
    set(LIBCRYPTO          $<TARGET_FILE:OpenSSL::Crypto>)
    set(LIBZ               $<TARGET_FILE:ZLIB::ZLIB>)
    set(LIBBZ2             $<TARGET_FILE:BZip2::BZip2>)
    set(LIBPCRE2           $<TARGET_FILE:PCRE2::pcre2>)
    set(LIBXML2            $<TARGET_FILE:LibXml2::LibXml2>)
    if(NOT ENABLE_LIBCLAMAV_ONLY)
        # libcurl not used by libclamav and so is not defined in libclamav-only mode.
        set(LIBCURL            $<TARGET_FILE:CURL::libcurl>)
    endif()
    set(LIBJSONC           $<TARGET_FILE:JSONC::jsonc>)
    if(Iconv_FOUND AND NOT Iconv_IS_BUILT_IN)
        set(LIBICONV           ${Iconv_LIBRARIES})
    endif()

    if(ENABLE_STATIC_LIB)
        set(LIBCLAMAV            $<TARGET_FILE:clamav_static>)
        if (ENABLE_UNRAR)
            set(LIBCLAMUNRARIFACE    $<TARGET_FILE:clamunrar_iface_static>)
            set(LIBCLAMUNRAR         $<TARGET_FILE:clamunrar_static>)
        endif()
    else()
        set(LIBCLAMAV          $<TARGET_FILE:clamav>)
    endif()
    set(LIBCLAMMSPACK          $<TARGET_FILE:${LIBMSPACK}>)
    set(CHECK_CLAMAV           $<TARGET_FILE:check_clamav>)
    if(ENABLE_APP)
        set(CHECK_CLAMD        $<TARGET_FILE:check_clamd>)
        set(CHECK_FPU_ENDIAN   $<TARGET_FILE:check_fpu_endian>)

        set(CLAMBC             $<TARGET_FILE:clambc>)
        set(CLAMD              $<TARGET_FILE:clamd>)
        set(CLAMDSCAN          $<TARGET_FILE:clamdscan>)
        set(CLAMDTOP           $<TARGET_FILE:clamdtop>)
        set(CLAMSCAN           $<TARGET_FILE:clamscan>)
        set(CLAMSUBMIT         $<TARGET_FILE:clamsubmit>)
        set(CLAMCONF           $<TARGET_FILE:clamconf>)
        set(FRESHCLAM          $<TARGET_FILE:freshclam-bin>)
        set(SIGTOOL            $<TARGET_FILE:sigtool>)
        if(ENABLE_MILTER)
            set(CLAMAV_MILTER      $<TARGET_FILE:clamav-milter>)
        endif()
        if(ENABLE_CLAMONACC)
            set(CLAMONACC          $<TARGET_FILE:clamonacc>)
        endif()
    endif()
endif()

# Check's no-fork mode exposes an ARM64-only aggregate-suite crash after the
# production-linked tests have started.  Forked Check execution isolates the
# global test seams and passes the complete suite on that architecture. Keep
# the historical no-fork mode on other platforms.
set(CHECK_FORK_MODE no)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^[Aa][Aa][Rr][Cc][Hh]64$|^[Aa][Rr][Mm]64$")
    set(CHECK_FORK_MODE yes)
endif()

set(ENVIRONMENT
    PYTHONTRACEMALLOC=1 VERSION=${PROJECT_VERSION}${VERSION_SUFFIX}
    SOURCE=${SOURCE} BUILD=${BUILD} TMP=${TMP}
    CK_FORK=${CHECK_FORK_MODE}
    CK_DEFAULT_TIMEOUT=300
    LD_LIBRARY_PATH=${LD_LIBRARY_PATH}
    DYLD_LIBRARY_PATH=${LD_LIBRARY_PATH}
    CVD_CERTS_DIR=${CVD_CERTS_DIR}
    PATH=${NEW_PATH}
    LIBSSL=${LIBSSL}
    LIBCRYPTO=${LIBCRYPTO}
    LIBZ=${LIBZ}
    LIBBZ2=${LIBBZ2}
    LIBPCRE2=${LIBPCRE2}
    LIBXML2=${LIBXML2}
    LIBCURL=${LIBCURL}
    LIBJSONC=${LIBJSONC}
    LIBICONV=${LIBICONV}
    LLVM_LIBS=${LLVM_LIBS}
    LLVM_DIRS=${LLVM_LIBRARY_DIRS}
    LIBPTHREADW32=${LIBPTHREADW32}
    LIBWIN32COMPAT=${LIBWIN32COMPAT}
    LIBCLAMAV=${LIBCLAMAV}
    LIBCLAMMSPACK=${LIBCLAMMSPACK}
    LIBCLAMUNRARIFACE=${LIBCLAMUNRARIFACE}
    LIBCLAMUNRAR=${LIBCLAMUNRAR}
    CHECK_CLAMAV=${CHECK_CLAMAV}
    CHECK_CLAMD=${CHECK_CLAMD}
    CHECK_FPU_ENDIAN=${CHECK_FPU_ENDIAN}
    CLAMBC=${CLAMBC}
    CLAMD=${CLAMD}
    CLAMDSCAN=${CLAMDSCAN}
    CLAMDTOP=${CLAMDTOP}
    CLAMSCAN=${CLAMSCAN}
    CLAMSUBMIT=${CLAMSUBMIT}
    CLAMCONF=${CLAMCONF}
    FRESHCLAM=${FRESHCLAM}
    SIGTOOL=${SIGTOOL}
    CLAMAV_MILTER=${CLAMAV_MILTER}
    CLAMONACC=${CLAMONACC}
)

# The Rust openssl-sys crate needs to know how to find the OpenSSL headers and libraries.
get_filename_component(OPENSSL_DIR "${OPENSSL_INCLUDE_DIR}" DIRECTORY)

set(OPENSSL_LIBS "")

# Get the libcrypto library.
# Remove path and extension.
get_filename_component(LIBNAME "${OPENSSL_CRYPTO_LIBRARY}" NAME_WLE)
# Remove "lib" prefix, if present.
string(REGEX REPLACE "^lib" "" LIBNAME "${LIBNAME}")
# Add libcrypto.
set(OPENSSL_LIBS "${LIBNAME}")

# Get the libssl library.
# Remove path and extension.
get_filename_component(LIBNAME "${OPENSSL_SSL_LIBRARY}" NAME_WLE)
# Remove "lib" prefix, if present.
string(REGEX REPLACE "^lib" "" LIBNAME "${LIBNAME}")
# Add libssl.
set(OPENSSL_LIBS "${OPENSSL_LIBS}:${LIBNAME}")

# Get directory of the first library to use for the OPENSSL_LIB_DIR.
get_filename_component(OPENSSL_LIB_DIR "${OPENSSL_CRYPTO_LIBRARY}" DIRECTORY)

list(APPEND ENVIRONMENT "OPENSSL_DIR=${OPENSSL_DIR}")
list(APPEND ENVIRONMENT "OPENSSL_INCLUDE_DIR=${OPENSSL_INCLUDE_DIR}")
if(NOT MSVC)
    # Setting OPENSSL_LIBS caused failures in testing for Windows.
    # It's possible they require a different format or the .lib or .dll extensions.
    # For now, we'll only set this for non-Windows builds.
    list(APPEND ENVIRONMENT "OPENSSL_LIBS=${OPENSSL_LIBS}")
endif()
list(APPEND ENVIRONMENT "OPENSSL_LIB_DIR=${OPENSSL_LIB_DIR}")

#
# The Tests
# ~~~~~~~~~
#
# Run all tests with: `ctest`
#                 or: `ctest -V` for verbose output
#
# Run a specific test like this:
#                     `ctest -V -R libclamav_valgrind_test`
#

add_test(NAME libclamav COMMAND ${PythonTest_COMMAND};libclamav_test.py
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
set(LIBCLAMAV_TEST_ENVIRONMENT ${ENVIRONMENT})
if(UNIX AND CMAKE_EXE_LINKER_FLAGS MATCHES "-fsanitize=")
    # The aggregate C test is substantially slower under ASan/UBSan. Keep the
    # regular 600-second fail-safe, but give sanitizer CI an explicit, cache-
    # configurable allowance for the complete API group and its child-case
    # timeouts. The default preserves the existing behavior; slow qualified
    # runners can set -DCLAMAV_LIBCLAMAV_TEST_TIMEOUT=<seconds>.
    list(APPEND LIBCLAMAV_TEST_ENVIRONMENT
        CLAMAV_LIBCLAMAV_TEST_TIMEOUT=${CLAMAV_LIBCLAMAV_TEST_TIMEOUT})
endif()
set_property(TEST libclamav PROPERTY ENVIRONMENT ${LIBCLAMAV_TEST_ENVIRONMENT})

if(ENABLE_LARGE_FILE_QUALIFICATION_TEST)
    add_test(NAME largefile_library_exact_32g
        COMMAND check_clamav
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_property(TEST largefile_library_exact_32g PROPERTY
        ENVIRONMENT
            ${ENVIRONMENT}
            CLAMAV_LARGEFILE_QUALIFY=1
            CK_RUN_SUITE=cl_suite
            CK_RUN_CASE=largefile_qualification)
    set_tests_properties(largefile_library_exact_32g PROPERTIES
        LABELS "largefile;qualification"
        RUN_SERIAL TRUE
        TIMEOUT 14400)
endif()

# The pager's focused tests are opt-in because userfaultfd may be unavailable
# or denied on ordinary development hosts. In the explicit Linux qualification
# profile, select the dedicated Check test case and make the opt-in visible in
# CTest so a passing test cannot silently skip all pager coverage.
if(ENABLE_LARGE_FILE_QUALIFICATION_TEST AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME largefile_pcre_pager_unit
        COMMAND check_clamav
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_property(TEST largefile_pcre_pager_unit PROPERTY
        ENVIRONMENT
            ${ENVIRONMENT}
            CLAMAV_TEST_USERFAULTFD_PAGER=1
            CK_RUN_SUITE=cl_suite
            CK_RUN_CASE=fmap_pcre_pager)
    set_tests_properties(largefile_pcre_pager_unit PROPERTIES
        LABELS "largefile;qualification"
        RUN_SERIAL TRUE
        TIMEOUT 120)
endif()

# The large-file harness must accept a valid per-row detection and fail closed
# when the scanner returns no detection. This test uses a synthetic corpus and
# executable scanner stubs, so it does not require a ClamAV binary or large
# fixtures.
add_test(NAME largefile_poc_fail_closed
    COMMAND sh "${CMAKE_SOURCE_DIR}/tools/largefile_poc_fail_closed_test.sh"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME largefile_source_guards
    COMMAND sh "${CMAKE_SOURCE_DIR}/tools/largefile_source_guards.sh"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
foreach(llvm_link_scenario monolithic components partial universal missing backend backend-monolithic)
    add_test(NAME llvm_link_selection_${llvm_link_scenario}
        COMMAND ${CMAKE_COMMAND}
            "-DSOURCE_ROOT=${CMAKE_SOURCE_DIR}"
            "-DBINARY_ROOT=${CMAKE_CURRENT_BINARY_DIR}"
            "-DSCENARIO=${llvm_link_scenario}"
            -P "${CMAKE_SOURCE_DIR}/tools/llvm_link_selection_test.cmake")
endforeach()
if(ENABLE_STATIC_LIB)
    add_executable(check_clamav_static_link check_clamav_static_link.c)
    target_link_libraries(check_clamav_static_link PRIVATE ClamAV::libclamav_static)
    add_test(NAME libclamav_static_link COMMAND check_clamav_static_link)
endif()
if(LLVM_FOUND)
    add_executable(check_llvm_shutdown check_llvm_shutdown.cpp)
    target_include_directories(check_llvm_shutdown PRIVATE ${LLVM_INCLUDE_DIRS})
    target_link_directories(check_llvm_shutdown PRIVATE ${LLVM_LIBRARY_DIRS})
    target_link_libraries(check_llvm_shutdown PRIVATE ClamAV::libclamav ${LLVM_LIBRARIES})
    add_test(NAME llvm_shutdown_late_stream COMMAND check_llvm_shutdown)
    add_test(NAME llvm_shutdown_early_stream COMMAND check_llvm_shutdown early)
endif()
add_test(NAME largefile_runtime_evidence_check
    COMMAND sh "${CMAKE_SOURCE_DIR}/tools/largefile_runtime_evidence_check_test.sh"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME largefile_service_evidence_check
    COMMAND sh "${CMAKE_SOURCE_DIR}/tools/largefile_service_evidence_check_test.sh"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME largefile_acceptance_case_schema
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/largefile_acceptance_cases_test.py"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME ram_residency_reject_before_hash
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/largefile_ram_residency_test.py"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
    set_tests_properties(ram_residency_reject_before_hash PROPERTIES
        TIMEOUT 30 LABELS "ram;source-regression;mock-only")
endif()
add_test(NAME largefile_binary_literal_oracle
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/largefile_binary_literal_oracle_test.py"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME largefile_acceptance_case_resources
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/largefile_acceptance_resources_test.py"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME largefile_acceptance_resource_capture
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/largefile_acceptance_resource_capture_test.py"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME largefile_acceptance_case_producer
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/largefile_acceptance_case_producer_test.py"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME largefile_runtime_acceptance_case_producer
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/largefile_runtime_acceptance_case_producer_test.py"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME largefile_development_acceptance_capture
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/largefile_development_acceptance_capture_test.py"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
if(ENABLE_APP)
    add_test(NAME largefile_clamscan_admission
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/largefile_clamscan_admission_test.py"
            "$<TARGET_FILE:clamscan>" "${CMAKE_SOURCE_DIR}"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
endif()
add_test(NAME largefile_clamd_report_protocol
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/largefile_clamd_report_protocol_test.py"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME largefile_zip_late_member
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/largefile_zip_late_member_test.py"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
if(UNIX)
    add_test(NAME largefile_clamonacc_stream_deadline
        COMMAND sh "${CMAKE_SOURCE_DIR}/tools/largefile_clamonacc_stream_deadline_regression.sh"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
    set_tests_properties(largefile_clamonacc_stream_deadline PROPERTIES
        LABELS "largefile;release-controls"
        TIMEOUT 60)
endif()
add_test(NAME largefile_procfs_tree_rss
    COMMAND sh "${CMAKE_SOURCE_DIR}/tools/largefile_procfs_tree_rss_test.sh"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME largefile_procfs_tree_metrics
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/largefile_procfs_tree_metrics_test.py"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME largefile_procfs_tree_oom
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/largefile_procfs_tree_oom_test.py"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME clamav_milter_quota COMMAND check_clamfi_quota)
if(ENABLE_APP AND ENABLE_MILTER AND UNIX)
    add_test(NAME clamav_milter_protocol
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/milter_protocol_test.py"
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_property(TEST clamav_milter_protocol PROPERTY ENVIRONMENT
        ${ENVIRONMENT}
        MILTER_DEVELOPMENT_LEGACY_LIMITS=1)
    set_tests_properties(clamav_milter_protocol PROPERTIES
        LABELS "largefile;release-controls"
        TIMEOUT 60)
endif()
set_tests_properties(
    largefile_poc_fail_closed
    largefile_source_guards
    largefile_runtime_evidence_check
    largefile_service_evidence_check
    largefile_acceptance_case_schema
    largefile_acceptance_case_resources
    largefile_acceptance_resource_capture
    largefile_acceptance_case_producer
    largefile_runtime_acceptance_case_producer
    largefile_development_acceptance_capture
    largefile_clamd_report_protocol
    largefile_zip_late_member
    largefile_procfs_tree_rss
    largefile_procfs_tree_metrics
    largefile_procfs_tree_oom
    clamav_milter_quota
    PROPERTIES
        LABELS "largefile;release-controls"
        TIMEOUT 60)
# These controls exercise the generated inventory, snapshot, acceptance, and
# provenance regressions in one process.  They are deterministic but can take
# several minutes on external storage or an emulated build host; the timeout
# is only a test-harness allowance and does not weaken any assertion.
set_tests_properties(
    largefile_source_guards
    largefile_runtime_evidence_check
    largefile_service_evidence_check
    largefile_development_acceptance_capture
    PROPERTIES
        TIMEOUT 300)
if(Valgrind_FOUND)
    add_test(NAME libclamav_valgrind COMMAND ${PythonTest_COMMAND};libclamav_test.py
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_property(TEST libclamav_valgrind PROPERTY ENVIRONMENT ${ENVIRONMENT} VALGRIND=${Valgrind_EXECUTABLE})
endif()

add_rust_test(NAME libclamav_rust
    SOURCE_DIRECTORY "${CMAKE_SOURCE_DIR}/libclamav_rust"
    BINARY_DIRECTORY "${CMAKE_BINARY_DIR}"
    PRECOMPILE_TESTS FALSE # Cannot precompile, because `sudo make install` will fail. See notes in FindRust.cmake.
)
set(RUST_TEST_ENVIRONMENT ${ENVIRONMENT})
if(RUSTFLAGS MATCHES "(^| )-Zsanitizer=address($| )" AND TARGET ClamAV::libmspack_static)
    # A sanitizer Rust test must not load GCC's libasan through the shared
    # mspack library while rustc supplies LLVM's sanitizer runtime.  Keep the
    # C dependencies in the test, but select the static archive instead.
    list(FILTER RUST_TEST_ENVIRONMENT EXCLUDE REGEX "^LIBCLAMMSPACK=")
    list(APPEND RUST_TEST_ENVIRONMENT LIBCLAMMSPACK=$<TARGET_FILE:ClamAV::libmspack_static>)
endif()
set_property(TEST libclamav_rust PROPERTY ENVIRONMENT ${RUST_TEST_ENVIRONMENT})

if(ENABLE_APP)
    # pytest accepts the clamscan directory as a collection target, while
    # unittest treats it as a module name and silently runs zero tests because
    # the directory intentionally has no __init__.py. Use unittest discovery
    # explicitly when pytest is unavailable so this test cannot pass vacuously.
    set(CLAMSCAN_TEST_COMMAND ${PythonTest_COMMAND};clamscan)
    if(PythonTest_COMMAND MATCHES "unittest")
        set(CLAMSCAN_TEST_COMMAND
            ${Python3_EXECUTABLE};-m;unittest;discover;-s;clamscan;-p;*_test.py;--verbose)
    endif()
    add_test(NAME clamscan COMMAND ${CLAMSCAN_TEST_COMMAND}
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_property(TEST clamscan PROPERTY ENVIRONMENT ${ENVIRONMENT})
    if(Valgrind_FOUND)
        add_test(NAME clamscan_valgrind COMMAND ${CLAMSCAN_TEST_COMMAND}
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
        set_property(TEST clamscan_valgrind PROPERTY ENVIRONMENT ${ENVIRONMENT} VALGRIND=${Valgrind_EXECUTABLE})
    endif()

    add_test(NAME clamd COMMAND ${PythonTest_COMMAND};clamd_test.py
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_property(TEST clamd PROPERTY ENVIRONMENT ${ENVIRONMENT})
    if(Valgrind_FOUND)
        add_test(NAME clamd_valgrind COMMAND ${PythonTest_COMMAND};clamd_test.py
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
        set_property(TEST clamd_valgrind PROPERTY ENVIRONMENT ${ENVIRONMENT} VALGRIND=${Valgrind_EXECUTABLE})
    endif()

    add_test(NAME freshclam COMMAND ${PythonTest_COMMAND};freshclam_test.py
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_property(TEST freshclam PROPERTY ENVIRONMENT ${ENVIRONMENT})
    if(Valgrind_FOUND)
        add_test(NAME freshclam_valgrind COMMAND ${PythonTest_COMMAND};freshclam_test.py
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
        set_property(TEST freshclam_valgrind PROPERTY ENVIRONMENT ${ENVIRONMENT} VALGRIND=${Valgrind_EXECUTABLE})
    endif()

    add_test(NAME sigtool COMMAND ${PythonTest_COMMAND};sigtool_test.py
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_property(TEST sigtool PROPERTY ENVIRONMENT ${ENVIRONMENT})
    if(Valgrind_FOUND)
        add_test(NAME sigtool_valgrind COMMAND ${PythonTest_COMMAND};sigtool_test.py
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
        set_property(TEST sigtool_valgrind PROPERTY ENVIRONMENT ${ENVIRONMENT} VALGRIND=${Valgrind_EXECUTABLE})
    endif()
endif()

if(ENABLE_EXAMPLES)
    add_test(NAME examples COMMAND ${PythonTest_COMMAND};examples
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_property(TEST examples PROPERTY ENVIRONMENT ${ENVIRONMENT})
    if(Valgrind_FOUND)
        add_test(NAME examples_valgrind COMMAND ${PythonTest_COMMAND};examples
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
        set_property(TEST examples_valgrind PROPERTY ENVIRONMENT ${ENVIRONMENT} VALGRIND=${Valgrind_EXECUTABLE})
    endif()
endif()

if(WIN32)
    #
    # Prepare a test install, with all our DLL dependencies co-located with our EXEs and DLLs
    #
    if(VCPKG_APPLOCAL_DEPS)
        #
        # Have CMake invoke itself to performa a local install for our test suite.
        #
        if(ENABLE_APP)
            add_custom_target(test_install
                ALL
                "${CMAKE_COMMAND}"
                -D CMAKE_INSTALL_CONFIG_NAME:string=$<CONFIG>
                -D CMAKE_INSTALL_PREFIX:string=$<TARGET_FILE_DIR:check_clamav>
                -P "${CMAKE_BINARY_DIR}/cmake_install.cmake"
                DEPENDS
                    check_clamav check_clamd check_fpu_endian
                    ClamAV::libclamav ClamAV::libfreshclam ClamAV::libunrar ClamAV::libunrar_iface ${LIBMSPACK}
                    clambc clamd clamdscan clamdtop clamscan clamsubmit clamconf freshclam-bin sigtool
            )
        else()
            add_custom_target(test_install
                ALL
                "${CMAKE_COMMAND}"
                -D CMAKE_INSTALL_CONFIG_NAME:string=$<CONFIG>
                -D CMAKE_INSTALL_PREFIX:string=$<TARGET_FILE_DIR:check_clamav>
                -P "${CMAKE_BINARY_DIR}/cmake_install.cmake"
                DEPENDS
                    check_clamav
                    ClamAV::libclamav ClamAV::libfreshclam ClamAV::libunrar ClamAV::libunrar_iface ClamAV::libmspack
            )
        endif()
    else()
        #
        # Generate GetLibs-$<CONFIG>.ctest which will collect all required DLL and EXE dependencies when `ctest` is run.
        #
        if(ENABLE_APP)
            set(GEN_SCRIPT [[
                # Collect runtime DLL dependencies for our libs and apps
                file(GET_RUNTIME_DEPENDENCIES
                    LIBRARIES
                        $<TARGET_FILE:ClamAV::libclamav>
                        $<TARGET_FILE:ClamAV::libfreshclam>
                    EXECUTABLES
                        $<TARGET_FILE:check_clamav>
                        $<TARGET_FILE:check_fpu_endian>
                        $<TARGET_FILE:check_clamd>
                        $<TARGET_FILE:clambc>
                        $<TARGET_FILE:clamd>
                        $<TARGET_FILE:clamdscan>
                        $<TARGET_FILE:clamdtop>
                        $<TARGET_FILE:clamscan>
                        $<TARGET_FILE:clamsubmit>
                        $<TARGET_FILE:clamconf>
                        $<TARGET_FILE:freshclam-bin>
                        $<TARGET_FILE:sigtool>
                    RESOLVED_DEPENDENCIES_VAR _r_deps
                    UNRESOLVED_DEPENDENCIES_VAR _u_deps
                    DIRECTORIES
                        $<TARGET_FILE_DIR:OpenSSL::SSL>
                        $<TARGET_FILE_DIR:OpenSSL::Crypto>
                        $<TARGET_FILE_DIR:ZLIB::ZLIB>
                        $<TARGET_FILE_DIR:BZip2::BZip2>
                        $<TARGET_FILE_DIR:PCRE2::pcre2>
                        $<TARGET_FILE_DIR:LibXml2::LibXml2>
                        $<TARGET_FILE_DIR:CURL::libcurl>
                        $<TARGET_FILE_DIR:JSONC::jsonc>
                    POST_EXCLUDE_REGEXES
                        "[cC]:[\\/][wW][iI][nN][dD][oO][wW][sS]"
                    CONFLICTING_DEPENDENCIES_PREFIX CTEST_CONFLICTING_DEPENDENCIES
                )
                foreach(_file ${_r_deps})
                    string(TOLOWER ${_file} _file_lower)
                    if(NOT ${_file_lower} MATCHES "c:[\\/]windows[\\/]system32.*")
                        message("Collecting DLL dependency: ${_file}")
                        file(COPY ${_file} DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                    endif()
                endforeach()

                # Collect our libs
                file(COPY $<TARGET_FILE:ClamAV::libclamav> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                file(COPY $<TARGET_FILE:ClamAV::libfreshclam> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                if ($<TARGET_EXISTS:ClamAV::libmspack>)
                    file(COPY $<TARGET_FILE:$<IF:$<TARGET_EXISTS:ClamAV::libmspack>,ClamAV::libmspack,check_clamav>> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                endif()
                if ($<TARGET_EXISTS:ClamAV::libunrar>)
                    file(COPY $<TARGET_FILE:$<IF:$<TARGET_EXISTS:ClamAV::libunrar>,ClamAV::libunrar,check_clamav>> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                endif()
                if ($<TARGET_EXISTS:ClamAV::libunrar_iface>)
                    file(COPY $<TARGET_FILE:$<IF:$<TARGET_EXISTS:ClamAV::libunrar_iface>,ClamAV::libunrar_iface,check_clamav>> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                endif()

                # Collect our apps
                file(COPY $<TARGET_FILE:check_fpu_endian> DESTINATION $<TARGET_FILE_DIR:check_fpu_endian>)
                file(COPY $<TARGET_FILE:check_clamd> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                file(COPY $<TARGET_FILE:clambc> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                file(COPY $<TARGET_FILE:clamd> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                file(COPY $<TARGET_FILE:clamdscan> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                file(COPY $<TARGET_FILE:clamdtop> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                file(COPY $<TARGET_FILE:clamscan> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                file(COPY $<TARGET_FILE:clamsubmit> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                file(COPY $<TARGET_FILE:clamconf> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                file(COPY $<TARGET_FILE:freshclam-bin> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                file(COPY $<TARGET_FILE:sigtool> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
            ]])
        else()
            # We don't have libfreshclam unit tests, so no need to check if ENABLE_LIBCLAMAV_ONLY is enabled.
            set(GEN_SCRIPT [[
                # Collect runtime DLL dependencies for our libs
                file(GET_RUNTIME_DEPENDENCIES
                    LIBRARIES
                        $<TARGET_FILE:ClamAV::libclamav>
                    EXECUTABLES
                        $<TARGET_FILE:check_clamav>
                    RESOLVED_DEPENDENCIES_VAR _r_deps
                    UNRESOLVED_DEPENDENCIES_VAR _u_deps
                    DIRECTORIES
                        $<TARGET_FILE_DIR:OpenSSL::SSL>
                        $<TARGET_FILE_DIR:OpenSSL::Crypto>
                        $<TARGET_FILE_DIR:ZLIB::ZLIB>
                        $<TARGET_FILE_DIR:BZip2::BZip2>
                        $<TARGET_FILE_DIR:PCRE2::pcre2>
                        $<TARGET_FILE_DIR:LibXml2::LibXml2>
                        $<TARGET_FILE_DIR:JSONC::jsonc>
                    POST_EXCLUDE_REGEXES
                        "[cC]:[\\/][wW][iI][nN][dD][oO][wW][sS]"
                    CONFLICTING_DEPENDENCIES_PREFIX CTEST_CONFLICTING_DEPENDENCIES
                )
                foreach(_file ${_r_deps})
                    string(TOLOWER ${_file} _file_lower)
                    if(NOT ${_file_lower} MATCHES "c:[\\/]windows[\\/]system32.*")
                        message("DEPENDENCY: ${_file}")
                        file(COPY ${_file} DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                    endif()
                endforeach()

                # Collect our libs
                file(COPY $<TARGET_FILE:ClamAV::libclamav> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                if ($<TARGET_EXISTS:ClamAV::libmspack>)
                    file(COPY $<TARGET_FILE:$<IF:$<TARGET_EXISTS:ClamAV::libmspack>,ClamAV::libmspack,check_clamav>> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                endif()
                if ($<TARGET_EXISTS:ClamAV::libunrar>)
                    file(COPY $<TARGET_FILE:$<IF:$<TARGET_EXISTS:ClamAV::libunrar>,ClamAV::libunrar,check_clamav>> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                endif()
                if ($<TARGET_EXISTS:ClamAV::libunrar_iface>)
                    file(COPY $<TARGET_FILE:$<IF:$<TARGET_EXISTS:ClamAV::libunrar_iface>,ClamAV::libunrar_iface,check_clamav>> DESTINATION $<TARGET_FILE_DIR:check_clamav>)
                endif()
            ]])
        endif()

        file(GENERATE OUTPUT GetLibs-$<CONFIG>.ctest CONTENT ${GEN_SCRIPT})
        set_directory_properties(PROPERTIES TEST_INCLUDE_FILES ${CMAKE_CURRENT_SOURCE_DIR}/Run-GetLibs.ctest)
    endif()
endif()

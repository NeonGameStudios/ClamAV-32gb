cmake_minimum_required(VERSION 3.16)
project(ClamAVPrivateRAMResidencyBridge LANGUAGES C)

# Deliberately separate from scanner activation. No installation/export target.
# The qualification launcher supplies the initial-namespace capability at run
# time; configuring/building this project does not assert deployment eligibility.
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR
   NOT CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64" OR
   NOT CMAKE_C_COMPILER_ID STREQUAL "GNU")
    message(FATAL_ERROR "This private bridge currently qualifies GNU/Linux x86-64 only")
endif()
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_INTERPROCEDURAL_OPTIMIZATION OFF)
option(RRB_SANITIZERS "Build the private bridge with address/undefined sanitizers" OFF)
find_package(Threads REQUIRED)
get_filename_component(RRB_SOURCE_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
set(RRB_SOURCES
    "${RRB_SOURCE_ROOT}/libclamav/ram_proof_custody.c"
    "${RRB_SOURCE_ROOT}/libclamav/ram_residency_proof.c"
    "${RRB_SOURCE_ROOT}/libclamav/ram_observer_context.c"
    "${RRB_SOURCE_ROOT}/libclamav/ram_owned_residency.c"
    "${RRB_SOURCE_ROOT}/libclamav/ram_residency_bridge.c")
add_library(rrb_objects OBJECT ${RRB_SOURCES})
set_target_properties(rrb_objects PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_definitions(rrb_objects PRIVATE _FILE_OFFSET_BITS=64)
target_compile_options(rrb_objects PRIVATE -Wall -Wextra -Wformat=2 -Werror -fno-lto)
target_link_libraries(rrb_objects PRIVATE Threads::Threads)
add_library(clamav_ram_residency MODULE $<TARGET_OBJECTS:rrb_objects>)
target_link_libraries(clamav_ram_residency PRIVATE Threads::Threads ${CMAKE_DL_LIBS})

add_executable(check_ram_residency_bridge
    "${RRB_SOURCE_ROOT}/unit_tests/check_ram_residency_bridge.c"
    $<TARGET_OBJECTS:rrb_objects>)
target_compile_definitions(check_ram_residency_bridge PRIVATE _FILE_OFFSET_BITS=64)
target_compile_options(check_ram_residency_bridge PRIVATE -Wall -Wextra -Wformat=2 -Werror -fno-lto)
target_link_libraries(check_ram_residency_bridge PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
# Test-only wrapper seams are linked into the executable, never the module.
target_link_options(check_ram_residency_bridge PRIVATE
    -Wl,--wrap=mmap -Wl,--wrap=mmap64 -Wl,--wrap=mincore -Wl,--wrap=munmap
    -Wl,--wrap=fcntl -Wl,--wrap=fcntl64 -Wl,--wrap=close)
if(RRB_SANITIZERS)
    foreach(target rrb_objects check_ram_residency_bridge)
        target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    endforeach()
    foreach(target clamav_ram_residency check_ram_residency_bridge)
        target_link_options(${target} PRIVATE -fsanitize=address,undefined)
    endforeach()
endif()

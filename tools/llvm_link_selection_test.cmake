cmake_minimum_required(VERSION 3.14)
if(NOT DEFINED SOURCE_ROOT OR NOT DEFINED BINARY_ROOT OR NOT DEFINED SCENARIO)
    message(FATAL_ERROR "SOURCE_ROOT, BINARY_ROOT and SCENARIO are required")
endif()
if(NOT SCENARIO MATCHES "^(monolithic|components|partial|universal|missing|backend|backend-monolithic)$")
    message(FATAL_ERROR "Unknown JIT link selection scenario: ${SCENARIO}")
endif()
execute_process(
    COMMAND "${CMAKE_COMMAND}"
        -S "${SOURCE_ROOT}/unit_tests/llvm_link_selection"
        -B "${BINARY_ROOT}/llvm-link-selection-${SCENARIO}"
        "-DSCENARIO=${SCENARIO}"
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error)
if(SCENARIO STREQUAL "backend" OR SCENARIO STREQUAL "backend-monolithic")
    if(result EQUAL 0 OR NOT error MATCHES "lacks required JIT backend: X86")
        message(FATAL_ERROR "Missing required JIT backend was not rejected: ${result}\n${output}\n${error}")
    endif()
elseif(SCENARIO STREQUAL "missing")
    if(result EQUAL 0 OR NOT error MATCHES "lacks required JIT target: LLVMmcjit")
        message(FATAL_ERROR "Missing required JIT target was not rejected: ${result}\n${output}\n${error}")
    endif()
elseif(NOT result EQUAL 0)
    message(FATAL_ERROR "JIT link selection control failed: ${result}\n${output}\n${error}")
endif()
message(STATUS "JIT link selection control passed: ${SCENARIO}")

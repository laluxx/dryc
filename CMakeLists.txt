cmake_minimum_required(VERSION 3.20)
project(dryc VERSION 0.22.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(DRYC_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(DRYC_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(DRYC_ENABLE_CLANG "Build the native Clang LibTooling backend when available" ON)
option(DRYC_REQUIRE_CLANG "Fail configure when native Clang LibTooling is unavailable" OFF)

add_library(dryc_core
    src/agent.cpp
    src/analyzer.cpp
    src/canonical.cpp
    src/clang_dependency_scanner_compat.cpp
    src/cli.cpp
    src/config.cpp
    src/evidence.cpp
    src/explorer.cpp
    src/fingerprint.cpp
    src/graph.cpp
    src/finding_evidence.cpp
    src/inspect.cpp
    src/impact.cpp
    src/incremental.cpp
    src/intelligence.cpp
    src/mission.cpp
    src/oracle.cpp
    src/platform.cpp
    src/project.cpp
    src/query.cpp
    src/report.cpp
    src/sarif.cpp
    src/semantic.cpp
    src/state.cpp
    src/terminal.cpp
    src/token_index.cpp
    src/transaction.cpp
    src/transaction_audit.cpp
    src/verify.cpp
)
target_include_directories(dryc_core PUBLIC include)

function(dryc_enable_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8)
        if(DRYC_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
        if(DRYC_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    endif()
endfunction()

function(dryc_enable_sanitizers target)
    if(DRYC_ENABLE_SANITIZERS AND CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(${target} PRIVATE -fsanitize=address,undefined)
    endif()
endfunction()

dryc_enable_warnings(dryc_core)
dryc_enable_sanitizers(dryc_core)

if(WIN32)
    target_link_libraries(dryc_core PRIVATE Psapi)
endif()

set(DRYC_CLANG_ENABLED OFF)
set(DRYC_CLANG_DEPENDENCY_SCANNER_API "unavailable")
if(DRYC_ENABLE_CLANG)
    find_package(LLVM CONFIG QUIET)
    find_package(Clang CONFIG QUIET)
    if(LLVM_FOUND AND Clang_FOUND)
        set(DRYC_CLANG_ENABLED ON)
        target_compile_definitions(dryc_core PRIVATE DRYC_HAVE_CLANG=1)
        target_include_directories(dryc_core SYSTEM PRIVATE
            ${LLVM_INCLUDE_DIRS}
            ${CLANG_INCLUDE_DIRS}
        )

        set(DRYC_CLANG_DEPENDENCY_SCANNER_LINKABLE OFF)
        if(TARGET clang-cpp)
            target_link_libraries(dryc_core PRIVATE clang-cpp)
            set(DRYC_CLANG_DEPENDENCY_SCANNER_LINKABLE ON)
            if(TARGET LLVM)
                target_link_libraries(dryc_core PRIVATE LLVM)
            endif()
        else()
            target_link_libraries(dryc_core PRIVATE
                clangTooling
                clangToolingSyntax
                clangFrontend
                clangSerialization
                clangDriver
                clangParse
                clangSema
                clangAnalysis
                clangASTMatchers
                clangAST
                clangIndex
                clangLex
                clangBasic
            )
            if(TARGET clangDependencyScanning)
                target_link_libraries(dryc_core PRIVATE clangDependencyScanning)
                set(DRYC_CLANG_DEPENDENCY_SCANNER_LINKABLE ON)
            endif()
        endif()

        if(DRYC_CLANG_DEPENDENCY_SCANNER_LINKABLE)
            include(cmake/DetectClangDependencyScanner.cmake)
            dryc_detect_clang_dependency_scanner(
                DRYC_CLANG_DEPENDENCY_SCANNER_API
                ${LLVM_INCLUDE_DIRS}
                ${CLANG_INCLUDE_DIRS}
            )
            if(DRYC_CLANG_DEPENDENCY_SCANNER_API STREQUAL "options")
                target_compile_definitions(dryc_core PRIVATE
                    DRYC_HAVE_CLANG_DEPENDENCY_SCANNER=1
                    DRYC_CLANG_DEPS_OPTIONS_API=1
                )
            elseif(DRYC_CLANG_DEPENDENCY_SCANNER_API STREQUAL "constructor")
                target_compile_definitions(dryc_core PRIVATE
                    DRYC_HAVE_CLANG_DEPENDENCY_SCANNER=1
                    DRYC_CLANG_DEPS_CONSTRUCTOR_API=1
                )
            endif()
        endif()
    endif()
endif()

if(DRYC_REQUIRE_CLANG AND NOT DRYC_CLANG_ENABLED)
    message(FATAL_ERROR "dryc: DRYC_REQUIRE_CLANG=ON but LLVM/Clang development packages were not found")
endif()

if(DRYC_CLANG_ENABLED)
    message(STATUS "dryc: native Clang LibTooling backend enabled")
    if(DRYC_CLANG_DEPENDENCY_SCANNER_API STREQUAL "options")
        message(STATUS "dryc: Clang dependency scanner uses the options API")
    elseif(DRYC_CLANG_DEPENDENCY_SCANNER_API STREQUAL "constructor")
        message(STATUS "dryc: Clang dependency scanner uses the constructor API")
    else()
        message(STATUS "dryc: Clang dependency scanner unavailable or unsupported")
    endif()
else()
    message(STATUS "dryc: Clang LibTooling not found; lexical fallback will be built")
endif()

add_executable(dryc src/main.cpp)
target_link_libraries(dryc PRIVATE dryc_core)
dryc_enable_warnings(dryc)
dryc_enable_sanitizers(dryc)

include(GNUInstallDirs)
install(TARGETS dryc RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES README.org DESTINATION ${CMAKE_INSTALL_DOCDIR})
install(DIRECTORY docs/ DESTINATION ${CMAKE_INSTALL_DOCDIR} FILES_MATCHING PATTERN "*.org")

include(CTest)

if(BUILD_TESTING)
    find_package(Python3 COMPONENTS Interpreter REQUIRED)

    add_executable(dryc_tests tests/tests.cpp)
    target_link_libraries(dryc_tests PRIVATE dryc_core)
    # The suite intentionally uses assert-style invariant checks. Release builds
    # normally define NDEBUG, which would silently erase those checks; tests must
    # remain executable evidence in every configuration.
    if(MSVC)
        target_compile_options(dryc_tests PRIVATE /UNDEBUG)
    else()
        target_compile_options(dryc_tests PRIVATE -UNDEBUG)
    endif()
    dryc_enable_warnings(dryc_tests)
    dryc_enable_sanitizers(dryc_tests)
    add_test(NAME dryc_tests COMMAND dryc_tests)
    add_test(NAME dryc_windows_portability_smoke
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/scripts/windows-portability-smoke.py $<TARGET_FILE:dryc>)
    if(NOT DRYC_ENABLE_SANITIZERS)
        add_test(NAME dryc_memory_footprint_smoke
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/scripts/memory-footprint-smoke.py $<TARGET_FILE:dryc>)
    endif()

    if(NOT WIN32)
        add_test(NAME dryc_benchmark_smoke
            COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/benchmark-smoke.sh $<TARGET_FILE:dryc>)
        add_test(NAME dryc_cli_smoke
            COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/cli-smoke.sh $<TARGET_FILE:dryc>)
        add_test(NAME dryc_explorer_smoke
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/scripts/explorer-smoke.py $<TARGET_FILE:dryc>)
        add_test(NAME dryc_incremental_oracle_smoke
            COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/incremental-oracle-smoke.sh $<TARGET_FILE:dryc>)
        add_test(NAME dryc_differential_retrieval_smoke
            COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/differential-retrieval-smoke.sh $<TARGET_FILE:dryc>)
        add_test(NAME dryc_transaction_recovery_smoke
            COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/transaction-recovery-smoke.sh $<TARGET_FILE:dryc>)
        add_test(NAME dryc_detector_replay_smoke
            COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/detector-replay-smoke.sh $<TARGET_FILE:dryc>)
        add_test(NAME dryc_partial_detector_smoke
            COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/partial-detector-smoke.sh $<TARGET_FILE:dryc>)
        add_test(NAME dryc_transaction_audit_gc_smoke
            COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/transaction-audit-gc-smoke.sh $<TARGET_FILE:dryc>)
        add_test(NAME dryc_transaction_compaction_smoke
            COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/transaction-compaction-smoke.sh $<TARGET_FILE:dryc>)
        add_test(NAME dryc_clang_deps_compat_smoke
            COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/clang-deps-compat-smoke.sh
                         ${CMAKE_CXX_COMPILER} ${CMAKE_SOURCE_DIR})
        add_test(NAME dryc_work_budget_smoke
            COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/work-budget-smoke.sh $<TARGET_FILE:dryc>)
        add_test(NAME dryc_retention_policy_smoke
            COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/retention-policy-smoke.sh $<TARGET_FILE:dryc>)
        add_test(NAME dryc_transaction_concurrency_smoke
            COMMAND bash ${CMAKE_SOURCE_DIR}/scripts/transaction-concurrency-smoke.sh $<TARGET_FILE:dryc>)
    endif()

    if(DRYC_CLANG_ENABLED)
        add_executable(dryc_native_tests tests/native_tests.cpp)
        target_link_libraries(dryc_native_tests PRIVATE dryc_core)
        if(MSVC)
            target_compile_options(dryc_native_tests PRIVATE /UNDEBUG)
        else()
            target_compile_options(dryc_native_tests PRIVATE -UNDEBUG)
        endif()
        dryc_enable_warnings(dryc_native_tests)
        dryc_enable_sanitizers(dryc_native_tests)
        add_test(NAME dryc_native_tests COMMAND dryc_native_tests)
    endif()
endif()

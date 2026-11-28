cmake_minimum_required(VERSION 3.16)

# -----------------------------------------------------------------------------
# Single source of truth for the version number.
# Bump this (and CHANGELOG.md) for every release, then tag the commit as
# v<MAJOR>.<MINOR>.<PATCH>. CI refuses to release a tag that does not match.
# -----------------------------------------------------------------------------
project(WheaDumpRec
        VERSION 1.1.0
        DESCRIPTION "WHEA / UEFI CPER error record decoder"
        LANGUAGES C)

if(MSVC)
    # Static CRT: dumprec.exe runs on a bare test server without the VC++ redist.
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    enable_language(RC)
endif()

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(GEN_DIR ${CMAKE_BINARY_DIR}/generated)
file(MAKE_DIRECTORY ${GEN_DIR})

# Static version numbers (from project()).
configure_file(src/version.h.in ${GEN_DIR}/dumprec_version.h @ONLY)

# Git describe / commit hash, refreshed on every build (not only at configure).
add_custom_target(gitversion
    COMMAND ${CMAKE_COMMAND}
            -DSRC_DIR=${CMAKE_SOURCE_DIR}
            -DOUT_FILE=${GEN_DIR}/dumprec_gitversion.h
            -DPROJECT_VERSION=${PROJECT_VERSION}
            -P ${CMAKE_SOURCE_DIR}/cmake/GitVersion.cmake
    BYPRODUCTS ${GEN_DIR}/dumprec_gitversion.h
    COMMENT "Updating git version information"
    VERBATIM)

set(DUMPREC_SOURCES
    src/main.c
    src/out.c
    src/guids.c
    src/cper.c
    src/sec_proc.c
    src/sec_mem.c
    src/sec_pcie.c
    src/sec_pci.c
    src/sec_whea.c
    src/gesb.c
    src/rawinput.c
    src/reclist.c
    src/evtlog_win.c)

if(WIN32)
    list(APPEND DUMPREC_SOURCES src/dumprec.rc)
endif()

add_executable(dumprec ${DUMPREC_SOURCES})
add_dependencies(dumprec gitversion)
target_include_directories(dumprec PRIVATE src ${GEN_DIR})

if(MSVC)
    target_compile_options(dumprec PRIVATE /W4 /WX- /utf-8 /sdl)
    target_compile_definitions(dumprec PRIVATE _CRT_SECURE_NO_WARNINGS WIN32_LEAN_AND_MEAN)
    target_link_libraries(dumprec PRIVATE wevtapi)
else()
    target_compile_options(dumprec PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

# -----------------------------------------------------------------------------
# Tests: decode the sample records in tests/samples and compare against
# tests/expected. Run with:  ctest --test-dir build -C Release
# -----------------------------------------------------------------------------
enable_testing()
file(GLOB DUMPREC_TEST_SAMPLES RELATIVE ${CMAKE_SOURCE_DIR}/tests/samples
     ${CMAKE_SOURCE_DIR}/tests/samples/*)
# Naming convention: gesb_* / bert_* samples are Generic Error Status Block
# input (/g); *_bad_* is expected to exit 3 (consistency problems);
# bert_table exits 1 (table, not error data).
foreach(sample ${DUMPREC_TEST_SAMPLES})
    get_filename_component(stem ${sample} NAME_WE)
    set(opt /b)
    set(rc 0)
    if(stem MATCHES "^(gesb|bert)_")
        set(opt /g)
    endif()
    if(stem MATCHES "_bad_")
        set(rc 3)
    endif()
    if(stem STREQUAL "bert_table")
        set(rc 1)
    endif()
    add_test(NAME decode_${stem}
        COMMAND ${CMAKE_COMMAND}
                -DEXE=$<TARGET_FILE:dumprec> -DOPT=${opt} -DEXPECT_RC=${rc}
                -DINPUT=${CMAKE_SOURCE_DIR}/tests/samples/${sample}
                -DEXPECTED=${CMAKE_SOURCE_DIR}/tests/expected/${stem}.txt
                -DACTUAL=${CMAKE_BINARY_DIR}/test-out/${stem}.txt
                -P ${CMAKE_SOURCE_DIR}/tests/RunTest.cmake)
endforeach()
# Summary (/l) and hex-dump (/d) modes
add_test(NAME summary_eventviewer_xml
    COMMAND ${CMAKE_COMMAND}
            -DEXE=$<TARGET_FILE:dumprec> -DARGS=/l
            -DINPUT=${CMAKE_SOURCE_DIR}/tests/samples/eventviewer_two_events.xml
            -DEXPECTED=${CMAKE_SOURCE_DIR}/tests/expected/summary_eventviewer_xml.txt
            -DACTUAL=${CMAKE_BINARY_DIR}/test-out/summary_eventviewer_xml.txt
            -P ${CMAKE_SOURCE_DIR}/tests/RunTest.cmake)
add_test(NAME hexdump_concat
    COMMAND ${CMAKE_COMMAND}
            -DEXE=$<TARGET_FILE:dumprec> -DARGS=/d
            -DINPUT=${CMAKE_SOURCE_DIR}/tests/samples/concat_two_records.bin
            -DEXPECTED=${CMAKE_SOURCE_DIR}/tests/expected/hexdump_concat.txt
            -DACTUAL=${CMAKE_BINARY_DIR}/test-out/hexdump_concat.txt
            -P ${CMAKE_SOURCE_DIR}/tests/RunTest.cmake)
add_test(NAME summary_gesb_bad
    COMMAND ${CMAKE_COMMAND}
            -DEXE=$<TARGET_FILE:dumprec> -DARGS=/l -DOPT=/g -DEXPECT_RC=3
            -DINPUT=${CMAKE_SOURCE_DIR}/tests/samples/gesb_bad_lengths.bin
            -DEXPECTED=${CMAKE_SOURCE_DIR}/tests/expected/summary_gesb_bad.txt
            -DACTUAL=${CMAKE_BINARY_DIR}/test-out/summary_gesb_bad.txt
            -P ${CMAKE_SOURCE_DIR}/tests/RunTest.cmake)
add_test(NAME version_banner COMMAND dumprec /v)
set_tests_properties(version_banner PROPERTIES
    PASS_REGULAR_EXPRESSION "dumprec ${PROJECT_VERSION}")

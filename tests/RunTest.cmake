# Decode one sample and compare the output with the golden file.
#   cmake -DEXE=dumprec -DINPUT=tests/samples/x.bin -DEXPECTED=tests/expected/x.txt
#         -DACTUAL=build/test-out/x.txt [-DARGS="/l"] -P RunTest.cmake
# Set environment variable DUMPREC_UPDATE_EXPECTED=1 to regenerate golden files.

get_filename_component(_dir ${INPUT} DIRECTORY)
get_filename_component(_name ${INPUT} NAME)
separate_arguments(_extra UNIX_COMMAND "${ARGS}")

# Run from the sample directory with a bare file name so the output does not
# contain machine-specific paths.
execute_process(COMMAND ${EXE} /q ${_extra} /b ${_name}
                WORKING_DIRECTORY ${_dir}
                OUTPUT_VARIABLE _out
                ERROR_VARIABLE _err
                RESULT_VARIABLE _rc)
if(NOT _rc EQUAL 0)
    message(FATAL_ERROR "dumprec exited with ${_rc}\n${_err}")
endif()
string(REPLACE "\r\n" "\n" _out "${_out}")

get_filename_component(_adir ${ACTUAL} DIRECTORY)
file(MAKE_DIRECTORY ${_adir})
file(WRITE ${ACTUAL} "${_out}")

if("$ENV{DUMPREC_UPDATE_EXPECTED}" STREQUAL "1")
    file(WRITE ${EXPECTED} "${_out}")
    message(STATUS "updated ${EXPECTED}")
    return()
endif()

if(NOT EXISTS ${EXPECTED})
    message(FATAL_ERROR "missing golden file ${EXPECTED} (run with DUMPREC_UPDATE_EXPECTED=1)")
endif()
file(READ ${EXPECTED} _exp)
string(REPLACE "\r\n" "\n" _exp "${_exp}")
if(NOT _out STREQUAL _exp)
    message(FATAL_ERROR "output differs from ${EXPECTED}\nactual output written to ${ACTUAL}")
endif()

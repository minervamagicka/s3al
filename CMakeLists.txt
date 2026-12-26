cmake_minimum_required(VERSION 3.21)

project(
    s3al
    VERSION 0.1.0
    DESCRIPTION "Sims 3 Address Library (s3al) - Universal .asi compatibility bridge"
    LANGUAGES CXX
)

# When s3al is pulled in via FetchContent or add_subdirectory(), only expose the
# header-only s3al::client target by default so consumer mod builds stay clean.
option(S3AL_BUILD_RUNTIME "Build the s3al.asi runtime module" ${PROJECT_IS_TOP_LEVEL})
option(S3AL_BUILD_EXAMPLES "Build example .asi consumer mod" ${PROJECT_IS_TOP_LEVEL})
option(S3AL_BUILD_TESTS "Build s3al C++ unit tests" ${PROJECT_IS_TOP_LEVEL})

# ----------------------------------------------------------------------------
# Header-only Client SDK target for .asi mod developers (s3al::client)
# ----------------------------------------------------------------------------
add_library(s3al_client INTERFACE)
add_library(s3al::client ALIAS s3al_client)

target_include_directories(
    s3al_client
    INTERFACE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)
target_compile_features(s3al_client INTERFACE cxx_std_17)

# ----------------------------------------------------------------------------
# s3al.asi Runtime (32-bit x86 Windows DLL renamed to .asi)
# ----------------------------------------------------------------------------
if(S3AL_BUILD_RUNTIME)
    if(NOT WIN32)
        message(FATAL_ERROR "s3al.asi runtime requires targeting Windows (Win32 / x86).")
    endif()

    if(CMAKE_SIZEOF_VOID_P AND NOT CMAKE_SIZEOF_VOID_P EQUAL 4)
        message(
            WARNING
            "The Sims 3 is a 32-bit (x86) game, but CMake is currently configured for "
            "${CMAKE_SIZEOF_VOID_P}-byte pointers. Configure with `cmake -A Win32` for in-game use."
        )
    endif()

    add_library(
        s3al_runtime SHARED
        src/dllmain.cpp
        src/s3al.def
    )

    target_include_directories(s3al_runtime PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_features(s3al_runtime PRIVATE cxx_std_17)

    set_target_properties(
        s3al_runtime
        PROPERTIES
            OUTPUT_NAME "s3al"
            PREFIX ""
            SUFFIX ".asi"
    )

    if(MSVC)
        target_compile_options(s3al_runtime PRIVATE /W4 /permissive- /EHsc /utf-8)
    else()
        target_compile_options(s3al_runtime PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    # Compile s3al.bin alongside s3al.asi if Python 3 is available.
    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_custom_command(
            TARGET s3al_runtime
            POST_BUILD
            COMMAND
                "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/build_db.py"
                --out-bin "$<TARGET_FILE_DIR:s3al_runtime>/s3al.bin"
                --no-header
            COMMENT "Compiling s3al.bin into output directory"
        )
    endif()
endif()

# ----------------------------------------------------------------------------
# Example .asi Mod
# ----------------------------------------------------------------------------
if(S3AL_BUILD_EXAMPLES AND WIN32)
    add_library(example_mod SHARED examples/example_mod.cpp)
    target_link_libraries(example_mod PRIVATE s3al::client)
    set_target_properties(
        example_mod
        PROPERTIES
            OUTPUT_NAME "s3al_example_mod"
            PREFIX ""
            SUFFIX ".asi"
    )
    if(MSVC)
        target_compile_options(example_mod PRIVATE /W4 /permissive- /EHsc /utf-8)
    endif()
endif()

# ----------------------------------------------------------------------------
# Unit Tests
# ----------------------------------------------------------------------------
if(S3AL_BUILD_TESTS)
    enable_testing()
    add_executable(s3al_test_database tests/test_database.cpp)
    target_include_directories(s3al_test_database PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_features(s3al_test_database PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(s3al_test_database PRIVATE /W4 /permissive- /EHsc /utf-8)
    else()
        target_compile_options(s3al_test_database PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(
        NAME s3al_test_database
        COMMAND s3al_test_database "${CMAKE_CURRENT_SOURCE_DIR}/dist/s3al.bin"
    )

    if(S3AL_BUILD_RUNTIME AND WIN32)
        add_executable(s3al_test_client tests/test_client_integration.cpp)
        target_link_libraries(s3al_test_client PRIVATE s3al::client)
        add_dependencies(s3al_test_client s3al_runtime)
        if(MSVC)
            target_compile_options(s3al_test_client PRIVATE /W4 /permissive- /EHsc /utf-8)
        endif()
        add_test(
            NAME s3al_test_client
            COMMAND s3al_test_client
        )
    endif()
endif()

cmake_minimum_required(VERSION 3.20)
project(wsp_cpp VERSION 1.0.0 LANGUAGES CXX)

option(WSP_CPP_BUILD_EXAMPLES "Build the C++20 WSP example executable" ON)

set(WSP_C_INCLUDE_DIR "${CMAKE_CURRENT_LIST_DIR}/../c")
set(WSP_DEFAULT_LIB_DIRS
    "${CMAKE_CURRENT_LIST_DIR}/../../target/release"
    "${CMAKE_CURRENT_LIST_DIR}/../../target/debug"
)

find_library(WSP_NATIVE_LIBRARY
    NAMES wsp.dll wsp
    HINTS ${WSP_LIB_DIR} ${WSP_DEFAULT_LIB_DIRS}
    DOC "Path to native wsp library (wsp.dll.lib, libwsp.so, or libwsp.dylib)"
)

if(NOT WSP_NATIVE_LIBRARY)
    message(FATAL_ERROR
        "Could not locate native WSP library (`wsp.dll.lib` / `libwsp.so` / `libwsp.dylib`). "
        "Build it first with `cargo build --release --lib` or pass -DWSP_LIB_DIR=<dir>."
    )
endif()

add_library(wsp_cpp INTERFACE)
add_library(wsp::cpp ALIAS wsp_cpp)

target_compile_features(wsp_cpp INTERFACE cxx_std_20)
target_include_directories(wsp_cpp INTERFACE
    "${CMAKE_CURRENT_LIST_DIR}/include"
    "${WSP_C_INCLUDE_DIR}"
)
target_link_libraries(wsp_cpp INTERFACE "${WSP_NATIVE_LIBRARY}")

if(WSP_CPP_BUILD_EXAMPLES)
    add_executable(wsp_cpp_example "${CMAKE_CURRENT_LIST_DIR}/example.cpp")
    target_link_libraries(wsp_cpp_example PRIVATE wsp::cpp)

    if(MSVC)
        target_compile_options(wsp_cpp_example PRIVATE /W4 /permissive- /Zc:__cplusplus)
    else()
        target_compile_options(wsp_cpp_example PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    if(WIN32)
        get_filename_component(WSP_NATIVE_DIR "${WSP_NATIVE_LIBRARY}" DIRECTORY)
        if(EXISTS "${WSP_NATIVE_DIR}/wsp.dll")
            add_custom_command(TARGET wsp_cpp_example POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "${WSP_NATIVE_DIR}/wsp.dll"
                    "$<TARGET_FILE_DIR:wsp_cpp_example>/wsp.dll"
            )
        endif()
    elseif(UNIX AND NOT APPLE)
        get_filename_component(WSP_NATIVE_DIR "${WSP_NATIVE_LIBRARY}" DIRECTORY)
        set_target_properties(wsp_cpp_example PROPERTIES
            BUILD_RPATH "${WSP_NATIVE_DIR}"
            INSTALL_RPATH "$ORIGIN"
        )
    elseif(APPLE)
        get_filename_component(WSP_NATIVE_DIR "${WSP_NATIVE_LIBRARY}" DIRECTORY)
        set_target_properties(wsp_cpp_example PROPERTIES
            BUILD_RPATH "${WSP_NATIVE_DIR}"
            INSTALL_RPATH "@executable_path"
        )
    endif()
endif()

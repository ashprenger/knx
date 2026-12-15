# Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
# SPDX-License-Identifier: MIT

cmake_minimum_required(VERSION 3.28)

project(knx VERSION 0.1.0 LANGUAGES CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

option(KNX_BUILD_TESTS "Build the KNX unit tests" ${PROJECT_IS_TOP_LEVEL})
option(KNX_BUILD_EXAMPLES "Build the KNX usage examples" ${PROJECT_IS_TOP_LEVEL})

# -----------------------------------------------------------------------------
# Static library target
# -----------------------------------------------------------------------------
add_library(knx STATIC
        src/tools.cpp
        src/cemi_frame.cpp
        src/tunneling_ack.cpp
)
add_library(ashprenger::knx ALIAS knx)

target_compile_features(knx PUBLIC cxx_std_20)
target_include_directories(knx PUBLIC
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

# -----------------------------------------------------------------------------
# Unit tests
# -----------------------------------------------------------------------------
if (KNX_BUILD_TESTS)
    enable_testing()
    add_executable(knx_tests tests/knx_tests.cpp)
    target_link_libraries(knx_tests PRIVATE knx)
    add_test(NAME knx_tests COMMAND knx_tests)
endif ()

# -----------------------------------------------------------------------------
# Usage examples
# -----------------------------------------------------------------------------
if (KNX_BUILD_EXAMPLES)
    foreach (example_name
            parse_tunneling_request
            build_cemi_group_write
            routing_indication
            discovery_and_connect)
        add_executable(knx_example_${example_name} examples/${example_name}.cpp)
        target_link_libraries(knx_example_${example_name} PRIVATE knx)
    endforeach ()
endif ()

# -----------------------------------------------------------------------------
# Install rules and CMake package configuration
# -----------------------------------------------------------------------------
install(TARGETS knx
        EXPORT knxTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

install(DIRECTORY include/
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(EXPORT knxTargets
        FILE knxTargets.cmake
        NAMESPACE ashprenger::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/knx
)

configure_package_config_file(
        cmake/knxConfig.cmake.in
        "${CMAKE_CURRENT_BINARY_DIR}/knxConfig.cmake"
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/knx
)

write_basic_package_version_file(
        "${CMAKE_CURRENT_BINARY_DIR}/knxConfigVersion.cmake"
        VERSION ${PROJECT_VERSION}
        COMPATIBILITY SameMajorVersion
)

install(FILES
        "${CMAKE_CURRENT_BINARY_DIR}/knxConfig.cmake"
        "${CMAKE_CURRENT_BINARY_DIR}/knxConfigVersion.cmake"
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/knx
)

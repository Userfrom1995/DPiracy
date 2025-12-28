cmake_minimum_required(VERSION 3.10)
project(DPiracy VERSION 1.0.0 LANGUAGES C)

# Set C standard
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Build type
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# Compiler flags
set(CMAKE_C_FLAGS "-Wall -Wextra")
set(CMAKE_C_FLAGS_DEBUG "-g -O0 -DDEBUG")
set(CMAKE_C_FLAGS_RELEASE "-O3 -DNDEBUG")

# Find required packages
find_package(PkgConfig REQUIRED)

# Find libpcap
pkg_check_modules(PCAP REQUIRED libpcap)
if(NOT PCAP_FOUND)
    message(FATAL_ERROR "libpcap not found. Install with: sudo apt-get install libpcap-dev")
endif()

# Find cJSON
pkg_check_modules(CJSON REQUIRED libcjson)
if(NOT CJSON_FOUND)
    message(FATAL_ERROR "libcjson not found. Install with: sudo apt-get install libcjson-dev")
endif()

# Find Tshark executable
find_program(TSHARK_EXECUTABLE NAMES tshark)

if(NOT TSHARK_EXECUTABLE)
    message(FATAL_ERROR "Tshark not found. Install with: sudo apt-get install tshark")
endif()

# Include directories
include_directories(src/include)

# Source files
set(SOURCES
    src/main.c
    src/core/capture.c
    src/core/parser.c
    src/core/output.c
)

# Create executable
add_executable(dpiracy ${SOURCES})

# Link libraries
if(WIN32)
    target_link_libraries(dpiracy 
        ${PCAP_LIBRARIES}
        ${CJSON_LIBRARIES}
        ws2_32
        iphlpapi
    )
else()
    target_link_libraries(dpiracy 
        ${PCAP_LIBRARIES}
        ${CJSON_LIBRARIES}
        pthread
    )
endif()

# Include directories for libraries
target_include_directories(dpiracy PRIVATE 
    ${PCAP_INCLUDE_DIRS}
    ${CJSON_INCLUDE_DIRS}
)

# Compiler definitions
target_compile_definitions(dpiracy PRIVATE 
    ${PCAP_CFLAGS_OTHER}
    ${CJSON_CFLAGS_OTHER}
)

# Windows-specific definitions
if(WIN32)
    target_compile_definitions(dpiracy PRIVATE _WIN32)
endif()

# Install target
install(TARGETS dpiracy
    RUNTIME DESTINATION bin
)

# Create output directory
file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/output)

# Custom targets
add_custom_target(deps
    COMMAND sudo apt-get update
    COMMAND sudo apt-get install -y libpcap-dev libcjson-dev build-essential cmake golang-go tshark
    COMMENT "Installing system dependencies"
)

add_custom_target(setup-dashboard
    COMMAND cd ${CMAKE_SOURCE_DIR}/dashboard && go mod tidy
    COMMENT "Setting up Go dashboard dependencies"
)

add_custom_target(build-dashboard
    COMMAND cd ${CMAKE_SOURCE_DIR}/dashboard && go build -o dpiracy-dashboard
    COMMENT "Building Go dashboard"
)

add_custom_target(run-dashboard-terminal
    COMMAND cd ${CMAKE_SOURCE_DIR}/dashboard && go run . -mode terminal
    COMMENT "Starting terminal dashboard"
)

add_custom_target(run-dashboard-web
    COMMAND cd ${CMAKE_SOURCE_DIR}/dashboard && go run . -mode web
    COMMENT "Starting web dashboard"
)

# Print build information
message(STATUS "DPiracy Build Configuration:")
message(STATUS "  Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "  C Compiler: ${CMAKE_C_COMPILER}")
message(STATUS "  Install prefix: ${CMAKE_INSTALL_PREFIX}")
message(STATUS "  libpcap found: ${PCAP_FOUND}")
message(STATUS "  libcjson found: ${CJSON_FOUND}")
message(STATUS "  tshark found: ${TSHARK_EXECUTABLE}")

# # Help target
# add_custom_target(help
#     COMMAND echo "DPiracy CMake Build System"
#     COMMAND echo "Available targets:"
#     COMMAND echo "  all           - Build the project"
#     COMMAND echo "  dpiracy       - Build main executable"
#     COMMAND echo "  clean         - Clean build files"
#     COMMAND echo "  install       - Install to system"
#     COMMAND echo "  deps          - Install system dependencies"
#     COMMAND echo "  setup-dashboard - Install dashboard dependencies"
#     COMMAND echo "  run-dashboard - Start dashboard server"
#     COMMAND echo ""
#     COMMAND echo "Usage:"
#     COMMAND echo "  mkdir build && cd build"
#     COMMAND echo "  cmake .."
#     COMMAND echo "  make"
#     COMMAND echo "  sudo ./dpiracy -i <interface>"
# )
# add_custom_target(run-tshark
#     COMMAND ${TSHARK_EXECUTABLE} -v
#     COMMENT "Running tshark to verify installation"
#)

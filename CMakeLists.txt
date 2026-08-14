cmake_minimum_required(VERSION 3.16)
project(OOADump)
include(CheckIPOSupported)

set(CMAKE_POLICY_DEFAULT_CMP0069 NEW)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

check_ipo_supported(RESULT ipo_supported)
if(ipo_supported)
    set(CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
endif()

if(MSVC)
	add_compile_options(
        $<$<CONFIG:Release>:/Gw>
        $<$<CONFIG:Release>:/MP>
	)
endif()

set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)

add_subdirectory(thirdparty/mbedtls SYSTEM)

add_executable(${PROJECT_NAME}
    OOADump.cpp
)

target_compile_options(${PROJECT_NAME} PRIVATE
    $<$<CXX_COMPILER_ID:MSVC>:/W4 /WX>
    $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall -Wextra -Werror>
)

target_link_libraries(${PROJECT_NAME} PRIVATE
    Imagehlp.lib
    mbedtls
    mbedx509
    tfpsacrypto
)

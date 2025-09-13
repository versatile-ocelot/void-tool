cmake_minimum_required (VERSION 3.10)

# Boost detection changed since 3.30, either bump minimum_required or set this CMP.
if (POLICY CMP0167)
    cmake_policy(SET CMP0167 NEW)
endif()

set(CMAKE_DISABLE_IN_SOURCE_BUILD ON)

project(void-test)

find_package(ZLIB REQUIRED)
if(NOT ZLIB_FOUND)
	message(FATAL_ERROR "Zlib library not found")
endif()

find_package(OpenSSL REQUIRED)
if(NOT OPENSSL_FOUND)
	message(FATAL_ERROR "OpenSSL library not found")
endif()

find_package(OpenSSL REQUIRED)
if(NOT OPENSSL_FOUND)
	message(FATAL_ERROR "OpenSSL library not found")
endif()

find_package(Boost 1.78 REQUIRED COMPONENTS program_options)
if(NOT Boost_FOUND)
	message(FATAL_ERROR "Boost not found!")
endif()


add_executable(void-test
	src/main.cxx
	src/crypto_helpers.cxx
	src/zlib_helpers.cxx
)

target_link_libraries(void-test
       	PRIVATE
       	ZLIB::ZLIB
	OpenSSL::Crypto
	Boost::program_options
)

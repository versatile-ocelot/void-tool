#include <stdexcept>
#include <zlib.h>


#include "zlib_helpers.h"

std::vector<uint8_t> zlib_compress(std::vector<uint8_t> const& data, int level)
{
	size_t compressed_size = compressBound(data.size());
	std::vector<uint8_t> compressed_data(compressed_size);

	if (Z_OK != compress2(compressed_data.data(), &compressed_size, data.data(), data.size(), level)) {
		throw std::runtime_error("Compression failed");
	}

	compressed_data.resize(compressed_size);
	return compressed_data;
}

std::vector<uint8_t> zlib_decompress(std::vector<uint8_t> const& data, size_t expected_length)
{
	std::vector<uint8_t> decompressed_data(expected_length);

	if (Z_OK != uncompress(decompressed_data.data(), &expected_length, data.data(), data.size())) {
		throw std::runtime_error("Decompression failed");
	}

	return decompressed_data;
} 

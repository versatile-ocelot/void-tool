#pragma once

#include <vector>
#include <cstdint>

/** @brief Compress data in-memory
 * @param[in] data to compress
 * @returns compressed data
 */
std::vector<uint8_t> zlib_compress(std::vector<uint8_t> const& data, int level);

/** @brief Decompress data in-memory
 * @param[in] data to decompress
 * @returns decompressed data
 */
std::vector<uint8_t> zlib_decompress(std::vector<uint8_t> const& data, size_t original_size);
 

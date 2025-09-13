#include <iostream>
#include <cstdint>
#include <iomanip>
#include <fstream>

#include <zlib.h>

#include <openssl/evp.h>
#include <openssl/pem.h>

#include <boost/program_options.hpp>

#include "crypto_helpers.h"
#include "zlib_helpers.h"

namespace po = boost::program_options;

std::vector<uint8_t> string_to_vector(std::string const& str)
{
	return std::vector<uint8_t>(str.begin(), str.end());
}

std::string vector_to_string(std::vector<uint8_t> const& vec)
{
	return std::string(vec.begin(), vec.end());
}

void print_hex(std::string const& tag, std::vector<uint8_t> const& vec)
{
	std::cout << tag << " (" << std::dec << vec.size() << ") : ";
	for(auto x: vec) {
		std::cout << std::setw(2) << std::setfill('0') << std::hex << (int)x;
	}
	std::cout << std::endl;
}

#define VOID_HEADER_MAGIC 0xED25519AEC
#define VOID_HEADER_VERSION 0x01

/** @brief Header structure for encrypted file */
struct void_header {
	uint64_t magic;
	uint8_t version;
	uint64_t original_size;
	uint8_t ephemeral_key[32];
};

std::ostream& operator<<(std::ostream& s, void_header const& hdr)
{
	s.write(reinterpret_cast<const char*>(&hdr.magic), sizeof(hdr.magic));
	s.write(reinterpret_cast<const char*>(&hdr.version), sizeof(hdr.version));
	s.write(reinterpret_cast<const char*>(&hdr.original_size), sizeof(hdr.original_size));
	s.write(reinterpret_cast<const char*>(&hdr.ephemeral_key), sizeof(hdr.ephemeral_key));
	return s;
}

std::istream& operator>>(std::istream& s, void_header& hdr)
{
	s.read(reinterpret_cast<char*>(&hdr.magic), sizeof(hdr.magic));
	s.read(reinterpret_cast<char*>(&hdr.version), sizeof(hdr.version));
	s.read(reinterpret_cast<char*>(&hdr.original_size), sizeof(hdr.original_size));
	s.read(reinterpret_cast<char*>(&hdr.ephemeral_key), sizeof(hdr.ephemeral_key));
	return s;
}

  
int main(int argc, char const* argv[])
{

	bool flag_encrypt = false;
	bool flag_decrypt = false;
	int  compression  = Z_DEFAULT_COMPRESSION;

	std::string recipient_pub;
	std::string private_key;
	std::string input_path;
	std::string output_path;

	po::options_description desc("Options");
	desc.add_options()
		("help,h", "Show help")
		("encrypt,e", po::bool_switch(&flag_encrypt), "Encrypt mode (default)")
		("decrypt,d", po::bool_switch(&flag_decrypt), "Decrypt mode")
		("compression", po::value<int>(&compression)->default_value(Z_DEFAULT_COMPRESSION),
		 "Compression level (0-9), -1 = default level")
		("recipient", po::value<std::string>(&recipient_pub),
		 "Recipient public key PEM (required in --encrypt)")
		("private", po::value<std::string>(&private_key),
		 "Private key PEM (required in --decrypt)")
		("input,i",  po::value<std::string>(&input_path),
		 "Input file")
		("output,o", po::value<std::string>(&output_path),
		 "Output file");

	po::variables_map vm;
	try {
		po::store(po::parse_command_line(argc, argv, desc), vm);
		if (vm.count("help")) {
			std::cout << "ZLib version " << zlibVersion() << std::endl;
			std::cout << "OpenSSL version: " << OpenSSL_version(OPENSSL_VERSION) << std::endl;
			std::cout << "Usage: void-tool [options]\n" << desc << std::endl;
			return 0;
		}
		po::notify(vm);
	} catch (const std::exception& e) {
		std::cerr << "Error: " << e.what() << "\n\n" << desc << std::endl;
		return 1;
	}

	if (flag_encrypt && flag_decrypt) {
		std::cerr << "Error: --encrypt and --decrypt are mutually exclusive.\n";
		return 1;
	}

	enum class Mode { Encrypt, Decrypt };
	Mode mode = flag_decrypt ? Mode::Decrypt : Mode::Encrypt;


	std::ifstream input(input_path, std::ios::binary);
	if (!input) {
		std::cerr << "Error: cannot open input file: " << input_path << "\n";
		return 1;
	}
	std::ofstream output(output_path, std::ios::binary | std::ios::trunc);
	if (!output) {
		std::cerr << "Error: cannot open output file: " << output_path << "\n";
		return 1;
	}

	input.seekg(0, std::ios_base::end);
	size_t input_size = input.tellg();
	input.seekg(0);

	try {

	switch(mode) {
	case Mode::Encrypt: {
		if (!vm.count("recipient")) {
			std::cerr << "Error: --recipient is required in --encrypt mode.\n";
			return 1;
		}
		if ( (compression < 0 || compression > 9) && compression != Z_DEFAULT_COMPRESSION ) {
			std::cerr << "Error: --compression must be in [0..9].\n";
			return 1;
		}
		EVP_PKEY_ptr public_key = load_x25519_public_key(recipient_pub);
		EVP_PKEY_ptr ephem_key = generate_ephemeral_key();
		std::vector<uint8_t> secret = derive_shared_secret(ephem_key, public_key);
		auto key_material = derive_key_hkdf(secret, string_to_vector("From the Void"), string_to_vector("I come"));

		void_header hdr = {
			.magic = VOID_HEADER_MAGIC,
			.version = VOID_HEADER_VERSION,
			.original_size = input_size
		};

		size_t public_key_len = sizeof(hdr.ephemeral_key);

		if (EVP_PKEY_get_raw_public_key(ephem_key.get(), hdr.ephemeral_key, &public_key_len) <= 0) {
			throw std::runtime_error("Error getting ephemeral public key");
		}

		// This can be done using streaming approach, but for the sake of simplicity let's
		// keep it as simple in-memory buffers.
		// Current approach requires memory in size about triple as input data.
		// For example, to compress and encrypt 100mb video you'll need 300mb of memory:
		// 100mb - for original data
		// 100mb - for compressed data
		// 100mb - for encrypted data
		
		std::vector<uint8_t> input_data(input_size);
		input.read(reinterpret_cast<char*>(input_data.data()), input_size);
		auto compressed_input = zlib_compress(input_data, compression);
		auto encrypted = aes_encrypt(compressed_input, key_material);

		output << hdr;
		output.write(reinterpret_cast<char*>(encrypted.data()), encrypted.size());

		}
		break;
	case Mode::Decrypt: {
		if (!vm.count("private")) {
			std::cerr << "Error: --private is required in --decrypt mode.\n";
			return 1;
		}
		EVP_PKEY_ptr priv = load_x25519_private_key(private_key);
		void_header hdr = {0};

		input >> hdr;
		if (VOID_HEADER_MAGIC != hdr.magic || VOID_HEADER_VERSION != hdr.version) {
			throw std::runtime_error("Corrupted input file");
		}

		auto ephem_public_key = create_x25519_public_key(hdr.ephemeral_key);

		std::vector<uint8_t> secret = derive_shared_secret(priv, ephem_public_key);
		auto key_material = derive_key_hkdf(secret, string_to_vector("From the Void"), string_to_vector("I come"));

		// Same note about triple memory usage
		
		std::vector<uint8_t> input_data(input_size);
		input.read(reinterpret_cast<char*>(input_data.data()), input_size);
		auto decrypted = aes_decrypt(input_data, key_material);
		auto decompressed_input = zlib_decompress(decrypted, hdr.original_size);
		output.write(reinterpret_cast<char*>(decompressed_input.data()), decompressed_input.size());
		}
		break;
	}

	} catch(std::runtime_error const& err) {
		std::cerr << "Error: " << err.what() << std::endl;
	}

	return 0;
}

#include <iostream>
#include <openssl/kdf.h>

#include "crypto_helpers.h"

EVP_PKEY_ptr load_x25519_private_key(std::string const& filename)
{
	FILE* file = fopen(filename.c_str(), "r");

	if (!file) {
		throw std::runtime_error("Cannot open file");
	}

	EVP_PKEY* pkey = PEM_read_PrivateKey(file, nullptr, nullptr, nullptr);
	fclose(file);

	if (!pkey) {
		ERR_print_errors_fp(stderr);
		throw std::runtime_error("Failed to read private key");
		return nullptr;
	}

	if (EVP_PKEY_id(pkey) != EVP_PKEY_X25519) {
		EVP_PKEY_free(pkey);
		throw std::runtime_error("Private key is not X25519");
	}

	return EVP_PKEY_ptr(pkey);
}

EVP_PKEY_ptr load_x25519_public_key(std::string const& filename)
{
	FILE* file = fopen(filename.c_str(), "r");
	if (!file) {
		throw std::runtime_error("Cannot open file");
	}

	EVP_PKEY* pkey = PEM_read_PUBKEY(file, nullptr, nullptr, nullptr);
	fclose(file);

	if (!pkey) {
		ERR_print_errors_fp(stderr);
		throw std::runtime_error("Failed to read public key");
	}

	if (EVP_PKEY_id(pkey) != EVP_PKEY_X25519) {
		EVP_PKEY_free(pkey);
		throw std::runtime_error("Public key is not X25519");
	}

	return EVP_PKEY_ptr(pkey);
}

EVP_PKEY_ptr create_x25519_public_key(uint8_t const* raw_public_key)
{
	if (!raw_public_key) {
		throw std::runtime_error("Null pointer for public key");
	}

	EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, raw_public_key, 32);
	if (!pkey) {
		ERR_print_errors_fp(stderr);
		throw std::runtime_error("Failed to create X25519 public key from raw bytes");
	}

	return EVP_PKEY_ptr(pkey);
}

EVP_PKEY_ptr generate_ephemeral_key()
{
	EVP_PKEY_CTX_ptr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr));
	if (!ctx) {
		throw std::runtime_error("Error creating context");
	}
	if (EVP_PKEY_keygen_init(ctx.get()) <= 0) {
		throw std::runtime_error("Keygen init failed");
	}
	EVP_PKEY *eph = nullptr;
	if (EVP_PKEY_keygen(ctx.get(), &eph) <= 0) {
		throw std::runtime_error("Keygen failed");
	}
	return EVP_PKEY_ptr(eph);
}

std::vector<uint8_t> derive_shared_secret(EVP_PKEY_ptr const& priv, EVP_PKEY_ptr const& pub)
{
	EVP_PKEY_CTX_ptr ctx(EVP_PKEY_CTX_new(priv.get(), nullptr));
	if (!ctx) {
		throw std::runtime_error("Error creating context");
	}
	if (EVP_PKEY_derive_init(ctx.get()) <= 0) {
		throw std::runtime_error("EVP_PKEY_derive_init failed");
	}
	if (EVP_PKEY_derive_set_peer(ctx.get(), pub.get()) <= 0) {
		throw std::runtime_error("EVP_PKEY_derive_set_peer failed");
	}

	size_t secret_len = 0;

	if(EVP_PKEY_derive(ctx.get(), nullptr, &secret_len) <= 0) {
		throw std::runtime_error("EVP_PKEY_derive (len) failed");
	}
	std::vector<uint8_t> secret(secret_len);
	if(EVP_PKEY_derive(ctx.get(), secret.data(), &secret_len) <= 0) {
		throw std::runtime_error("EVP_PKEY_derive failed");
	}
	secret.resize(secret_len);
	return secret;
}


std::vector<uint8_t> derive_key_hkdf(
	std::vector<uint8_t> const& shared_secret,
	std::vector<uint8_t> const& salt,
	std::vector<uint8_t> const& info)
{

	EVP_PKEY_CTX_ptr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
	if (!ctx) {
		throw std::runtime_error("Failed to create HKDF context");
	}

	if (EVP_PKEY_derive_init(ctx.get()) <= 0) {
		throw std::runtime_error("Failed to initialize HKDF");
	}

	if (EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) <= 0) {
		throw std::runtime_error("Failed to set HKDF digest");
	}

	if (EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), shared_secret.data(), shared_secret.size()) <= 0) {
		throw std::runtime_error("Failed to set HKDF key");
	}

	if (!salt.empty()) {
		if (EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), salt.data(), salt.size()) <= 0) {
			throw std::runtime_error("Failed to set HKDF salt");
		}
	}

	if (!info.empty()) {
		if (EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), info.data(), info.size()) <= 0) {
			throw std::runtime_error("Failed to set HKDF info");
		}
	}

	size_t derived_len = 44;
	std::vector<uint8_t> derived_key(derived_len);

	if (EVP_PKEY_derive(ctx.get(), derived_key.data(), &derived_len) <= 0) {
		throw std::runtime_error("Failed to derive key with HKDF");
	}

	return derived_key;
}


std::vector<uint8_t> aes_encrypt(
	const std::vector<uint8_t>& plaintext,
	const std::vector<uint8_t>& key)
{
	if (key.size() != 44) {
		throw std::invalid_argument("Invalid key size");
	}

	EVP_CIPHER_CTX_ptr ctx(EVP_CIPHER_CTX_new());
	if (!ctx) {
		throw std::runtime_error("Failed to create cipher context");
	}

	const EVP_CIPHER* cipher = EVP_aes_256_ctr();

	if (EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, key.data(), key.data()+32) <= 0) {
		throw std::runtime_error("Failed to initialize encryption");
	}

	std::vector<uint8_t> encrypted(plaintext.size() + EVP_CIPHER_CTX_block_size(ctx.get()));
	int out_len = 0;

	if (EVP_EncryptUpdate(ctx.get(), encrypted.data(), &out_len,
				plaintext.data(), plaintext.size()) <= 0) {
		throw std::runtime_error("Failed to encrypt data");
	}
	int final_len = 0;
	if (EVP_EncryptFinal_ex(ctx.get(), encrypted.data() + out_len, &final_len) <= 0) {
		throw std::runtime_error("Failed to finalize encryption");
	}

	encrypted.resize(out_len + final_len);
	return encrypted;
}


std::vector<uint8_t> aes_decrypt(
	std::vector<uint8_t> const& encrypted,
	std::vector<uint8_t> const& key)
{
	if (key.size() != 44) {
		throw std::invalid_argument("Key must be 44 bytes");
	}

	EVP_CIPHER_CTX_ptr ctx(EVP_CIPHER_CTX_new());
	if (!ctx) {
		throw std::runtime_error("Failed to create cipher context");
	}

	const EVP_CIPHER* cipher = EVP_aes_256_ctr(); 

	if (EVP_DecryptInit_ex(ctx.get(), cipher, nullptr, key.data(), key.data() + 32 ) <= 0) {
		throw std::runtime_error("Failed to initialize decryption");
	}

	std::vector<uint8_t> plaintext(encrypted.size() + EVP_CIPHER_CTX_block_size(ctx.get()));
	int out_len = 0;

	if (EVP_DecryptUpdate(ctx.get(), plaintext.data(), &out_len,
				encrypted.data(), encrypted.size()) <= 0) {
		throw std::runtime_error("Failed to decrypt data");
	}

	int final_len = 0;
	int ret = EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + out_len, &final_len);
	if (ret <= 0) {
		throw std::runtime_error("Authentication failed - corrupted data");
	}

	plaintext.resize(out_len + final_len);
	return plaintext;
}


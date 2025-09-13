#pragma once
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/err.h>

#include <memory>
#include <vector>

/** @brief Smart pointer wrappers for OpenSSL structures */
struct EVP_PKEY_deleter {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
using EVP_PKEY_ptr = std::unique_ptr<EVP_PKEY, EVP_PKEY_deleter>;

struct EVP_PKEY_CTX_deleter {
    void operator()(EVP_PKEY_CTX* ctx) const noexcept { EVP_PKEY_CTX_free(ctx); }
};
using EVP_PKEY_CTX_ptr = std::unique_ptr<EVP_PKEY_CTX, EVP_PKEY_CTX_deleter>;

struct EVP_CIPHER_CTX_deleter {
    void operator()(EVP_CIPHER_CTX* ctx) const noexcept { EVP_CIPHER_CTX_free(ctx); }
};
using EVP_CIPHER_CTX_ptr = std::unique_ptr<EVP_CIPHER_CTX, EVP_CIPHER_CTX_deleter>;

/** @brief Load private X25519 key from a file */
EVP_PKEY_ptr load_x25519_private_key(std::string const& filename);

/** @brief Load public X25519 key from a file */
EVP_PKEY_ptr load_x25519_public_key(std::string const& filename);

/** @brief Generate ephemeral X25519 key */
EVP_PKEY_ptr generate_ephemeral_key();

/** @brief Create X25519 public key from raw 32 bytes */
EVP_PKEY_ptr create_x25519_public_key(uint8_t const* raw_public_key);

/** @brief Derive shared secret from two keys */
std::vector<uint8_t> derive_shared_secret(EVP_PKEY_ptr const& priv, EVP_PKEY_ptr const& pub);

/** @brief Derive key material from shared secret, see RFC 5869
 * @param[in] shared_secret 32 bytes 
 * @param[in] salt 
 * @param[in] info
 * @returns key material: 44 bytes, 32 bytes key and 12 bytes IV
 */
std::vector<uint8_t> derive_key_hkdf(
	std::vector<uint8_t> const& shared_secret,
	std::vector<uint8_t> const& salt,
	std::vector<uint8_t> const& info);

/** @brief Encrypt data using provided key material
 * Encryption algorithm: AES-256 in CTR mode with 12 bytes IV
 * @param[in] plain_text Data to encrypt
 * @param[in] key 44 bytes of key material (32 bytes key and 12 bytes IV)
 * @returns encrypted data
 */
std::vector<uint8_t> aes_encrypt(
	std::vector<uint8_t> const& plain_text,
	std::vector<uint8_t> const& key);

/** @brief Decrypt data using provided key material
 * Encryption algorithm: AES-256 in CTR mode with 12 bytes IV
 * @param[in] encrypted Data to decrypt
 * @param[in] key 44 bytes of key material (32 bytes key and 12 bytes IV)
 * @returns decrypted data
 */
std::vector<uint8_t> aes_decrypt(
	std::vector<uint8_t> const& decrypted,
	std::vector<uint8_t> const& key);


#ifndef CRYPTO_AES
#define CRYPTO_AES

#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>

#define state_bytes 16
#define state_rows 4

#define aes128_key_columns 4
#define aes128_key_total_keys 11
#define aes128_key_total_words 44

#define aes192_key_columns 6
#define aes192_key_total_keys 13
#define aes192_key_total_words 52

#define aes256_key_columns 8
#define aes256_key_total_keys 15
#define aes256_key_total_words 60


typedef uint8_t state_column[state_rows];

typedef state_column state[state_rows];

typedef state_column aes128_key[aes128_key_total_words];
typedef state_column aes192_key[aes192_key_total_words];
typedef state_column aes256_key[aes256_key_total_words];

void expand_key128(aes128_key key);
void expand_key192(aes192_key key);
void expand_key256(aes256_key key);

bool aes128_ecb_encrypt(uint8_t* plain, aes128_key key, size_t size, uint8_t* destination);
bool aes192_ecb_encrypt(uint8_t* plain, aes192_key key, size_t size, uint8_t* destination);
bool aes256_ecb_encrypt(uint8_t* plain, aes256_key key, size_t size, uint8_t* destination);

bool aes128_ecb_decrypt(uint8_t* cipher, aes128_key key, size_t size, uint8_t* destination);
bool aes192_ecb_decrypt(uint8_t* cipher, aes192_key key, size_t size, uint8_t* destination);
bool aes256_ecb_decrypt(uint8_t* cipher, aes256_key key, size_t size, uint8_t* destination);

bool aes128_cbc_encrypt(uint8_t* plain, aes128_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes192_cbc_encrypt(uint8_t* plain, aes192_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes256_cbc_encrypt(uint8_t* plain, aes256_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);

bool aes128_cbc_decrypt(uint8_t* cipher, aes128_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes192_cbc_decrypt(uint8_t* cipher, aes192_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes256_cbc_decrypt(uint8_t* cipher, aes256_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);

bool aes128_ctr_encrypt(uint8_t* plain, aes128_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes192_ctr_encrypt(uint8_t* plain, aes192_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes256_ctr_encrypt(uint8_t* plain, aes256_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);

bool aes128_ctr_decrypt(uint8_t* cipher, aes128_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes192_ctr_decrypt(uint8_t* cipher, aes192_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes256_ctr_decrypt(uint8_t* cipher, aes256_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);


#endif
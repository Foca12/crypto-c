# Description

This is an implementation of the AES algorithm written for educational purposes. It provides AES-128, AES-192, and AES-256 support in ECB, CBC and CTR modes.

## Features

- **AES-128**: ECB, CBC and CTR support for 128-bit encryption and decryption
- **AES-192**: ECB, CBC and CTR support for 192-bit encryption and decryption
- **AES-256**: ECB, CBC and CTR support for 256-bit encryption and decryption
- **Cryptographic Operations**:
  - `SubBytes` (nonlinear byte substitution)
  - `ShiftRows` (cyclic rotation of the last three rows)
  - `MixColumns` (column mixing over GF(2⁸))
  - `AddRoundKey` (XOR with the round key)
- **Key Expansion**: Automatic generation of round keys (11 round keys for AES-128, 13 for AES-192, 15 for AES-256)
- **Encryption and Decryption**: Full support for both operations

> Note: This project is educational. Do not use this code in production. See `SECURITY.md` for details.

## Compilation and Linking

Compile `main.c` and link `src/aes/aes.c` directly in a single command (no intermediate `.o` or `.so` files):

```bash
gcc -Iinclude main.c src/aes/aes.c -o main
```

## Examples

See `examples/` for usage examples.

## Multi-size AES key expansion

```c
void key128_expand(aes128_key key)
void key192_expand(aes192_key key)
void key256_expand(aes256_key key)
```

## Multi-Size AES Encryption and Decryption in ECB Mode

```c
bool aes128_ecb_encrypt(uint8_t* plain, aes128_key key, size_t size, uint8_t* destination);
bool aes192_ecb_encrypt(uint8_t* plain, aes192_key key, size_t size, uint8_t* destination);
bool aes256_ecb_encrypt(uint8_t* plain, aes256_key key, size_t size, uint8_t* destination);

bool aes128_ecb_decrypt(uint8_t* cipher, aes128_key key, size_t size, uint8_t* destination);
bool aes192_ecb_decrypt(uint8_t* cipher, aes192_key key, size_t size, uint8_t* destination);
bool aes256_ecb_decrypt(uint8_t* cipher, aes256_key key, size_t size, uint8_t* destination);
```

## Multi-Size AES Encryption and Decryption in CBC Mode

```c
bool aes128_cbc_encrypt(uint8_t* plain, aes128_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes192_cbc_encrypt(uint8_t* plain, aes192_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes256_cbc_encrypt(uint8_t* plain, aes256_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);

bool aes128_cbc_decrypt(uint8_t* cipher, aes128_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes192_cbc_decrypt(uint8_t* cipher, aes192_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes256_cbc_decrypt(uint8_t* cipher, aes256_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
```

## Multi-Size AES Encryption and Decryption in CTR Mode

```c
bool aes128_ctr_encrypt(uint8_t* plain, aes128_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes192_ctr_encrypt(uint8_t* plain, aes192_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes256_ctr_encrypt(uint8_t* plain, aes256_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);

bool aes128_ctr_decrypt(uint8_t* cipher, aes128_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes192_ctr_decrypt(uint8_t* cipher, aes192_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes256_ctr_decrypt(uint8_t* cipher, aes256_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
```

**Note: in AES CTR, encryption and decryption are the same function. In this library, both functions do the same thing and they are interchangable**

## Usage

First of all expand the key, then pass the buffer, key, buffer length, and output buffer to the matching entry point:

```c
uint8_t msg[16] = { 1, 2, 3, 4 };
uint8_t out[16], back[16];
aes128_key k = {};
key128_expand(k);
aes128_ecb_encrypt(msg, k, sizeof(msg), out);
aes128_ecb_decrypt(out, k, sizeof(out), back);
```

# How AES Works

AES is a symmetric block cipher (128-bit block size) that uses:

1. **SubBytes**: Nonlinear substitution of each byte using the S-box
2. **ShiftRows**: Cyclic rotation of the last three rows of the State matrix
3. **MixColumns**: Mixing of each column for diffusion (omitted in the final round)
4. **AddRoundKey**: Bitwise XOR with the round key
5. **Key Expansion**: Generation of 11 (AES-128), 13 (AES-192), or 15 (AES-256) round keys

For more information: [NIST FIPS 197-upd1 AES Specification](https://doi.org)

# Encryption Modes

- **ECB (Electronic Codebook)**: Simple mode where each 128-bit block is encrypted independently. ⚠️ Leaks repeated plaintext patterns.
- **CBC (Cipher Block Chaining)**: Each block is XORed with the previous ciphertext block before encryption, providing better security properties.
- **CTR (Counter)**: Turns the block cipher into a stream cipher. It encrypts a continuously incrementing counter and XORs the result with the plaintext. It does not require padding.

# Educational Note

This code was written for educational purposes to help understand the details of the AES algorithm. For real-world security applications, use proven cryptographic libraries such as **OpenSSL** or **libsodium**.

---

See also `../SECURITY.md`

**Made with ❤️ by Foca12**

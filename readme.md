# Crypto - Educational Encryption Library

An educational C library library that implements different encryption algorithms from scratch.

**Created by:** Foca12
**Creation date:** 2026  
**Language:** C

## Description

This library is still in development. Currently, it provides an implementation of the encryption algorithm AES 128, 192 and 256 in ECB, CBC and CTR modes

## Features

### AES

- **AES-128**: ECB, CBC and CTR support for 128-bit encryption
- **AES-192**: ECB, CBC and CTR support for 192-bit encryption
- **AES-256**: ECB, CBC and CTR support for 256-bit encryption
- **Cryptographic Operations**:
  - SubBytes (byte substitution)
  - ShiftRows (row rotation)
  - MixColumns (column mixing)
  - AddRoundKey (XOR with the round key)
- **Key Expansion**: Automatic generation of round keys (11 round keys for AES-128, 13 for AES-192, 15 for AES-256)
- **Encryption and Decryption**: Full support for both operations

**Standard C library**: No need for separate compilation, just have to link using gcc

> Note: This project is educational. Do not use this code in production. See security.md for details.

## Usage

This library is a standard c library — include headers in include/ and link the source file in src/algorithm to use the library (no separate compilation required).

### Compilation

```bash
gcc -Iinclude main.c src/aes/aes.c -o main
```

### Examples

See `examples/` for examples.

## 📂 Project Structure

```
crypto/
├── src/                     # Implementation of multiple algorithms and core functions
│
├── include/                 # Contains the signs of functions
│
├── examples/
│   └── aes/                 # aes examples
│
├── readme.md                # This readme
├── security.md              # Security disclaimer
└── license                  # MIT License

```

# Current Development

The next feature I plan to implement is multi-size CTR mode.

## License

This project is distributed under the **MIT License**—see the [LICENSE](LICENSE) file for details.

Copyright © 2026 Foca12

## Educational Note

This code was written for educational purposes to help understand the details of the AES algorithm. For real-world security applications, use proven cryptographic libraries such as **OpenSSL** or **libsodium**.

---

See also SECURITY.md

**Made with ❤️ by Foca12**

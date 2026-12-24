#ifndef AES_LIBRARY_IMPLEMENTATION
#define AES_LIBRARY_IMPLEMENTATION

#include "internals.h"
#include "crypt_functions.c"
#include "keysched.c"

bool aes_basic_encrypt(uint8_t* plain, state_column key[], size_t n_keys, size_t message_size, uint8_t* destination) {
  if (message_size == 0) return true;

  state current_state;
  // iterates until state of end padding
  for (size_t reached_start_state = 0; reached_start_state <= message_size; reached_start_state += state_bytes) {
    // applies padding
    bool needs_padding = message_size - reached_start_state < state_bytes;
    if (needs_padding) {
      memset(current_state, reached_start_state + state_bytes - message_size, state_bytes);
    }

    // copy only the needed bytes
    memcpy(current_state, plain + reached_start_state, 
      needs_padding? message_size - reached_start_state : state_bytes);

    // applies functions
    for (size_t round = 0; round < n_keys; round++) {
      if (0 < round) {
        sub_bytes(current_state);
        shift_rows(current_state);
        if (round < n_keys - 1) {
          mix_columns(current_state);
        }
      }

      add_round_key(current_state, key, round);
    }
  
    memcpy(destination + reached_start_state, current_state, state_bytes);
  }

  return true;
}
bool aes128_ecb_encrypt(uint8_t* plain, aes128_key key, size_t size, uint8_t* destination) {
  return aes_basic_encrypt(plain, key, aes128_key_total_keys, size, destination);
}
bool aes192_ecb_encrypt(uint8_t* plain, aes192_key key, size_t size, uint8_t* destination) {
  return aes_basic_encrypt(plain, key, aes192_key_total_keys, size, destination);
}
bool aes256_ecb_encrypt(uint8_t* plain, aes256_key key, size_t size, uint8_t* destination) {
  return aes_basic_encrypt(plain, key, aes256_key_total_keys, size, destination);
}

bool aes_basic_decrypt(uint8_t* cipher, state_column key[], size_t n_keys, size_t message_size, uint8_t* destination) {
  if (message_size == 0) return true;

  state current_state;
  // iterates until state of end padding
  for (size_t reached_start_state = 0; reached_start_state <= message_size; reached_start_state += state_bytes) {
    memcpy(current_state, cipher + reached_start_state, state_bytes);
    
    size_t round = n_keys;
    while (round--) {
      if (round < n_keys - 1) {
        inv_shift_rows(current_state);
        inv_sub_bytes(current_state);
      }

      add_round_key(current_state, key, round);

      if (0 < round && round < n_keys - 1) {
        inv_mix_columns(current_state);
      }
    }

    if (reached_start_state < message_size) {
      memcpy(destination + reached_start_state, current_state, state_bytes);
    }
  }


  // checks padding, uses this wierd approach with offset to not occour in 0-1 problem
  uint8_t n_padding = current_state[state_rows - 1][state_rows - 1];
  
  if (n_padding == 0 || n_padding > state_bytes) return false;
  
  for (int i = state_bytes - 1; i >= state_bytes - n_padding; i--) {
    size_t col_idx = i / state_rows;
    size_t row_idx = i % state_rows;

    if (current_state[col_idx][row_idx] != n_padding) {
      return false;
    }
  }
  
  return true;
}
bool aes128_ecb_decrypt(uint8_t* cipher, aes128_key key, size_t size, uint8_t* destination) {
  return aes_basic_decrypt(cipher, key, aes128_key_total_keys, size, destination);
}
bool aes192_ecb_decrypt(uint8_t* cipher, aes192_key key, size_t size, uint8_t* destination) {
  return aes_basic_decrypt(cipher, key, aes192_key_total_keys, size, destination);
}
bool aes256_ecb_decrypt(uint8_t* cipher, aes256_key key, size_t size, uint8_t* destination) {
  return aes_basic_decrypt(cipher, key, aes256_key_total_keys, size, destination);
}

#endif
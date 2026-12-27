#ifndef AES_LIBRARY_IMPLEMENTATION
#define AES_LIBRARY_IMPLEMENTATION

#include "internals.h"
#include "crypt_functions.c"
#include "keysched.c"

void aes_state_encrypt(state curr_state, state_column key[], size_t n_keys) {
  // applies functions
  for (size_t round = 0; round < n_keys; round++) {
    if (0 < round) {
      sub_bytes(curr_state);
      shift_rows(curr_state);
      if (round < n_keys - 1) {
        mix_columns(curr_state);
      }
    }

    add_round_key(curr_state, key, round);
  }
}
void aes_state_decrypt(state curr_state, state_column key[], size_t n_keys) {
  size_t round = n_keys;
  while (round--) {
    if (round < n_keys - 1) {
      inv_shift_rows(curr_state);
      inv_sub_bytes(curr_state);
    }

    add_round_key(curr_state, key, round);

    if (0 < round && round < n_keys - 1) {
      inv_mix_columns(curr_state);
    }
  }
}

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

    aes_state_encrypt(current_state, key, n_keys);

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
  // iterates trough all states
  for (size_t reached_start_state = 0; reached_start_state <= message_size; reached_start_state += state_bytes) {
    memcpy(current_state, cipher + reached_start_state, state_bytes);
    
    aes_state_decrypt(current_state, key, n_keys);

    // doesn't write padding bytes
    size_t bytes_to_write = reached_start_state + state_bytes > message_size?
                            message_size - reached_start_state : state_bytes;
    memcpy(destination + reached_start_state, current_state, bytes_to_write);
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


bool aes_cbc_basic_encrypt(uint8_t* plain, state_column key[], size_t n_keys, uint8_t iv[state_bytes], size_t message_size, uint8_t* destination) {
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

    // chains with previous state
    for (size_t i = 0; i < state_rows; i++) {
      for (size_t j = 0; j < state_rows; j++) {
        size_t linear_index = i * state_rows + j;

        if (reached_start_state == 0) {
          current_state[i][j] ^= iv[linear_index];
        }
        else {
          current_state[i][j] ^= destination[reached_start_state - state_bytes + linear_index];
        }
      }
    }


    aes_state_encrypt(current_state, key, n_keys);

    memcpy(destination + reached_start_state, current_state, state_bytes);
  }

  return true;
}
bool aes128_cbc_encrypt(uint8_t* plain, aes128_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination) {
  return aes_cbc_basic_encrypt(plain, key, aes128_key_total_keys, iv, size, destination);
}
bool aes192_cbc_encrypt(uint8_t* plain, aes192_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination) {
  return aes_cbc_basic_encrypt(plain, key, aes192_key_total_keys, iv, size, destination);
}
bool aes256_cbc_encrypt(uint8_t* plain, aes256_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination) {
  return aes_cbc_basic_encrypt(plain, key, aes256_key_total_keys, iv, size, destination);
}

bool aes_cbc_basic_decrypt(uint8_t* cipher, state_column key[], size_t n_keys, uint8_t iv[state_bytes], size_t message_size, uint8_t* destination) {
  if (message_size == 0) return true;

  state current_state;
  
  // multiple of 16 next to message size, it is used as end of last state
  size_t next_multiple = (message_size + state_bytes - 1) / state_bytes;
  
  /* iterates trough all states
     decrements then increments reached_start_state
     to not occour in 0-1 problem
  */
  for (size_t reached_end_state = next_multiple * state_bytes; reached_end_state > 0; reached_end_state -= state_bytes) {
    size_t reached_start_state = reached_end_state > state_bytes? reached_end_state - state_bytes : 0;

    memcpy(current_state, cipher + reached_start_state, state_bytes);
    
    aes_state_decrypt(current_state, key, n_keys);

    // combines it with last state or iv
    for (size_t i = 0; i < state_rows; i++) {
      for (size_t j = 0; j < state_rows; j++) {
        size_t linear_index = i * state_rows + j;

        if (reached_start_state == 0) {
          current_state[i][j] ^= iv[linear_index];
        }
        else {
          current_state[i][j] ^= cipher[reached_start_state - state_bytes + linear_index];
        }
      }
    }

    // doesn't write padding bytes
    size_t bytes_to_write = reached_start_state + state_bytes > message_size?
                            message_size - reached_start_state : state_bytes;
    memcpy(destination + reached_start_state, current_state, bytes_to_write);

    reached_start_state += state_bytes;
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
bool aes128_cbc_decrypt(uint8_t* cipher, aes128_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination) {
  return aes_cbc_basic_decrypt(cipher, key, aes128_key_total_keys, iv, size, destination);
}
bool aes192_cbc_decrypt(uint8_t* cipher, aes192_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination) {
  return aes_cbc_basic_decrypt(cipher, key, aes192_key_total_keys, iv, size, destination);
}
bool aes256_cbc_decrypt(uint8_t* cipher, aes256_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination) {
  return aes_cbc_basic_decrypt(cipher, key, aes256_key_total_keys, iv, size, destination);
}


bool aes_ctr_basic_encrypt(uint8_t* plain, state_column key[], size_t n_keys, uint8_t iv[state_bytes], size_t message_size, uint8_t* destination) {
  if (message_size == 0) return true;

  memcpy(destination, plain, message_size);

  // inizializes stream
  state stream;
  state ciphred_stream;
  memcpy(stream, iv, state_bytes);

  // iterates until state of end padding
  for (size_t reached_start_state = 0; reached_start_state < message_size; reached_start_state += state_bytes) {
    // creates ciphred stream
    memcpy(ciphred_stream, stream, state_bytes);
    aes_state_encrypt(ciphred_stream, key, n_keys);

    // combines stream and plaintext
    for (size_t i = 0; i < state_rows; i++) {
      size_t linear_index = reached_start_state + i * 4;
      for (size_t j = 0; j < state_rows && linear_index < message_size; j++) {
        destination[linear_index] ^= ciphred_stream[i][j];
        linear_index++;
      }
    }
  
    // increases counter
    for (size_t i = state_bytes - 1; i >= 0; i--) {
      stream[i >> 2][i & 3]++;
      if (stream[i >> 2][i & 3] > 0) break;
    }
  }

  return true;
}
bool aes128_ctr_encrypt(uint8_t* plain, aes128_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination) {
  return aes_ctr_basic_encrypt(plain, key, aes128_key_total_keys, iv, size, destination);
}
bool aes192_ctr_encrypt(uint8_t* plain, aes192_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination) {
  return aes_ctr_basic_encrypt(plain, key, aes192_key_total_keys, iv, size, destination);
}
bool aes256_ctr_encrypt(uint8_t* plain, aes256_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination) {
  return aes_ctr_basic_encrypt(plain, key, aes256_key_total_keys, iv, size, destination);
}

bool aes128_ctr_decrypt(uint8_t* plain, aes128_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination) {
  return aes_ctr_basic_encrypt(plain, key, aes128_key_total_keys, iv, size, destination);
}
bool aes192_ctr_decrypt(uint8_t* plain, aes192_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination) {
  return aes_ctr_basic_encrypt(plain, key, aes192_key_total_keys, iv, size, destination);
}
bool aes256_ctr_decrypt(uint8_t* plain, aes256_key key, uint8_t iv[state_bytes], size_t size, uint8_t* destination) {
  return aes_ctr_basic_encrypt(plain, key, aes256_key_total_keys, iv, size, destination);
}

#endif
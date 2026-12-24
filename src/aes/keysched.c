#ifndef AES_KEYSCHED
#define AES_KEYSCHED

#include "crypt_functions.c"
#include "commons.c"

void expand_key128(aes128_key key) {
  for (size_t word_idx = aes128_key_columns; word_idx < aes128_key_total_words; word_idx++) {
    memcpy(key[word_idx], key[word_idx-1], state_rows);

    if ((word_idx & 3) == 0) {
      rot_word(key[word_idx], 1);
      sub_word(key[word_idx]);
      key[word_idx][0] ^= rcon[word_idx >> 2];
    }

    for (size_t i = 0; i < state_rows; i++) {
      key[word_idx][i] ^= key[word_idx-aes128_key_columns][i];
    }
  }
}
void expand_key192(aes192_key key) {
  for (size_t word_idx = aes192_key_columns; word_idx < aes192_key_total_words; word_idx++) {
    memcpy(key[word_idx], key[word_idx - 1], state_rows);

    if (word_idx % 6 == 0) {
      rot_word(key[word_idx], 1);
      sub_word(key[word_idx]);
      key[word_idx][0] ^= rcon[word_idx / 6];
    }
  
    for (size_t i = 0; i < state_rows; i++) {
      key[word_idx][i] ^= key[word_idx - 6][i];
    }
  }
}
void expand_key256(aes256_key key) {
  for (size_t word_idx = aes256_key_columns; word_idx < aes256_key_total_words; word_idx++) {
    memcpy(key[word_idx], key[word_idx-1], state_rows);

    switch (word_idx & 7) {
      case 0:
        rot_word(key[word_idx], 1);
        sub_word(key[word_idx]);
        key[word_idx][0] ^= rcon[word_idx / 8];
        break;
      case 4:
        sub_word(key[word_idx]);
        break;
    }

    for (size_t i = 0; i < state_rows; i++) {
      key[word_idx][i] ^= key[word_idx-8][i];
    }
  }
}


#endif
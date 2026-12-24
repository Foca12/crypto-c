#ifndef AES_CRYPT_FUNCTIONS
#define AES_CRYPT_FUNCTIONS

#include "internals.h"
#include "galois_math.c"

uint8_t (*mul_matrix[state_rows][state_rows]) (uint8_t) = {
  {mul_02, mul_03, mul_01, mul_01},
  {mul_01, mul_02, mul_03, mul_01},
  {mul_01, mul_01, mul_02, mul_03},
  {mul_03, mul_01, mul_01, mul_02},
};
uint8_t (*inv_mul_matrix[state_rows][state_rows]) (uint8_t) = {
  {mul_0e, mul_0b, mul_0d, mul_09},
  {mul_09, mul_0e, mul_0b, mul_0d},
  {mul_0d, mul_09, mul_0e, mul_0b},
  {mul_0b, mul_0d, mul_09, mul_0e},
};


void sub_word(state_column word) {
  for (size_t i = 0; i < state_rows; i++) {
    word[i] = s_box[word[i]];
  }
}
void inv_sub_word(state_column word) {
  for (size_t i = 0; i < state_rows; i++) {
    word[i] = inv_s_box[word[i]];
  }
}
void sub_bytes(state curr_state) {
  for (size_t i = 0; i < state_rows; i++) {
    sub_word(curr_state[i]);
  }
}
void inv_sub_bytes(state curr_state) {
  for (size_t i = 0; i < state_rows; i++) {
    inv_sub_word(curr_state[i]);
  }
}


void rot_word(state_column word, size_t rounds) {
  rounds %= state_rows;
  if (rounds == 0 || rounds >= state_rows) return;
  
  
  size_t ptr1;
  size_t ptr2;
  for (size_t i = 0; i < 3; i++){
    switch (i) {
      case 0:
        ptr1 = 0;
        ptr2 = rounds-1;
        break;
      case 1:
        ptr1 = rounds;
        ptr2 = state_rows - 1;
        break;
      case 2:
        ptr1 = 0;
        ptr2 = state_rows - 1;
        break;
    }
    
    while (ptr1 < ptr2) {
      uint8_t tmp = word[ptr1];
      word[ptr1] = word[ptr2];
      word[ptr2] = tmp;

      ptr1++;
      ptr2--;
    }
  }
}
void inv_rot_word(state_column word, size_t rounds) {
  rounds %= state_rows;
  if (rounds == 0 || rounds >= state_rows) return;
  
  
  size_t ptr1;
  size_t ptr2;
  for (size_t i = 0; i < 3; i++){
    switch (i) {
      case 0:
        ptr1 = 0;
        ptr2 = state_rows - 1;
        break;
      case 1:
        ptr1 = rounds;
        ptr2 = state_rows - 1;
        break;
      case 2:
        ptr1 = 0;
        ptr2 = rounds-1;
        break;
    }
    
    while (ptr1 < ptr2) {
      uint8_t tmp = word[ptr1];
      word[ptr1] = word[ptr2];
      word[ptr2] = tmp;

      ptr1++;
      ptr2--;
    }
  }
}
void shift_rows(state curr_state) {
  for (size_t row_idx = 0; row_idx < state_rows; row_idx++) {
    state_column col;
    for (size_t col_idx = 0; col_idx < state_rows; col_idx++) {
      col[col_idx] = curr_state[col_idx][row_idx];
    }
    
    rot_word(col, row_idx);
    
    for (size_t col_idx = 0; col_idx < state_rows; col_idx++) {
      curr_state[col_idx][row_idx] = col[col_idx];
    }
  }
}
void inv_shift_rows(state curr_state) {
  for (size_t row_idx = 0; row_idx < state_rows; row_idx++) {
    state_column col;
    for (size_t col_idx = 0; col_idx < state_rows; col_idx++) {
      col[col_idx] = curr_state[col_idx][row_idx];
    }
    
    inv_rot_word(col, row_idx);
    
    for (size_t col_idx = 0; col_idx < state_rows; col_idx++) {
      curr_state[col_idx][row_idx] = col[col_idx];
    }
  }
}

void basic_mix_word(state_column word, uint8_t (*matrix[state_rows][state_rows]) (uint8_t)) {
  state_column copy;
  memcpy(copy, word, sizeof(state_column));

  for (size_t first_idx = 0; first_idx < state_rows; first_idx++) {
    uint8_t sum = 0;
    for (size_t second_idx = 0; second_idx < state_rows; second_idx++) {
      sum ^= matrix[first_idx][second_idx](word[second_idx]);
    }
    copy[first_idx] = sum;
  }

  memcpy(word, copy, sizeof(state_column));
}
void mix_word(state_column word) {
  basic_mix_word(word, mul_matrix);
}
void inv_mix_word(state_column word) {
  basic_mix_word(word, inv_mul_matrix);
}
void mix_columns(state curr_state) {
  for (size_t row_idx = 0; row_idx < state_rows; row_idx++) {
    mix_word(curr_state[row_idx]);
  }
}
void inv_mix_columns(state curr_state) {
  for (size_t row_idx = 0; row_idx < state_rows; row_idx++) {
    inv_mix_word(curr_state[row_idx]);
  }
}

void add_round_key(state curr_state, aes128_key key, size_t round) {
  for (size_t col_idx = 0; col_idx < state_rows; col_idx++){
    for (size_t row_idx = 0; row_idx < state_rows; row_idx++){
      curr_state[col_idx][row_idx] ^= key[state_rows * round + col_idx][row_idx];
    }
  }
}


#endif
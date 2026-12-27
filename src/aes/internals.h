#ifndef AES_INTERNALS
#define AES_INTERNALS

#include "..\..\include\aes.h"

extern uint8_t s_box[256];

extern uint8_t inv_s_box[256];

extern uint8_t rcon[aes256_key_total_keys];

extern uint8_t (*mul_matrix[state_rows][state_rows]) (uint8_t);
extern uint8_t (*inv_mul_matrix[state_rows][state_rows]) (uint8_t);

void sub_word(state_column word);
void inv_sub_word(state_column word);
void sub_bytes(state curr_state);
void inv_sub_bytes(state curr_state);

void rot_word(state_column word, size_t rounds);
void inv_rot_word(state_column word, size_t rounds);
void shift_rows(state curr_state);
void inv_shift_rows(state curr_state);

void mix_word(state_column word);
void inv_mix_word(state_column word);
void mix_columns(state curr_state);
void inv_mix_columns(state curr_state);

void aes_state_encrypt(state curr_state, state_column key[], size_t n_keys);
void aes_state_decrypt(state curr_state, state_column key[], size_t n_keys);

bool aes_basic_encrypt(uint8_t* plain, state_column key[], size_t n_keys, size_t message_size, uint8_t* destination);
bool aes_basic_decrypt(uint8_t* cipher, state_column key[], size_t n_keys, size_t message_size, uint8_t* destination);

bool aes_cbc_basic_encrypt(uint8_t* plain, state_column key[], size_t n_keys, uint8_t iv[state_bytes], size_t size, uint8_t* destination);
bool aes_cbc_basic_decrypt(uint8_t* cipher, state_column key[], size_t n_keys, uint8_t iv[state_bytes], size_t size, uint8_t* destination);

bool aes_ctr_basic_encrypt(uint8_t* plain, state_column key[], size_t n_keys, uint8_t iv[state_bytes], size_t message_size, uint8_t* destination);


#endif
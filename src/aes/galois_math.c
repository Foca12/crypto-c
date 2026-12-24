#ifndef AES_GALOIS_MATH
#define AES_GALOIS_MATH

#include "internals.h"

uint8_t mul_01(uint8_t x) {
  return x;
}
uint8_t mul_02(uint8_t x) {
  return (x << 1) ^ (x & 0x80? 0x1b : 0);
}
uint8_t mul_03(uint8_t x) {
  return mul_02(x) ^ x;
}
uint8_t mul_04(uint8_t x) {
  return mul_02(mul_02(x));
}
uint8_t mul_08(uint8_t x) {
  return mul_02(mul_04(x));
}
uint8_t mul_09(uint8_t x) {
  return mul_08(x) ^ x;
}
uint8_t mul_0b(uint8_t x) {
  return mul_08(x) ^ mul_02(x) ^ x;
}
uint8_t mul_0d(uint8_t x) {
  return mul_08(x) ^ mul_04(x) ^ x;
}
uint8_t mul_0e(uint8_t x) {
  return mul_08(x) ^ mul_04(x) ^ mul_02(x);
}


#endif
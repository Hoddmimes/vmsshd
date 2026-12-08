#include "crypto_uint32.h"
#include "crypto_verify_16.h"

/* 0 if x == y, -1 otherwise; constant time */
int crypto_verify_16(const unsigned char *x, const unsigned char *y) {
    crypto_uint32 d = 0;
    int i;
    for (i = 0; i < 16; ++i) d |= x[i] ^ y[i];
    return (int) (1 & ((d - 1) >> 8)) - 1;
}

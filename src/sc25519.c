/*
 * - based on tweetnacl 20140427 (http://tweetnacl.cr.yp.to/software.html)
 * - via TinySSH sc25519.c
 * - VMSSH: 32-bit only.  Inputs to modL are first carried into byte
 *   limbs (0..255), which keeps every intermediate within +-2^23, so
 *   crypto_int32 is sufficient (TweetNaCl used int64).
 */

#include "crypto_uint32.h"
#include "cleanup.h"
#include "sc25519.h"

static const crypto_int32 L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
    0xa2, 0xde, 0xf9, 0xde, 0x14, 0,    0,    0,    0,    0,    0,
    0,    0,    0,    0,    0,    0,    0,    0,    0,    0x10};

/* signed arithmetic right shift by 8, portable for negative values */
#define SAR8(x) ((x) >= 0 ? (x) >> 8 : -((-(x) + 255) >> 8))
#define SAR4(x) ((x) >= 0 ? (x) >> 4 : -((-(x) + 15) >> 4))

static void modL(unsigned char *r, crypto_int32 x[64]) {
    crypto_int32 carry;
    int i, j;
    for (i = 63; i >= 32; --i) {
        carry = 0;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * L[j - (i - 32)];
            carry = SAR8(x[j] + 128);
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; ++j) {
        x[j] += carry - SAR4(x[31]) * L[j];
        carry = SAR8(x[j]);
        x[j] &= 255;
    }
    for (j = 0; j < 32; ++j) x[j] -= carry * L[j];
    for (i = 0; i < 32; ++i) {
        x[i + 1] += SAR8(x[i]);
        r[i] = (unsigned char) (x[i] & 255);
    }
}

void sc25519_reduce(unsigned char *s) {

    crypto_int32 t[64];
    int i;

    for (i = 0; i < 64; ++i) t[i] = s[i];
    for (i = 0; i < 64; ++i) s[i] = 0;
    modL(s, t);

    cleanup(t);
}

void sc25519_muladd(unsigned char *s, const unsigned char *a,
                    const unsigned char *b, const unsigned char *c) {

    crypto_int32 t[64];
    int i, j;

    for (i = 0; i < 64; ++i) t[i] = 0;

    /* each column < 32 * 255 * 255 < 2^21 */
    for (i = 0; i < 32; ++i)
        for (j = 0; j < 32; ++j) t[i + j] += (crypto_int32) a[i] * b[j];

    for (i = 0; i < 32; ++i) t[i] += c[i];

    /* carry into byte limbs; a*b + c < 2^512, so no overflow out of t[63] */
    for (i = 0; i < 63; ++i) {
        t[i + 1] += t[i] >> 8;
        t[i] &= 255;
    }
    modL(s, t);

    cleanup(t);
}

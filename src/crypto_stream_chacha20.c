/*
 * ChaCha20 (original DJB variant: 64-bit nonce, 64-bit block counter),
 * as used by chacha20-poly1305@openssh.com.
 * Based on TinySSH crypto_stream_chacha20.c 20241112.
 * VMSSH: C89, no stdint/inline, block counter held in two 32-bit words.
 */

#include "crypto_uint32.h"
#include "cleanup.h"
#include "crypto_stream_chacha20.h"

#define ROTATE(x, c) (((x) << (c)) | ((x) >> (32 - (c))))

#define QR(a, b, c, d) \
    a += b; d = ROTATE(d ^ a, 16); \
    c += d; b = ROTATE(b ^ c, 12); \
    a += b; d = ROTATE(d ^ a, 8);  \
    c += d; b = ROTATE(b ^ c, 7);

static void block(unsigned char *out, const crypto_uint32 *in) {

    crypto_uint32 x[16];
    int i;

    for (i = 0; i < 16; ++i) x[i] = in[i];
    for (i = 0; i < 10; ++i) {
        QR(x[0], x[4], x[8], x[12])
        QR(x[1], x[5], x[9], x[13])
        QR(x[2], x[6], x[10], x[14])
        QR(x[3], x[7], x[11], x[15])
        QR(x[0], x[5], x[10], x[15])
        QR(x[1], x[6], x[11], x[12])
        QR(x[2], x[7], x[8], x[13])
        QR(x[3], x[4], x[9], x[14])
    }
    for (i = 0; i < 16; ++i) crypto_uint32_store(out + 4 * i, x[i] + in[i]);
    cleanup(x);
}

int crypto_stream_chacha20_xor(unsigned char *c, const unsigned char *m,
                               unsigned long l, const unsigned char *n,
                               const unsigned char *k) {

    crypto_uint32 s[16];
    unsigned char b[64];
    unsigned long j, len;

    s[0] = 0x61707865;
    s[1] = 0x3320646e;
    s[2] = 0x79622d32;
    s[3] = 0x6b206574;
    for (j = 0; j < 8; ++j) s[4 + j] = crypto_uint32_load(k + 4 * j);
    s[12] = 0;
    s[13] = 0;
    s[14] = crypto_uint32_load(n);
    s[15] = crypto_uint32_load(n + 4);

    while (l > 0) {
        block(b, s);
        len = l < 64 ? l : 64;
        for (j = 0; j < len; ++j) c[j] = m[j] ^ b[j];
        if (++s[12] == 0) ++s[13];
        l -= len;
        c += len;
        m += len;
    }
    cleanup(s);
    cleanup(b);
    return 0;
}

int crypto_stream_chacha20(unsigned char *c, unsigned long l,
                           const unsigned char *n, const unsigned char *k) {

    unsigned long j;
    unsigned char ncopy[8], kcopy[32];

    for (j = 0; j < 32; ++j) kcopy[j] = k[j];
    for (j = 0; j < 8; ++j) ncopy[j] = n[j];
    for (j = 0; j < l; ++j) c[j] = 0;
    crypto_stream_chacha20_xor(c, c, l, ncopy, kcopy);
    cleanup(ncopy);
    cleanup(kcopy);
    return 0;
}

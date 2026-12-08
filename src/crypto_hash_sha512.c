/*
 * VMSSH: SHA-512 and SHA-384 with 32-bit arithmetic only.
 * 64-bit words are held as (hi, lo) pairs of crypto_uint32.
 * Message length is limited to 2^29 - 1 bytes (unsigned long on VAX).
 */

#include "crypto_uint32.h"
#include "cleanup.h"
#include "crypto_hash_sha512.h"
#include "sha512_const.h"

/* r = x + y */
#define ADD(rh, rl, xh, xl, yh, yl) do { \
    crypto_uint32 l_ = (xl) + (yl); \
    (rh) = (xh) + (yh) + (l_ < (yl)); \
    (rl) = l_; \
} while (0)

/* rotate right by n, 0 < n < 32 */
#define ROTR(rh, rl, xh, xl, n) do { \
    crypto_uint32 h_ = (xh), l_ = (xl); \
    (rh) = (h_ >> (n)) | (l_ << (32 - (n))); \
    (rl) = (l_ >> (n)) | (h_ << (32 - (n))); \
} while (0)

/* rotate right by n, 32 < n < 64 */
#define ROTR32(rh, rl, xh, xl, n) ROTR(rh, rl, xl, xh, (n) - 32)

/* shift right by n, 0 < n < 32 */
#define SHR(rh, rl, xh, xl, n) do { \
    (rl) = ((xl) >> (n)) | ((xh) << (32 - (n))); \
    (rh) = (xh) >> (n); \
} while (0)

static void blocks(crypto_uint32 *s, const unsigned char *in, unsigned long n) {

    crypto_uint32 w[160];
    crypto_uint32 a[16];
    crypto_uint32 t1h, t1l, t2h, t2l, xh, xl, yh, yl, zh, zl;
    int i;

    while (n >= 128) {
        for (i = 0; i < 16; ++i) {
            w[2 * i] = crypto_uint32_load_bigendian(in + 8 * i);
            w[2 * i + 1] = crypto_uint32_load_bigendian(in + 8 * i + 4);
        }
        for (i = 16; i < 80; ++i) {
            /* s0 = rotr1 ^ rotr8 ^ shr7 of w[i-15] */
            ROTR(xh, xl, w[2 * (i - 15)], w[2 * (i - 15) + 1], 1);
            ROTR(yh, yl, w[2 * (i - 15)], w[2 * (i - 15) + 1], 8);
            SHR(zh, zl, w[2 * (i - 15)], w[2 * (i - 15) + 1], 7);
            t1h = xh ^ yh ^ zh;
            t1l = xl ^ yl ^ zl;
            /* s1 = rotr19 ^ rotr61 ^ shr6 of w[i-2] */
            ROTR(xh, xl, w[2 * (i - 2)], w[2 * (i - 2) + 1], 19);
            ROTR32(yh, yl, w[2 * (i - 2)], w[2 * (i - 2) + 1], 61);
            SHR(zh, zl, w[2 * (i - 2)], w[2 * (i - 2) + 1], 6);
            t2h = xh ^ yh ^ zh;
            t2l = xl ^ yl ^ zl;
            ADD(t1h, t1l, t1h, t1l, t2h, t2l);
            ADD(t1h, t1l, t1h, t1l, w[2 * (i - 16)], w[2 * (i - 16) + 1]);
            ADD(w[2 * i], w[2 * i + 1], t1h, t1l, w[2 * (i - 7)], w[2 * (i - 7) + 1]);
        }

        for (i = 0; i < 16; ++i) a[i] = s[i];

        /* a..h are a[0..1] .. a[14..15] */
        for (i = 0; i < 80; ++i) {
            /* t1 = h + S1(e) + ch(e,f,g) + K[i] + w[i] */
            ROTR(xh, xl, a[8], a[9], 14);
            ROTR(yh, yl, a[8], a[9], 18);
            ROTR32(zh, zl, a[8], a[9], 41);
            t1h = xh ^ yh ^ zh;
            t1l = xl ^ yl ^ zl;
            ADD(t1h, t1l, t1h, t1l, a[14], a[15]);
            xh = (a[8] & a[10]) ^ (~a[8] & a[12]);
            xl = (a[9] & a[11]) ^ (~a[9] & a[13]);
            ADD(t1h, t1l, t1h, t1l, xh, xl);
            ADD(t1h, t1l, t1h, t1l, K[2 * i], K[2 * i + 1]);
            ADD(t1h, t1l, t1h, t1l, w[2 * i], w[2 * i + 1]);
            /* t2 = S0(a) + maj(a,b,c) */
            ROTR(xh, xl, a[0], a[1], 28);
            ROTR32(yh, yl, a[0], a[1], 34);
            ROTR32(zh, zl, a[0], a[1], 39);
            t2h = xh ^ yh ^ zh;
            t2l = xl ^ yl ^ zl;
            xh = (a[0] & a[2]) ^ (a[0] & a[4]) ^ (a[2] & a[4]);
            xl = (a[1] & a[3]) ^ (a[1] & a[5]) ^ (a[3] & a[5]);
            ADD(t2h, t2l, t2h, t2l, xh, xl);
            /* shift */
            a[14] = a[12]; a[15] = a[13];
            a[12] = a[10]; a[13] = a[11];
            a[10] = a[8];  a[11] = a[9];
            ADD(a[8], a[9], a[6], a[7], t1h, t1l);
            a[6] = a[4]; a[7] = a[5];
            a[4] = a[2]; a[5] = a[3];
            a[2] = a[0]; a[3] = a[1];
            ADD(a[0], a[1], t1h, t1l, t2h, t2l);
        }

        for (i = 0; i < 8; ++i)
            ADD(s[2 * i], s[2 * i + 1], s[2 * i], s[2 * i + 1], a[2 * i], a[2 * i + 1]);

        in += 128;
        n -= 128;
    }
    cleanup(w);
    cleanup(a);
}

static void sha512_common(unsigned char *o, int olen, const crypto_uint32 *iv,
                          const unsigned char *m, unsigned long n) {

    crypto_uint32 s[16];
    unsigned char x[256];
    unsigned long b = n, i, r;

    for (i = 0; i < 16; ++i) s[i] = iv[i];

    blocks(s, m, n);
    r = n & 127;
    m += n - r;

    for (i = 0; i < sizeof x; ++i) x[i] = 0;
    for (i = 0; i < r; ++i) x[i] = m[i];
    x[r] = 128;
    n = r < 112 ? 128 : 256;
    /* 128-bit big-endian bit length; b < 2^32 so only the low 35 bits */
    x[n - 5] = (unsigned char) (b >> 29);
    crypto_uint32_store_bigendian(x + n - 4, (crypto_uint32) (b << 3));
    blocks(s, x, n);

    for (i = 0; i < (unsigned long) olen / 4; ++i)
        crypto_uint32_store_bigendian(o + 4 * i, s[i]);

    cleanup(s);
    cleanup(x);
}

int crypto_hash_sha512(unsigned char *o, const unsigned char *m, unsigned long n) {
    sha512_common(o, 64, IV512, m, n);
    return 0;
}

int crypto_hash_sha384(unsigned char *o, const unsigned char *m, unsigned long n) {
    sha512_common(o, 48, IV384, m, n);
    return 0;
}

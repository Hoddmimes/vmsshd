/*
 * VMSSH: Poly1305 with 32-bit arithmetic only.
 *
 * h is kept as 5 words (h < 2^131, partially reduced); r as 4 clamped
 * words.  Each block: h = (h + m) * r mod 2^130 - 5, using mulacc() for
 * the products (MACRO-32 EMUL on VAX, see mulacc.h).
 */

#include "crypto_uint32.h"
#include "crypto_verify_16.h"
#include "cleanup.h"
#include "mulacc.h"
#include "crypto_onetimeauth_poly1305.h"

/* h = (h * r) mod (2^130 - 5), partially reduced; h[4] small */
static void mulmod(crypto_uint32 h[5], const crypto_uint32 r[4]) {

    crypto_uint32 t[9], hi5[5];
    int i;

    for (i = 0; i < 9; ++i) t[i] = 0;

    /* t = h * r  (5 x 4 words, one mulacc row per word of h) */
    for (i = 0; i < 5; ++i) t[i + 4] = mulacc(t + i, r, h[i], 4);

    /* high part: t >> 130 (fits in 5 words, top small) */
    for (i = 0; i < 5; ++i)
        hi5[i] = (t[i + 4] >> 2) | (i + 5 < 9 ? t[i + 5] << 30 : 0);

    /* h = (t mod 2^130) + 5 * hi; no carry out: hi < 2^126, 5*hi + 2^130 < 2^131 */
    for (i = 0; i < 4; ++i) h[i] = t[i];
    h[4] = t[4] & 3;
    (void) mulacc(h, hi5, 5, 5);

    cleanup(t);
    cleanup(hi5);
}

int crypto_onetimeauth_poly1305(unsigned char *o, const unsigned char *m,
                                unsigned long n, const unsigned char *k) {

    crypto_uint32 r[4], h[5], g[5], c, s, mask;
    unsigned char blk[16];
    unsigned long i, len;

    r[0] = crypto_uint32_load(k) & 0x0fffffff;
    r[1] = crypto_uint32_load(k + 4) & 0x0ffffffc;
    r[2] = crypto_uint32_load(k + 8) & 0x0ffffffc;
    r[3] = crypto_uint32_load(k + 12) & 0x0ffffffc;
    for (i = 0; i < 5; ++i) h[i] = 0;

    while (n > 0) {
        len = n < 16 ? n : 16;
        for (i = 0; i < 16; ++i) blk[i] = 0;
        for (i = 0; i < len; ++i) blk[i] = m[i];
        /* h += block (+ 2^128 for full blocks, 0x01 pad for the last partial) */
        c = 0;
        for (i = 0; i < 4; ++i) {
            s = h[i] + c;
            c = (s < c);
            h[i] = s + crypto_uint32_load(blk + 4 * i);
            c += (h[i] < s);
        }
        if (len == 16) h[4] += c + 1;
        else {
            h[4] += c;
            /* append 0x01 at byte len: add 2^(8*len) */
            c = (crypto_uint32) 1 << (8 * (len & 3));
            for (i = len / 4; i < 5; ++i) {
                h[i] += c;
                c = (h[i] < c);
            }
        }
        mulmod(h, r);
        m += len;
        n -= len;
    }

    /* full reduction mod p = 2^130 - 5 */
    c = (h[4] >> 2) * 5;
    h[4] &= 3;
    for (i = 0; i < 5; ++i) {
        h[i] += c;
        c = (h[i] < c);
    }
    /* now h < 2^130 + small; g = h + 5 - 2^130; use g if no borrow */
    c = 5;
    for (i = 0; i < 5; ++i) {
        g[i] = h[i] + c;
        c = (g[i] < c);
    }
    mask = -(g[4] >> 2);        /* all ones if h + 5 >= 2^130 */
    for (i = 0; i < 4; ++i) h[i] = (h[i] & ~mask) | (g[i] & mask);

    /* tag = (h + s) mod 2^128 */
    c = 0;
    for (i = 0; i < 4; ++i) {
        s = crypto_uint32_load(k + 16 + 4 * i);
        h[i] += c;
        c = (h[i] < c);
        h[i] += s;
        c += (h[i] < s);
        crypto_uint32_store(o + 4 * i, h[i]);
    }

    cleanup(r);
    cleanup(h);
    cleanup(g);
    cleanup(blk);
    return 0;
}

int crypto_onetimeauth_poly1305_verify(const unsigned char *h,
                                       const unsigned char *in,
                                       unsigned long l,
                                       const unsigned char *k) {
    unsigned char correct[16];
    int r;
    crypto_onetimeauth_poly1305(correct, in, l, k);
    r = crypto_verify_16(h, correct);
    cleanup(correct);
    return r;
}

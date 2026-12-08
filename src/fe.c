/*
 * Based on TinySSH fe.c (Jan Mojzis, public domain).
 * VMSSH: rewritten for 32-bit-only arithmetic (VAX C has no 64-bit ints).
 * Products via mulacc() (MACRO-32 EMUL on VAX, see mulacc.h).
 */

#include "fe.h"
#include "mulacc.h"

void fe_0(fe o) {
    int i;
    for (i = 0; i < 8; ++i) o[i] = 0;
}

void fe_1(fe o) {
    fe_0(o);
    o[0] = 1;
}

void fe_copy(fe o, const fe x) {
    int i;
    for (i = 0; i < 8; ++i) o[i] = x[i];
}

/* if (b) swap(f, g) */
void fe_cswap(fe f, fe g, crypto_uint32 b) {
    int i;
    crypto_uint32 t;
    b = -b;
    for (i = 0; i < 8; ++i) {
        t = b & (f[i] ^ g[i]);
        f[i] ^= t;
        g[i] ^= t;
    }
}

/* if (b) f = g */
void fe_cmov(fe f, const fe g, crypto_uint32 b) {
    int i;
    b = -b;
    for (i = 0; i < 8; ++i) f[i] ^= b & (f[i] ^ g[i]);
}

/* o = a * b, 16 limbs: one mulacc row per word of a */
void fe_mul_(fel o, const fe a, const fe b) {
    int i;
    for (i = 0; i < 16; ++i) o[i] = 0;
    for (i = 0; i < 8; ++i) o[i + 8] = mulacc(o + i, b, a[i], 8);
}

/*
 * o = a ^ 2, 16 limbs: the off-diagonal products a[i]*a[j] (i < j) once
 * via triangular mulacc rows, doubled, plus the diagonal squares a[i]^2.
 */
void fe_sq_(fel o, const fe a) {
    crypto_uint32 d[16], c, x, y, top;
    int i;

    for (i = 0; i < 16; ++i) o[i] = 0;
    for (i = 0; i < 7; ++i) o[i + 8] = mulacc(o + 2 * i + 1, a + i + 1, a[i], 7 - i);

    /* diagonal squares */
    for (i = 0; i < 8; ++i) MUL32(d[2 * i + 1], d[2 * i], a[i], a[i]);

    /* o = 2 * o + d (the result fits in 512 bits) */
    c = 0;
    top = 0;
    for (i = 0; i < 16; ++i) {
        x = o[i];
        y = (x << 1) | top;
        top = x >> 31;
        y += c;
        c = (y < c);
        y += d[i];
        c += (y < d[i]);
        o[i] = y;
    }
}

/*
 * if (r + carry * 2^256 >= p) r -= p
 * carry is 0 or small.
 */
void fe_reducesmall(fe r, const fe p, const crypto_uint32 carry) {
    crypto_uint32 b = 0, d, b1, keep;
    int i;
    fe t;

    for (i = 0; i < 8; ++i) {
        d = r[i] - p[i];
        b1 = r[i] < p[i];
        t[i] = d - b;
        b = b1 | (d < b);
    }
    /* borrow out not covered by carry -> r < p -> keep r */
    keep = -(crypto_uint32) (carry < b);
    for (i = 0; i < 8; ++i) r[i] = (r[i] & keep) | (t[i] & ~keep);
    for (i = 0; i < 8; ++i) t[i] = 0;
}

#include "crypto_verify_32.h"
#include "cleanup.h"
#include "fe.h"
#include "fe25519.h"
#include "mulacc.h"

/*
p = 2^255 - 19
*/
static const fe p = {0xffffffed, 0xffffffff, 0xffffffff, 0xffffffff,
                     0xffffffff, 0xffffffff, 0xffffffff, 0x7fffffff};

/*
 * VMSSH: 32-bit-only replacements for TinySSH's uint64 reduction code.
 *
 * fold(o, c): o + c*2^256  ->  value < 2^255 + 2^12, congruent mod p
 * (same output range as TinySSH's reducebig/add/sub).
 */
static void fold(fe o, crypto_uint32 c) {

    crypto_uint32 top, u;
    int i;

    top = (c << 1) | (o[7] >> 31);
    o[7] &= 0x7fffffff;
    u = top * 19;
    for (i = 0; i < 8; ++i) {
        o[i] += u;
        u = (o[i] < u);
    }
}

/* o = t mod p, t 16 limbs; 2^256 = 38 mod p */
static void fe25519_reducebig(fe o, fel t) {

    int i;

    for (i = 0; i < 8; ++i) o[i] = t[i];
    fold(o, mulacc(o, t + 8, 38, 8));
}

/*
o = (a * b) % p
*/
void fe25519_mul(fe o, const fe a, const fe b) {

    fel t;

    fe_mul_(t, a, b);
    fe25519_reducebig(o, t);

    cleanup(t);
}

/*
o = (a ^ 2) % p
*/
void fe25519_sq(fe o, const fe a) {

    fel t;

    fe_sq_(t, a);
    fe25519_reducebig(o, t);

    cleanup(t);
}

/*
o = (121666 * f) % p;
*/
void fe25519_mul121666(fe o, const fe f) {

    fe t;
    int i;

    for (i = 0; i < 8; ++i) t[i] = 0;
    i = (int) mulacc(t, f, 121666, 8);
    fe_copy(o, t);
    fold(o, (crypto_uint32) i);
}

/*
o = (x + y) % p
*/
void fe25519_add(fe o, const fe x, const fe y) {

    crypto_uint32 c = 0, s;
    int i;

    for (i = 0; i < 8; ++i) {
        s = x[i] + c;
        c = (s < c);
        s += y[i];
        c += (s < y[i]);
        o[i] = s;
    }
    fold(o, c);
}

/*
o = (x - y) % p, computed as x + 4p - y (4p = 2^257 - 76 > any y)
*/
void fe25519_sub(fe o, const fe x, const fe y) {

    crypto_uint32 c, s, b, d, yi, bn;
    int i;

    /*
     * One pass so that o may alias x or y:
     * o = x + (2^256 - 76) - y, with carry c and borrow b chains;
     * the extra 2^256 is the "+ 1" added to c at the end.
     */
    c = 0;
    b = 0;
    for (i = 0; i < 8; ++i) {
        yi = y[i];
        s = x[i] + c;
        c = (s < c);
        d = (i == 0) ? 0xffffffb4 : 0xffffffff;
        s += d;
        c += (s < d);
        d = s - yi;
        bn = (s < yi);
        o[i] = d - b;
        b = bn | (d < b);
    }
    c = c + 1 - b;
    fold(o, c);
}

/*
o = -x % p
*/
void fe25519_neg(fe o, const fe x) {

    fe t;

    fe_0(t);
    fe25519_sub(o, t, x);
}

/*
o = (1 / z) % p
... using Fermat's Little Theorem
*/
void fe25519_inv(fe o, const fe z) {

    fe t0, t1, t2, t3;
    int i;

    fe25519_sq(t0, z);
    for (i = 1; i < 1; ++i) fe25519_sq(t0, t0);
    fe25519_sq(t1, t0);
    for (i = 1; i < 2; ++i) fe25519_sq(t1, t1);
    fe25519_mul(t1, z, t1);
    fe25519_mul(t0, t0, t1);
    fe25519_sq(t2, t0);
    for (i = 1; i < 1; ++i) fe25519_sq(t2, t2);
    fe25519_mul(t1, t1, t2);
    fe25519_sq(t2, t1);
    for (i = 1; i < 5; ++i) fe25519_sq(t2, t2);
    fe25519_mul(t1, t2, t1);
    fe25519_sq(t2, t1);
    for (i = 1; i < 10; ++i) fe25519_sq(t2, t2);
    fe25519_mul(t2, t2, t1);
    fe25519_sq(t3, t2);
    for (i = 1; i < 20; ++i) fe25519_sq(t3, t3);
    fe25519_mul(t2, t3, t2);
    fe25519_sq(t2, t2);
    for (i = 1; i < 10; ++i) fe25519_sq(t2, t2);
    fe25519_mul(t1, t2, t1);
    fe25519_sq(t2, t1);
    for (i = 1; i < 50; ++i) fe25519_sq(t2, t2);
    fe25519_mul(t2, t2, t1);
    fe25519_sq(t3, t2);
    for (i = 1; i < 100; ++i) fe25519_sq(t3, t3);
    fe25519_mul(t2, t3, t2);
    fe25519_sq(t2, t2);
    for (i = 1; i < 50; ++i) fe25519_sq(t2, t2);
    fe25519_mul(t1, t2, t1);
    fe25519_sq(t1, t1);
    for (i = 1; i < 5; ++i) fe25519_sq(t1, t1);
    fe25519_mul(o, t1, t0);

    cleanup(t0);
    cleanup(t1);
    cleanup(t2);
    cleanup(t3);
}

void fe25519_pow22523(fe out, const fe z) {

    fe t0, t1, t2;
    int i;

    fe25519_sq(t0, z);
    for (i = 1; i < 1; ++i) fe25519_sq(t0, t0);
    fe25519_sq(t1, t0);
    for (i = 1; i < 2; ++i) fe25519_sq(t1, t1);
    fe25519_mul(t1, z, t1);
    fe25519_mul(t0, t0, t1);
    fe25519_sq(t0, t0);
    for (i = 1; i < 1; ++i) fe25519_sq(t0, t0);
    fe25519_mul(t0, t1, t0);
    fe25519_sq(t1, t0);
    for (i = 1; i < 5; ++i) fe25519_sq(t1, t1);
    fe25519_mul(t0, t1, t0);
    fe25519_sq(t1, t0);
    for (i = 1; i < 10; ++i) fe25519_sq(t1, t1);
    fe25519_mul(t1, t1, t0);
    fe25519_sq(t2, t1);
    for (i = 1; i < 20; ++i) fe25519_sq(t2, t2);
    fe25519_mul(t1, t2, t1);
    fe25519_sq(t1, t1);
    for (i = 1; i < 10; ++i) fe25519_sq(t1, t1);
    fe25519_mul(t0, t1, t0);
    fe25519_sq(t1, t0);
    for (i = 1; i < 50; ++i) fe25519_sq(t1, t1);
    fe25519_mul(t1, t1, t0);
    fe25519_sq(t2, t1);
    for (i = 1; i < 100; ++i) fe25519_sq(t2, t2);
    fe25519_mul(t1, t2, t1);
    fe25519_sq(t1, t1);
    for (i = 1; i < 50; ++i) fe25519_sq(t1, t1);
    fe25519_mul(t0, t1, t0);
    fe25519_sq(t0, t0);
    for (i = 1; i < 2; ++i) fe25519_sq(t0, t0);
    fe25519_mul(out, t0, z);

    cleanup(t0);
    cleanup(t1);
    cleanup(t2);
}

/*
converts field-element into byte-array
*/
void fe25519_tobytes(unsigned char *out, const fe in) {

    int i;
    fe x;

    fe_copy(x, in);
    fe_reducesmall(x, p, 0);
    for (i = 0; i < 8; ++i) crypto_uint32_store(out + 4 * i, x[i]);
    cleanup(x);
}

/*
converts byte-array into field-element
*/
void fe25519_frombytes(fe out, const unsigned char *in) {

    int i;

    for (i = 0; i < 8; ++i) out[i] = crypto_uint32_load(in + 4 * i);
    out[7] &= 0x7fffffff;
}

/*
if (f == 0) return 0;
else return -1;
*/
static const unsigned char zero[32] = {0};
int fe25519_isnonzero(const fe f) {
    unsigned char s[32];
    int r;
    fe25519_tobytes(s, f);
    r = crypto_verify_32(s, zero);
    cleanup(s);
    return r;
}

/*
if (f >= 0) return 0;
else return -1;
*/
int fe25519_isnegative(const fe f) {
    unsigned char s[32];
    int r;
    fe25519_tobytes(s, f);
    r = s[0] & 1;
    cleanup(s);
    return r;
}

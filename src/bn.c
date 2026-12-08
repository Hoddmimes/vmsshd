/*
 * VMSSH: multiprecision core (see bn.h).  32-bit limbs; products via mulacc().
 */

#include "bn.h"
#include "cleanup.h"
#include "mulacc.h"

int bn_from_bytes(crypto_uint32 *x, int n, const unsigned char *b, unsigned long len) {
    unsigned long i;
    int j;

    for (j = 0; j < n; ++j) x[j] = 0;
    /* skip leading zero bytes */
    while (len > 0 && *b == 0) {
        ++b;
        --len;
    }
    if (len > 4 * (unsigned long) n) return -1;
    for (i = 0; i < len; ++i) {
        unsigned long pos = len - 1 - i; /* byte position from the right */
        x[pos / 4] |= (crypto_uint32) b[i] << (8 * (pos % 4));
    }
    return 0;
}

void bn_to_bytes(unsigned char *b, unsigned long len, const crypto_uint32 *x, int n) {
    unsigned long i, pos;
    for (i = 0; i < len; ++i) {
        pos = len - 1 - i;
        b[i] = (pos / 4 < (unsigned long) n) ? (unsigned char) (x[pos / 4] >> (8 * (pos % 4))) : 0;
    }
}

int bn_cmp(const crypto_uint32 *a, const crypto_uint32 *b, int n) {
    int i;
    for (i = n - 1; i >= 0; --i) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

int bn_iszero(const crypto_uint32 *a, int n) {
    crypto_uint32 d = 0;
    int i;
    for (i = 0; i < n; ++i) d |= a[i];
    return d == 0;
}

int bn_bits(const crypto_uint32 *a, int n) {
    int i, b;
    for (i = n - 1; i >= 0; --i)
        if (a[i])
            for (b = 31; b >= 0; --b)
                if (a[i] >> b) return 32 * i + b + 1;
    return 0;
}

crypto_uint32 bn_add(crypto_uint32 *r, const crypto_uint32 *a, const crypto_uint32 *b, int n) {
    crypto_uint32 c = 0, s, bi;
    int i;
    for (i = 0; i < n; ++i) {
        bi = b[i];
        s = a[i] + c;
        c = (s < c);
        s += bi;
        c += (s < bi);
        r[i] = s;
    }
    return c;
}

crypto_uint32 bn_sub(crypto_uint32 *r, const crypto_uint32 *a, const crypto_uint32 *b, int n) {
    crypto_uint32 br = 0, d, ai, bi, b1;
    int i;
    for (i = 0; i < n; ++i) {
        ai = a[i];
        bi = b[i];
        d = ai - bi;
        b1 = (ai < bi);
        r[i] = d - br;
        br = b1 | (d < br);
    }
    return br;
}

/* r = sel ? a : b, sel 0/1 */
static void bn_select(crypto_uint32 *r, crypto_uint32 sel, const crypto_uint32 *a, const crypto_uint32 *b, int n) {
    crypto_uint32 mask = -sel;
    int i;
    for (i = 0; i < n; ++i) r[i] = (a[i] & mask) | (b[i] & ~mask);
}

void bn_modadd(crypto_uint32 *r, const crypto_uint32 *a, const crypto_uint32 *b, const bn_mont *c) {
    crypto_uint32 t[BN_MAXLIMBS], u[BN_MAXLIMBS], carry, borrow;
    carry = bn_add(t, a, b, c->n);
    borrow = bn_sub(u, t, c->m, c->n);
    /* use t - m if the sum overflowed or t >= m */
    bn_select(r, carry | (1 ^ borrow), u, t, c->n);
}

void bn_modsub(crypto_uint32 *r, const crypto_uint32 *a, const crypto_uint32 *b, const bn_mont *c) {
    crypto_uint32 t[BN_MAXLIMBS], u[BN_MAXLIMBS], borrow;
    borrow = bn_sub(t, a, b, c->n);
    bn_add(u, t, c->m, c->n);
    bn_select(r, borrow, u, t, c->n);
}

int bn_mont_init(bn_mont *c, const crypto_uint32 *m, int n) {
    crypto_uint32 x, carry, borrow;
    crypto_uint32 t[BN_MAXLIMBS];
    int i;

    if (n < 1 || n > BN_MAXLIMBS || !(m[0] & 1)) return -1;
    c->n = n;
    for (i = 0; i < n; ++i) c->m[i] = m[i];

    /* m^-1 mod 2^32 by Newton iteration (each step doubles correct bits) */
    x = m[0];
    for (i = 0; i < 5; ++i) x *= 2 - m[0] * x;
    c->minv = -x;

    /*
     * rr = 2^(2N) mod m, N = 32n.  Montgomery squaring maps 2^(N+t) to
     * 2^(N+2t), so with N = t0 * 2^k (k = trailing zero bits of N):
     * double 1 up to 2^(N+t0) mod m, then square k times.  (Public modulus;
     * about half the doublings of the plain method.)
     */
    {
        unsigned long N = 32UL * (unsigned long) n, t0 = N, k = 0, steps;
        while (!(t0 & 1)) {
            t0 >>= 1;
            ++k;
        }
        for (i = 0; i < n; ++i) c->rr[i] = 0;
        c->rr[0] = 1;
        for (steps = 0; steps < N + t0; ++steps) {
            carry = bn_add(c->rr, c->rr, c->rr, n);
            borrow = bn_sub(t, c->rr, c->m, n);
            if (carry || !borrow) {
                int j;
                for (j = 0; j < n; ++j) c->rr[j] = t[j];
            }
        }
        while (k-- > 0) bn_montmul(c->rr, c->rr, c->rr, c);
    }
    return 0;
}

void bn_montmul(crypto_uint32 *r, const crypto_uint32 *a, const crypto_uint32 *b, const bn_mont *c) {
    crypto_uint32 t[BN_MAXLIMBS + 2], u[BN_MAXLIMBS];
    crypto_uint32 C, q, s, borrow;
    const crypto_uint32 *m = c->m;
    int n = c->n, i, j;

    for (i = 0; i < n + 2; ++i) t[i] = 0;

    for (i = 0; i < n; ++i) {
        /* t += a[i] * b */
        C = mulacc(t, b, a[i], n);
        s = t[n] + C;
        t[n + 1] += (s < C);
        t[n] = s;

        /* t = (t + q * m) / 2^32; q makes the low word 0 */
        q = t[0] * c->minv;
        C = mulacc(t, m, q, n);
        s = t[n] + C;
        t[n + 1] += (s < C);
        t[n] = s;
        for (j = 0; j <= n; ++j) t[j] = t[j + 1];
        t[n + 1] = 0;
    }

    /* t < 2m: subtract m if t >= m */
    borrow = bn_sub(u, t, m, n);
    bn_select(r, t[n] | (1 ^ borrow), u, t, n);

    cleanup(t);
    cleanup(u);
}

void bn_tomont(crypto_uint32 *r, const crypto_uint32 *a, const bn_mont *c) {
    bn_montmul(r, a, c->rr, c);
}

void bn_frommont(crypto_uint32 *r, const crypto_uint32 *a, const bn_mont *c) {
    crypto_uint32 one[BN_MAXLIMBS];
    int i;
    for (i = 0; i < c->n; ++i) one[i] = 0;
    one[0] = 1;
    bn_montmul(r, a, one, c);
}

void bn_montpow(crypto_uint32 *r, const crypto_uint32 *a, const unsigned char *e, unsigned long elen, const bn_mont *c) {
    crypto_uint32 acc[BN_MAXLIMBS], base[BN_MAXLIMBS];
    crypto_uint32 one[BN_MAXLIMBS];
    unsigned long i;
    int j, bit, started = 0;

    for (j = 0; j < c->n; ++j) {
        one[j] = 0;
        base[j] = a[j];
    }
    one[0] = 1;
    bn_tomont(acc, one, c); /* 1 in Montgomery form = R mod m */

    /*
     * Left-to-right square-and-multiply, multiplying only on 1 bits.  The
     * sequence of operations depends on the exponent only, so it is safe
     * for secret bases (e.g. the signing nonce in k^-1) as long as the
     * exponent is public - all callers use public exponents (RSA e,
     * p - 2 and n - 2 for inversion).
     */
    for (i = 0; i < elen; ++i) {
        for (bit = 7; bit >= 0; --bit) {
            if (started) bn_montmul(acc, acc, acc, c);
            if ((e[i] >> bit) & 1) {
                bn_montmul(acc, acc, base, c);
                started = 1;
            }
        }
    }
    for (j = 0; j < c->n; ++j) r[j] = acc[j];

    cleanup(acc);
    cleanup(base);
}

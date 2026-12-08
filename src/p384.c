/*
 * VMSSH: NIST P-384 ECDSA with SHA-384 (ssh "ecdsa-sha2-nistp384", RFC 5656).
 *
 * - Field and scalar arithmetic: Montgomery (bn.c), 12 x 32-bit limbs.
 * - Points in Jacobian coordinates (X/Z^2, Y/Z^3), Z = 0 is infinity.
 *   Doubling dbl-2001-b (a = -3), addition add-2007-bl.
 * - Secret scalars (signing nonce, private key): Montgomery ladder with
 *   constant-time swaps over a fixed 384-bit length.
 * - Verification: Shamir's trick (u1*G + u2*Q in one doubling chain),
 *   variable time with a fully checked addition (public inputs).
 * - Signing nonces: RFC 6979 deterministic k (HMAC-SHA-384).
 */

#include "bn.h"
#include "cleanup.h"
#include "crypto_hash_sha512.h"
#include "randombytes.h"
#include "p384.h"
#include "p384_const.h"

#define NL 12 /* limbs */

typedef crypto_uint32 fe384[NL];
typedef struct {
    fe384 X, Y, Z;
} pt384;

static bn_mont fp, fn;             /* contexts mod p and mod n */
static fe384 p_, n_, b_m, one_m;   /* p, n; b and 1 in Montgomery form mod p */
static pt384 G;                    /* base point (Montgomery form) */
static unsigned char pm2[48], nm2[48]; /* p - 2, n - 2 (Fermat inversion) */
static int inited = 0;

static void init(void) {
    fe384 t;
    unsigned char two[48];
    int i;

    if (inited) return;
    bn_from_bytes(p_, NL, p384_p, 48);
    bn_from_bytes(n_, NL, p384_n, 48);
    bn_mont_init(&fp, p_, NL);
    bn_mont_init(&fn, n_, NL);

    for (i = 0; i < NL; ++i) t[i] = 0;
    t[0] = 1;
    bn_tomont(one_m, t, &fp);
    bn_from_bytes(t, NL, p384_b, 48);
    bn_tomont(b_m, t, &fp);
    bn_from_bytes(t, NL, p384_gx, 48);
    bn_tomont(G.X, t, &fp);
    bn_from_bytes(t, NL, p384_gy, 48);
    bn_tomont(G.Y, t, &fp);
    for (i = 0; i < NL; ++i) G.Z[i] = one_m[i];

    for (i = 0; i < 48; ++i) two[i] = 0;
    two[47] = 2;
    bn_from_bytes(t, NL, two, 48);
    bn_sub(t, p_, t, NL);
    bn_to_bytes(pm2, 48, t, NL);
    bn_from_bytes(t, NL, two, 48);
    bn_sub(t, n_, t, NL);
    bn_to_bytes(nm2, 48, t, NL);
    inited = 1;
}

/* field mod p, Montgomery form */
#define fmul(r, a, b) bn_montmul((r), (a), (b), &fp)
#define fsqr(r, a) bn_montmul((r), (a), (a), &fp)
#define fadd(r, a, b) bn_modadd((r), (a), (b), &fp)
#define fsub(r, a, b) bn_modsub((r), (a), (b), &fp)

static void fcopy(fe384 r, const fe384 a) {
    int i;
    for (i = 0; i < NL; ++i) r[i] = a[i];
}

static void pcopy(pt384 *r, const pt384 *a) {
    fcopy(r->X, a->X);
    fcopy(r->Y, a->Y);
    fcopy(r->Z, a->Z);
}

static void pcswap(pt384 *a, pt384 *b, crypto_uint32 bit) {
    crypto_uint32 mask = -bit, t;
    int i;
    for (i = 0; i < NL; ++i) {
        t = mask & (a->X[i] ^ b->X[i]); a->X[i] ^= t; b->X[i] ^= t;
        t = mask & (a->Y[i] ^ b->Y[i]); a->Y[i] ^= t; b->Y[i] ^= t;
        t = mask & (a->Z[i] ^ b->Z[i]); a->Z[i] ^= t; b->Z[i] ^= t;
    }
}

/* r = 2a (dbl-2001-b, a = -3); r may alias a; infinity stays infinity */
static void pdouble(pt384 *r, const pt384 *a) {
    fe384 delta, gamma, beta, alpha, t1, t2, x3, y3, z3;

    fsqr(delta, a->Z);
    fsqr(gamma, a->Y);
    fmul(beta, a->X, gamma);
    fsub(t1, a->X, delta);
    fadd(t2, a->X, delta);
    fmul(alpha, t1, t2);
    fadd(t1, alpha, alpha);
    fadd(alpha, t1, alpha);           /* alpha = 3(X-delta)(X+delta) */
    fsqr(x3, alpha);
    fadd(t1, beta, beta);             /* 2 beta */
    fadd(t1, t1, t1);                 /* 4 beta */
    fadd(t2, t1, t1);                 /* 8 beta */
    fsub(x3, x3, t2);                 /* X3 = alpha^2 - 8 beta */
    fadd(z3, a->Y, a->Z);
    fsqr(z3, z3);
    fsub(z3, z3, gamma);
    fsub(z3, z3, delta);              /* Z3 = (Y+Z)^2 - gamma - delta */
    fsub(t1, t1, x3);                 /* 4 beta - X3 */
    fmul(y3, alpha, t1);
    fsqr(t2, gamma);
    fadd(t2, t2, t2);
    fadd(t2, t2, t2);
    fadd(t2, t2, t2);                 /* 8 gamma^2 */
    fsub(y3, y3, t2);
    fcopy(r->X, x3);
    fcopy(r->Y, y3);
    fcopy(r->Z, z3);
}

/*
 * r = a + b (add-2007-bl), no special cases: a != +-b, neither infinity.
 * Also returns H and R (for the checked addition).  r may alias a or b.
 */
static void padd_raw(pt384 *r, const pt384 *a, const pt384 *b, fe384 hout, fe384 rout) {
    fe384 z1z1, z2z2, u1, u2, s1, s2, h, i, j, rr, v, t, x3, y3, z3;

    fsqr(z1z1, a->Z);
    fsqr(z2z2, b->Z);
    fmul(u1, a->X, z2z2);
    fmul(u2, b->X, z1z1);
    fmul(t, b->Z, z2z2);
    fmul(s1, a->Y, t);
    fmul(t, a->Z, z1z1);
    fmul(s2, b->Y, t);
    fsub(h, u2, u1);
    fadd(t, h, h);
    fsqr(i, t);
    fmul(j, h, i);
    fsub(t, s2, s1);
    fadd(rr, t, t);
    fmul(v, u1, i);
    fsqr(x3, rr);
    fsub(x3, x3, j);
    fsub(x3, x3, v);
    fsub(x3, x3, v);                  /* X3 = r^2 - J - 2V */
    fsub(t, v, x3);
    fmul(y3, rr, t);
    fmul(t, s1, j);
    fadd(t, t, t);
    fsub(y3, y3, t);                  /* Y3 = r(V - X3) - 2 S1 J */
    fadd(t, a->Z, b->Z);
    fsqr(t, t);
    fsub(t, t, z1z1);
    fsub(t, t, z2z2);
    fmul(z3, t, h);                   /* Z3 = ((Z1+Z2)^2 - Z1Z1 - Z2Z2) H */
    if (hout) fcopy(hout, h);
    if (rout) fcopy(rout, rr);
    fcopy(r->X, x3);
    fcopy(r->Y, y3);
    fcopy(r->Z, z3);
}

static int pisinf(const pt384 *a) { return bn_iszero(a->Z, NL); }

/* 1 if a is infinity, else 0; constant time */
static crypto_uint32 pisinf_ct(const pt384 *a) {
    crypto_uint32 d = 0;
    int i;
    for (i = 0; i < NL; ++i) d |= a->Z[i];
    return 1 ^ ((d | (0 - d)) >> 31);
}

/* r = sel ? a : r, constant time */
static void pcmov(pt384 *r, const pt384 *a, crypto_uint32 sel) {
    crypto_uint32 mask = -sel;
    int i;
    for (i = 0; i < NL; ++i) {
        r->X[i] ^= mask & (r->X[i] ^ a->X[i]);
        r->Y[i] ^= mask & (r->Y[i] ^ a->Y[i]);
        r->Z[i] ^= mask & (r->Z[i] ^ a->Z[i]);
    }
}

/*
 * r = a + b for a != b, either may be infinity; constant time.
 * a == -b gives Z = 0 (infinity) from the formula itself.
 * Used by the ladder, where R1 - R0 is the (non-infinite) input point.
 */
static void padd_ct(pt384 *r, const pt384 *a, const pt384 *b) {
    pt384 s, ac, bc;
    crypto_uint32 ainf = pisinf_ct(a), binf = pisinf_ct(b);

    pcopy(&ac, a);
    pcopy(&bc, b);
    padd_raw(&s, &ac, &bc, 0, 0);
    pcmov(&s, &bc, ainf);
    pcmov(&s, &ac, binf);
    pcopy(r, &s);
}

/* r = a + b, all cases (variable time; public points only) */
static void padd_full(pt384 *r, const pt384 *a, const pt384 *b) {
    fe384 h, rr;
    pt384 t;

    if (pisinf(a)) { pcopy(r, b); return; }
    if (pisinf(b)) { pcopy(r, a); return; }
    padd_raw(&t, a, b, h, rr);
    if (bn_iszero(h, NL)) {
        if (bn_iszero(rr, NL)) pdouble(r, a);       /* a == b */
        else {                                       /* a == -b */
            int k;
            fcopy(r->X, one_m);
            fcopy(r->Y, one_m);
            for (k = 0; k < NL; ++k) r->Z[k] = 0;
        }
        return;
    }
    pcopy(r, &t);
}

/*
 * r = k * a for secret k (48 bytes big-endian, 0 < k < n), constant time.
 * Additions go through padd_ct, which also handles intermediate infinity
 * (e.g. k = 1 or n - 1).
 * Ladder over k' = k + n or k + 2n, which has bit 384 set, so the loop
 * length is fixed.  Invariant R1 - R0 = a.
 */
static void pmul_secret(pt384 *r, const unsigned char *k, const pt384 *a) {
    crypto_uint32 kk[NL + 1], k1[NL + 1], k2[NL + 1], nn[NL + 1], sel;
    pt384 r0, r1;
    int i;

    bn_from_bytes(kk, NL, k, 48);
    kk[NL] = 0;
    for (i = 0; i < NL; ++i) nn[i] = n_[i];
    nn[NL] = 0;
    bn_add(k1, kk, nn, NL + 1);
    bn_add(k2, k1, nn, NL + 1);
    sel = k1[NL] & 1;                 /* bit 384 of k + n */
    for (i = 0; i <= NL; ++i) kk[i] = (k1[i] & -sel) | (k2[i] & ~(-sel));

    pcopy(&r0, a);
    pdouble(&r1, a);
    for (i = 383; i >= 0; --i) {
        crypto_uint32 bit = (kk[i / 32] >> (i % 32)) & 1;
        pcswap(&r0, &r1, bit);
        padd_ct(&r1, &r0, &r1);
        pdouble(&r0, &r0);
        pcswap(&r0, &r1, bit);
    }
    pcopy(r, &r0);

    cleanup(kk);
    cleanup(k1);
    cleanup(k2);
    cleanup(&r0);
    cleanup(&r1);
}

/*
 * r = k1 * a + k2 * b for public k1, k2 (Shamir's trick): one doubling
 * chain over both scalars, adding a, b or a + b.  Variable time.
 */
static void pmul2_public(pt384 *r, const crypto_uint32 *k1, const pt384 *a,
                         const crypto_uint32 *k2, const pt384 *b) {
    pt384 acc, ab;
    int i, n1 = bn_bits(k1, NL), n2 = bn_bits(k2, NL), b1, b2;

    padd_full(&ab, a, b);
    fcopy(acc.X, one_m);
    fcopy(acc.Y, one_m);
    for (i = 0; i < NL; ++i) acc.Z[i] = 0;
    for (i = (n1 > n2 ? n1 : n2) - 1; i >= 0; --i) {
        pdouble(&acc, &acc);
        b1 = (k1[i / 32] >> (i % 32)) & 1;
        b2 = (k2[i / 32] >> (i % 32)) & 1;
        if (b1 && b2) padd_full(&acc, &acc, &ab);
        else if (b1) padd_full(&acc, &acc, a);
        else if (b2) padd_full(&acc, &acc, b);
    }
    pcopy(r, &acc);
}

/* affine x, y (normal form, not Montgomery); -1 if infinity */
static int paffine(crypto_uint32 *x, crypto_uint32 *y, const pt384 *a) {
    fe384 zi, zi2, t;

    if (pisinf(a)) return -1;
    bn_montpow(zi, a->Z, pm2, 48, &fp);
    fsqr(zi2, zi);
    fmul(t, a->X, zi2);
    bn_frommont(x, t, &fp);
    if (y) {
        fmul(zi2, zi2, zi);
        fmul(t, a->Y, zi2);
        bn_frommont(y, t, &fp);
    }
    return 0;
}

/* r = x mod n for x < 2n */
static void modn_once(crypto_uint32 *r, const crypto_uint32 *x) {
    crypto_uint32 t[NL], borrow;
    int i;
    borrow = bn_sub(t, x, n_, NL);
    for (i = 0; i < NL; ++i) r[i] = borrow ? x[i] : t[i];
}

/* public key 04 || X || Y from secret d (0 < d < n) */
static void pubkey(unsigned char *pk, const unsigned char *d) {
    pt384 q;
    crypto_uint32 x[NL], y[NL];

    pmul_secret(&q, d, &G);
    paffine(x, y, &q);
    pk[0] = 0x04;
    bn_to_bytes(pk + 1, 48, x, NL);
    bn_to_bytes(pk + 49, 48, y, NL);
    cleanup(&q);
}

/* 0 < d < n */
static int scalar_ok(const crypto_uint32 *d) {
    return !bn_iszero(d, NL) && bn_cmp(d, n_, NL) < 0;
}

int p384_keypair(unsigned char *pk, unsigned char *sk) {
    crypto_uint32 d[NL];

    init();
    do {
        randombytes(sk, 48);
        bn_from_bytes(d, NL, sk, 48);
    } while (!scalar_ok(d));
    pubkey(pk, sk);
    cleanup(d);
    return 0;
}

int p384_pubkey(unsigned char *pk, const unsigned char *sk) {
    crypto_uint32 d[NL];

    init();
    bn_from_bytes(d, NL, sk, 48);
    if (!scalar_ok(d)) return -1;
    pubkey(pk, sk);
    cleanup(d);
    return 0;
}

/* HMAC-SHA-384 over the concatenation of up to four pieces (RFC 6979 use) */
static void hmac384(unsigned char *out, const unsigned char *key,
                    const unsigned char *a, unsigned long alen,
                    const unsigned char *b, unsigned long blen,
                    const unsigned char *c, unsigned long clen,
                    const unsigned char *d, unsigned long dlen) {
    unsigned char buf[128 + 48 + 1 + 48 + 48];
    unsigned long i, n;

    for (i = 0; i < 128; ++i) buf[i] = (unsigned char) ((i < 48 ? key[i] : 0) ^ 0x36);
    n = 128;
    for (i = 0; i < alen; ++i) buf[n++] = a[i];
    for (i = 0; i < blen; ++i) buf[n++] = b[i];
    for (i = 0; i < clen; ++i) buf[n++] = c[i];
    for (i = 0; i < dlen; ++i) buf[n++] = d[i];
    crypto_hash_sha384(buf + 128, buf, n);
    for (i = 0; i < 128; ++i) buf[i] = (unsigned char) ((i < 48 ? key[i] : 0) ^ 0x5c);
    crypto_hash_sha384(out, buf, 128 + 48);
    cleanup(buf);
}

/* e = SHA-384(m) as an integer mod n */
static void hashmodn(crypto_uint32 *e, unsigned char *h, const unsigned char *m, unsigned long mlen) {
    crypto_uint32 t[NL];
    crypto_hash_sha384(h, m, mlen);
    bn_from_bytes(t, NL, h, 48);
    modn_once(e, t);
}

int p384_sign(unsigned char *sig, const unsigned char *m, unsigned long mlen,
              const unsigned char *sk) {
    crypto_uint32 d[NL], e[NL], k[NL], r[NL], s[NL];
    crypto_uint32 km[NL], rm[NL], dm[NL], em[NL], t[NL];
    unsigned char h[48], h1o[48], V[48], K[48], kb[48];
    static const unsigned char zero = 0, one = 1;
    pt384 R;
    int i, ret = -1;

    init();
    bn_from_bytes(d, NL, sk, 48);
    if (!scalar_ok(d)) return -1;
    hashmodn(e, h, m, mlen);
    bn_to_bytes(h1o, 48, e, NL);      /* bits2octets(h1) */

    /* RFC 6979 3.2 b-f */
    for (i = 0; i < 48; ++i) { V[i] = 1; K[i] = 0; }
    hmac384(K, K, V, 48, &zero, 1, sk, 48, h1o, 48);
    hmac384(V, K, V, 48, 0, 0, 0, 0, 0, 0);
    hmac384(K, K, V, 48, &one, 1, sk, 48, h1o, 48);
    hmac384(V, K, V, 48, 0, 0, 0, 0, 0, 0);

    for (;;) {
        /* 3.2 h: T = V (qlen = hlen = 384), k = bits2int(T) */
        hmac384(V, K, V, 48, 0, 0, 0, 0, 0, 0);
        bn_from_bytes(k, NL, V, 48);
        if (scalar_ok(k)) {
            bn_to_bytes(kb, 48, k, NL);
            pmul_secret(&R, kb, &G);
            paffine(t, 0, &R);
            modn_once(r, t);          /* x < p < 2n */
            if (!bn_iszero(r, NL)) {
                /* s = k^-1 (e + r d) mod n, in Montgomery form mod n */
                bn_tomont(km, k, &fn);
                bn_montpow(km, km, nm2, 48, &fn);
                bn_tomont(rm, r, &fn);
                bn_tomont(dm, d, &fn);
                bn_tomont(em, e, &fn);
                bn_montmul(t, rm, dm, &fn);
                bn_modadd(t, t, em, &fn);
                bn_montmul(t, km, t, &fn);
                bn_frommont(s, t, &fn);
                if (!bn_iszero(s, NL)) break;
            }
        }
        hmac384(K, K, V, 48, &zero, 1, 0, 0, 0, 0);
        hmac384(V, K, V, 48, 0, 0, 0, 0, 0, 0);
    }
    bn_to_bytes(sig, 48, r, NL);
    bn_to_bytes(sig + 48, 48, s, NL);
    ret = 0;

    cleanup(d); cleanup(k); cleanup(km); cleanup(dm); cleanup(t);
    cleanup(V); cleanup(K); cleanup(kb); cleanup(&R);
    return ret;
}

/* 0 if (x, y) < p is on the curve: y^2 = x^3 - 3x + b */
static int oncurve(pt384 *q, const unsigned char *pk) {
    crypto_uint32 x[NL], y[NL];
    fe384 l, r, t;

    if (pk[0] != 0x04) return -1;
    if (bn_from_bytes(x, NL, pk + 1, 48) || bn_cmp(x, p_, NL) >= 0) return -1;
    if (bn_from_bytes(y, NL, pk + 49, 48) || bn_cmp(y, p_, NL) >= 0) return -1;
    bn_tomont(q->X, x, &fp);
    bn_tomont(q->Y, y, &fp);
    fcopy(q->Z, one_m);
    fsqr(l, q->Y);
    fsqr(t, q->X);
    fmul(r, t, q->X);
    fsub(r, r, q->X);
    fsub(r, r, q->X);
    fsub(r, r, q->X);
    fadd(r, r, b_m);
    return bn_cmp(l, r, NL) == 0 ? 0 : -1;
}

int p384_verify(const unsigned char *sig, const unsigned char *m, unsigned long mlen,
                const unsigned char *pk) {
    crypto_uint32 r[NL], s[NL], e[NL], w[NL], u1[NL], u2[NL], t[NL], x[NL];
    unsigned char h[48];
    pt384 Q, A;

    init();
    if (oncurve(&Q, pk) != 0) return -1;
    bn_from_bytes(r, NL, sig, 48);
    bn_from_bytes(s, NL, sig + 48, 48);
    if (!scalar_ok(r) || !scalar_ok(s)) return -1;
    hashmodn(e, h, m, mlen);

    /* w = s^-1, u1 = e w, u2 = r w (mod n) */
    bn_tomont(w, s, &fn);
    bn_montpow(w, w, nm2, 48, &fn);
    bn_tomont(t, e, &fn);
    bn_montmul(t, t, w, &fn);
    bn_frommont(u1, t, &fn);
    bn_tomont(t, r, &fn);
    bn_montmul(t, t, w, &fn);
    bn_frommont(u2, t, &fn);

    pmul2_public(&A, u1, &G, u2, &Q);
    if (paffine(x, 0, &A) != 0) return -1;
    modn_once(x, x);
    return bn_cmp(x, r, NL) == 0 ? 0 : -1;
}

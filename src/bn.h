#ifndef BN_H____
#define BN_H____

/*
 * VMSSH: small multiprecision core, 32-bit limbs, little-endian limb order.
 * Montgomery multiplication (CIOS) for odd moduli up to 4096 bits.
 * Used by RSA signature verification and P-384.
 * All arithmetic through MUL32 (no 64-bit types; VAX C).
 */

#include "crypto_uint32.h"

#define BN_MAXLIMBS 128 /* 4096 bits */

typedef struct {
    int n;                         /* limbs in the modulus */
    crypto_uint32 minv;            /* -m^-1 mod 2^32 */
    crypto_uint32 m[BN_MAXLIMBS];  /* modulus, odd */
    crypto_uint32 rr[BN_MAXLIMBS]; /* R^2 mod m, R = 2^(32n) */
} bn_mont;

/* x (n limbs) from big-endian bytes; -1 if the value does not fit */
extern int bn_from_bytes(crypto_uint32 *x, int n, const unsigned char *b, unsigned long len);
/* big-endian bytes (exactly len) from x (n limbs); high limbs must fit */
extern void bn_to_bytes(unsigned char *b, unsigned long len, const crypto_uint32 *x, int n);

/* -1, 0, 1 (not constant time; public values only) */
extern int bn_cmp(const crypto_uint32 *a, const crypto_uint32 *b, int n);
extern int bn_iszero(const crypto_uint32 *a, int n);
extern int bn_bits(const crypto_uint32 *a, int n);

/* r = a + b, returns carry; r = a - b, returns borrow (constant time) */
extern crypto_uint32 bn_add(crypto_uint32 *r, const crypto_uint32 *a, const crypto_uint32 *b, int n);
extern crypto_uint32 bn_sub(crypto_uint32 *r, const crypto_uint32 *a, const crypto_uint32 *b, int n);

/* modular add/sub for a, b < m (constant time) */
extern void bn_modadd(crypto_uint32 *r, const crypto_uint32 *a, const crypto_uint32 *b, const bn_mont *c);
extern void bn_modsub(crypto_uint32 *r, const crypto_uint32 *a, const crypto_uint32 *b, const bn_mont *c);

/* set up Montgomery context; m odd, n limbs; -1 on bad input */
extern int bn_mont_init(bn_mont *c, const crypto_uint32 *m, int n);

/* r = a * b / R mod m, for a, b < m; r may alias a or b (constant time) */
extern void bn_montmul(crypto_uint32 *r, const crypto_uint32 *a, const crypto_uint32 *b, const bn_mont *c);
extern void bn_tomont(crypto_uint32 *r, const crypto_uint32 *a, const bn_mont *c);
extern void bn_frommont(crypto_uint32 *r, const crypto_uint32 *a, const bn_mont *c);

/*
 * r = a^e mod m, a and r in Montgomery form, e as big-endian bytes.
 * The exponent must be PUBLIC (the operation sequence depends on it);
 * the base may be secret.
 */
extern void bn_montpow(crypto_uint32 *r, const crypto_uint32 *a, const unsigned char *e, unsigned long elen, const bn_mont *c);

#endif

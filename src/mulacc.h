#ifndef MULACC_H____
#define MULACC_H____

#include "crypto_uint32.h"

/*
 * VMSSH: the one multiplication primitive behind all public-key and MAC
 * arithmetic (field multiply for 25519, Montgomery multiply for RSA and
 * P-384, Poly1305):
 *
 *     carry = mulacc(t, v, s, n)     t[0..n-1] += s * v[0..n-1]
 *
 * returning the word that carries out of t[n-1].  Constant time.
 *
 * Built with VMSSH_MACRO defined (BUILD.COM default on VAX), it is the
 * MACRO-32 routine VMSSH_MULACC in [.VMS]MULACC.MAR, using EMUL;
 * otherwise the portable C version in mulacc.c (the reference, used by
 * the host tests and by "@BUILD NOMACRO").
 */
#ifdef VMSSH_MACRO
#define mulacc vmssh_mulacc
#endif

extern crypto_uint32 mulacc(crypto_uint32 *t, const crypto_uint32 *v, crypto_uint32 s, long n);

#endif

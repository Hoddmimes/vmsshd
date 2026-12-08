#ifndef FE_H____
#define FE_H____

#include "crypto_uint32.h"

/* 256-bit number as 8 little-endian 32-bit limbs */
typedef crypto_uint32 fe[8];
/* 512-bit product, 16 limbs, fully carried (VMSSH: was 16 x uint64) */
typedef crypto_uint32 fel[16];

extern void fe_0(fe);
extern void fe_1(fe);
extern void fe_copy(fe, const fe);
extern void fe_cswap(fe, fe, crypto_uint32);
extern void fe_cmov(fe, const fe, crypto_uint32);
extern void fe_mul_(fel, const fe, const fe);
extern void fe_sq_(fel, const fe);
extern void fe_reducesmall(fe, const fe, const crypto_uint32);

#endif

/*
 * VMSSH: 32-bit integer types and helpers (C89, no 64-bit types).
 * Replaces TinySSH's cryptoint headers; VAX C has no long long.
 */
#ifndef crypto_uint32_h
#define crypto_uint32_h

typedef unsigned char crypto_uint8;
typedef unsigned short crypto_uint16;
typedef unsigned int crypto_uint32;
typedef signed char crypto_int8;
typedef short crypto_int16;
typedef int crypto_int32;

/* little-endian load/store */
#define crypto_uint32_load(p) \
    ((crypto_uint32)(p)[0] | ((crypto_uint32)(p)[1] << 8) | \
     ((crypto_uint32)(p)[2] << 16) | ((crypto_uint32)(p)[3] << 24))
#define crypto_uint32_store(p, u) do { crypto_uint32 u_ = (u); \
    (p)[0] = (unsigned char)u_; (p)[1] = (unsigned char)(u_ >> 8); \
    (p)[2] = (unsigned char)(u_ >> 16); (p)[3] = (unsigned char)(u_ >> 24); } while (0)

/* big-endian load/store */
#define crypto_uint32_load_bigendian(p) \
    (((crypto_uint32)(p)[0] << 24) | ((crypto_uint32)(p)[1] << 16) | \
     ((crypto_uint32)(p)[2] << 8) | (crypto_uint32)(p)[3])
#define crypto_uint32_store_bigendian(p, u) do { crypto_uint32 u_ = (u); \
    (p)[0] = (unsigned char)(u_ >> 24); (p)[1] = (unsigned char)(u_ >> 16); \
    (p)[2] = (unsigned char)(u_ >> 8); (p)[3] = (unsigned char)u_; } while (0)

/* constant-time zero tests on 16-bit values (TinySSH cryptoint subset) */
#define crypto_int16_zero_01(x) \
    ((crypto_uint32) (((crypto_uint32) ((x) & 0xffff) - 1) >> 31))
#define crypto_int16_zero_mask(x) ((crypto_int16) (0 - crypto_int16_zero_01(x)))
#define crypto_int16_nonzero_mask(x) ((crypto_int16) (crypto_int16_zero_01(x) - 1))

/* bit `pos' (mod 8) of byte x, as 0/1 */
#define crypto_uint8_bitmod_01(x, pos) (((crypto_uint32)(x) >> ((pos) & 7)) & 1)

/*
 * MUL32(hi, lo, a, b): (hi:lo) = a * b, all crypto_uint32.
 * Portable version from 16-bit halves.  On VAX the hot callers are
 * replaced by MACRO-32 using EMUL (phase 3).
 */
#define MUL32(hi, lo, a, b) do { \
    crypto_uint32 a_ = (a), b_ = (b); \
    crypto_uint32 a0_ = a_ & 0xffff, a1_ = a_ >> 16; \
    crypto_uint32 b0_ = b_ & 0xffff, b1_ = b_ >> 16; \
    crypto_uint32 p00_ = a0_ * b0_, p01_ = a0_ * b1_; \
    crypto_uint32 p10_ = a1_ * b0_, p11_ = a1_ * b1_; \
    crypto_uint32 m_ = p01_ + (p00_ >> 16); \
    crypto_uint32 m2_ = p10_ + (m_ & 0xffff); \
    (lo) = (m2_ << 16) | (p00_ & 0xffff); \
    (hi) = p11_ + (m_ >> 16) + (m2_ >> 16); \
} while (0)

#endif

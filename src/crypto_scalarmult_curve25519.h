#ifndef crypto_scalarmult_curve25519_H
#define crypto_scalarmult_curve25519_H
#define crypto_scalarmult_curve25519_BYTES 32
#define crypto_scalarmult_curve25519_SCALARBYTES 32
/* VMSSH: short external names (VMS linker limit is 31 characters) */
#define crypto_scalarmult_curve25519 crypto_smult_c25519
#define crypto_scalarmult_curve25519_base crypto_smult_c25519_base
extern int crypto_scalarmult_curve25519(unsigned char *, const unsigned char *, const unsigned char *);
extern int crypto_scalarmult_curve25519_base(unsigned char *, const unsigned char *);
#endif

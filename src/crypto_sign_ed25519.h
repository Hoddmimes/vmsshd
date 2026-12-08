#ifndef crypto_sign_ed25519_H
#define crypto_sign_ed25519_H
#define crypto_sign_ed25519_SECRETKEYBYTES 64
#define crypto_sign_ed25519_PUBLICKEYBYTES 32
#define crypto_sign_ed25519_BYTES 64
/* VMSSH: lengths are unsigned long (32-bit on VAX) instead of unsigned long long */
extern int crypto_sign_ed25519(unsigned char *, unsigned long *, const unsigned char *, unsigned long, const unsigned char *);
extern int crypto_sign_ed25519_open(unsigned char *, unsigned long *, const unsigned char *, unsigned long, const unsigned char *);
extern int crypto_sign_ed25519_keypair(unsigned char *, unsigned char *);
#endif

#ifndef crypto_dh_x25519_H
#define crypto_dh_x25519_H
#define crypto_dh_x25519_BYTES 32
#define crypto_dh_x25519_PUBLICKEYBYTES 32
#define crypto_dh_x25519_SECRETKEYBYTES 32
extern int crypto_dh_x25519(unsigned char *, const unsigned char *, const unsigned char *);
extern int crypto_dh_x25519_keypair(unsigned char *, unsigned char *);
#endif

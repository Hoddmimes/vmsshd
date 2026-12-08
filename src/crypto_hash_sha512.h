#ifndef crypto_hash_sha512_H
#define crypto_hash_sha512_H
#define crypto_hash_sha512_BYTES 64
#define crypto_hash_sha384_BYTES 48
extern int crypto_hash_sha512(unsigned char *, const unsigned char *, unsigned long);
extern int crypto_hash_sha384(unsigned char *, const unsigned char *, unsigned long);
#endif

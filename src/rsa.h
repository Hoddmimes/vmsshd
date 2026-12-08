#ifndef RSA_H____
#define RSA_H____

#define RSA_SHA256 256
#define RSA_SHA512 512
#define RSA_MINBITS 1024
#define RSA_MAXBITS 4096

/*
 * Verify an RSASSA-PKCS1-v1_5 signature over message m.
 * n, e: public modulus and exponent, big-endian (ssh mpint bodies; leading
 * zeros allowed).  hash: RSA_SHA256 or RSA_SHA512.
 * Returns 0 if valid, -1 otherwise.
 */
extern int rsa_verify(const unsigned char *sig, unsigned long siglen,
                      const unsigned char *m, unsigned long mlen,
                      const unsigned char *n, unsigned long nlen,
                      const unsigned char *e, unsigned long elen, int hash);

#endif

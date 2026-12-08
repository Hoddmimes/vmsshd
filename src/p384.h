#ifndef P384_H____
#define P384_H____

/*
 * ECDSA over NIST P-384 with SHA-384 (ecdsa-sha2-nistp384).
 *   secret key: 48 bytes, big-endian scalar d, 0 < d < n
 *   public key: 97 bytes, 0x04 || X || Y (SSH "Q" encoding)
 *   signature : 96 bytes, r || s, each 48 bytes big-endian
 * Signing uses RFC 6979 deterministic nonces.  All return 0 on success.
 */

#define P384_SECRETKEYBYTES 48
#define P384_PUBLICKEYBYTES 97
#define P384_BYTES 96

extern int p384_keypair(unsigned char *pk, unsigned char *sk);
extern int p384_pubkey(unsigned char *pk, const unsigned char *sk);
extern int p384_sign(unsigned char *sig, const unsigned char *m, unsigned long mlen,
                     const unsigned char *sk);
extern int p384_verify(const unsigned char *sig, const unsigned char *m, unsigned long mlen,
                       const unsigned char *pk);

#endif

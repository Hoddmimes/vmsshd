#ifndef SSHCRYPTO_H____
#define SSHCRYPTO_H____

/* VMSSH: short external name (31-character VMS limit) */
#define sshcrypto_sign_secretkeyfilename sshcrypto_sign_skfilename

#include "buf.h"
#include "crypto.h"

/* crypto type */
#define sshcrypto_TYPEOLDCRYPTO 0x1 /* oldcrypto removed */
#define sshcrypto_TYPENEWCRYPTO                                                \
    0x2 /* ssh-ed25519, curve25519-sha256@libssh.org,                          \
           chacha20-poly1305@openssh.com */
#define sshcrypto_TYPEPQCRYPTO                                                 \
    0x4 /* TODO, TODO, chacha20-poly1305@openssh.com */

/* kex - kem + hash */
/* VMSSH: curve25519 only */
#define sshcrypto_kem_PUBLICKEYMAX crypto_scalarmult_curve25519_BYTES
#define sshcrypto_kem_CIPHERTEXTMAX crypto_scalarmult_curve25519_BYTES
#define sshcrypto_kem_MAX crypto_scalarmult_curve25519_BYTES
#define sshcrypto_hash_MAX crypto_hash_sha512_BYTES

#define sshcrypto_FLAGSTRICTKEX 0x1
#define sshcrypto_FLAGEXTINFO 0x2

struct sshcrypto_kex {
    const char *name;
    int (*enc)(unsigned char *, unsigned char *, const unsigned char *);
    long kem_publickeybytes;
    long kem_ciphertextbytes;
    long kem_bytes;
    int (*hash)(unsigned char *, const unsigned char *, unsigned long);
    long hash_bytes;
    void (*buf_putkemkey)(struct buf *, const unsigned char *);
    unsigned int cryptotype;
    int flagenabled;
};
extern struct sshcrypto_kex sshcrypto_kexs[];

struct sshcrypto_pseudokex {
    const char *name;
    const char *cname;
    int flag;
};
extern struct sshcrypto_pseudokex sshcrypto_pseudokexs[];

extern int sshcrypto_kex_flags;
extern const char *sshcrypto_kex_name;
extern int (*sshcrypto_enc)(unsigned char *, unsigned char *,
                            const unsigned char *);
extern long sshcrypto_kem_publickeybytes;
extern long sshcrypto_kem_ciphertextbytes;
extern long sshcrypto_kem_bytes;
extern int (*sshcrypto_hash)(unsigned char *, const unsigned char *,
                             unsigned long);
extern long sshcrypto_hash_bytes;
extern void (*sshcrypto_buf_putkemkey)(struct buf *, const unsigned char *);

extern int sshcrypto_kex_select(const unsigned char *, long,
                                crypto_uint8 *, int);
extern void sshcrypto_kex_put(struct buf *);

#if defined(crypto_dh_x25519_BYTES) && defined(crypto_hash_sha256_BYTES)
/* sshcrypto_kex_curve25519.c */
extern int curve25519_enc(unsigned char *, unsigned char *,
                          const unsigned char *);
extern void curve25519_putkemkey(struct buf *, const unsigned char *);
#endif


/* key - sign
   VMSSH: sizes cover ssh-ed25519, ecdsa-sha2-nistp384 and the internal
   rsa-sha2-* formats (see sshcrypto_key_rsa.c) */
#define RSA_PKBYTES (1 + 4 + 2 + 513)
#define RSA_SIGBYTES (2 + 512)
#define sshcrypto_sign_PUBLICKEYMAX RSA_PKBYTES
#define sshcrypto_sign_SECRETKEYMAX 64 /* ed25519 sk (p384: 48) */
#define sshcrypto_sign_MAX RSA_SIGBYTES
/* base64 of the largest public key blob (ssh-rsa 4096 bit) + 0-terminator */
#define sshcrypto_sign_BASE64PUBLICKEYMAX 720
#define sshcrypto_sign_BASE64PUBLICKEYMIN 69
#define sshcrypto_sign_NAMEMAX 20 /* "ecdsa-sha2-nistp384" + 0-terminator */
struct sshcrypto_key {
    const char *name;
    int (*sign)(unsigned char *, unsigned long *, const unsigned char *,
                unsigned long, const unsigned char *);
    int (*sign_open)(unsigned char *, unsigned long *,
                     const unsigned char *, unsigned long,
                     const unsigned char *);
    int (*sign_keypair)(unsigned char *, unsigned char *);
    unsigned char sign_publickey[sshcrypto_sign_PUBLICKEYMAX];
    long sign_publickeybytes;
    long sign_secretkeybytes;
    long sign_bytes;
    const char *sign_publickeyfilename;
    const char *sign_secretkeyfilename;
    unsigned int cryptotype;
    int sign_flagserver;
    int sign_flagclient;
    void (*buf_putsignature)(struct buf *, const unsigned char *);
    void (*buf_putsignpk)(struct buf *, const unsigned char *);
    void (*buf_putsignpkbase64)(struct buf *, const unsigned char *);
    int (*parsesignature)(unsigned char *, const unsigned char *, long);
    int (*parsesignpk)(unsigned char *, const unsigned char *, long);
    /* VMSSH: key type as written in authorized_keys (rsa-sha2-* -> ssh-rsa) */
    const char *authname;
};
extern struct sshcrypto_key sshcrypto_keys[];

extern const char *sshcrypto_key_name;
extern int (*sshcrypto_sign)(unsigned char *, unsigned long *,
                             const unsigned char *, unsigned long,
                             const unsigned char *);
extern unsigned char *sshcrypto_sign_publickey;
extern long sshcrypto_sign_publickeybytes;
extern long sshcrypto_sign_secretkeybytes;
extern long sshcrypto_sign_bytes;
extern const char *sshcrypto_sign_secretkeyfilename;
extern void (*sshcrypto_buf_putsignature)(struct buf *, const unsigned char *);
extern void (*sshcrypto_buf_putsignpk)(struct buf *, const unsigned char *);

extern int sshcrypto_key_select(const unsigned char *, long);
extern void sshcrypto_key_put(struct buf *);

#ifdef crypto_sign_ed25519_BYTES
/* sshcrypto_key_ed25519.c */
extern void ed25519_putsignature(struct buf *, const unsigned char *);
extern void ed25519_putsignpk(struct buf *, const unsigned char *);
extern void ed25519_putsignpkbase64(struct buf *, const unsigned char *);
extern int ed25519_parsesignpk(unsigned char *, const unsigned char *,
                               long);
extern int ed25519_parsesignature(unsigned char *, const unsigned char *,
                                  long);
#endif

/* sshcrypto_key_p384.c */
extern int p384_ssh_sign(unsigned char *, unsigned long *, const unsigned char *,
                         unsigned long, const unsigned char *);
extern int p384_ssh_open(unsigned char *, unsigned long *, const unsigned char *,
                         unsigned long, const unsigned char *);
extern void p384_putsignature(struct buf *, const unsigned char *);
extern void p384_putsignpk(struct buf *, const unsigned char *);
extern void p384_putsignpkbase64(struct buf *, const unsigned char *);
extern int p384_parsesignpk(unsigned char *, const unsigned char *, long);
extern int p384_parsesignature(unsigned char *, const unsigned char *, long);

/* sshcrypto_key_rsa.c (client keys only) */
extern int rsa256_ssh_open(unsigned char *, unsigned long *, const unsigned char *,
                           unsigned long, const unsigned char *);
extern int rsa512_ssh_open(unsigned char *, unsigned long *, const unsigned char *,
                           unsigned long, const unsigned char *);
extern void rsa_putsignpk(struct buf *, const unsigned char *);
extern void rsa_putsignpkbase64(struct buf *, const unsigned char *);
extern int rsa_parsesignpk(unsigned char *, const unsigned char *, long);
extern int rsa256_parsesignature(unsigned char *, const unsigned char *, long);
extern int rsa512_parsesignature(unsigned char *, const unsigned char *, long);

/* VMSSH: RFC 8308 SSH_MSG_EXT_INFO with server-sig-algs */
extern void sshcrypto_extinfo_put(struct buf *);

/* cipher + mac */
#define sshcrypto_cipher_KEYMAX 128 /* space for 2 x sha512 */

struct sshcrypto_cipher {
    const char *name;
    int (*stream_xor)(unsigned char *, const unsigned char *,
                      unsigned long, const unsigned char *,
                      const unsigned char *);
    int (*auth)(unsigned char *, const unsigned char *, unsigned long,
                const unsigned char *);
    long stream_keybytes;
    long cipher_blockbytes;
    long auth_bytes;
    void (*packet_put)(struct buf *);
    int (*packet_get)(struct buf *);
    unsigned int cryptotype;
    int flagenabled;
};
extern struct sshcrypto_cipher sshcrypto_ciphers[];

extern const char *sshcrypto_cipher_name;
extern int (*sshcrypto_stream_xor)(unsigned char *, const unsigned char *,
                                   unsigned long, const unsigned char *,
                                   const unsigned char *);
extern int (*sshcrypto_auth)(unsigned char *, const unsigned char *,
                             unsigned long, const unsigned char *);
extern long sshcrypto_stream_keybytes;
extern long sshcrypto_cipher_blockbytes;
extern long sshcrypto_auth_bytes;
extern void (*sshcrypto_packet_put)(struct buf *);
extern int (*sshcrypto_packet_get)(struct buf *);

extern int sshcrypto_cipher_select(const unsigned char *, long);
extern int sshcrypto_cipher_macselect(const unsigned char *, long);
extern void sshcrypto_cipher_put(struct buf *);
extern void sshcrypto_cipher_macput(struct buf *b);

/* from sshcrypto_cipher_chachapoly.c */
extern void chachapoly_packet_put(struct buf *);
extern int chachapoly_packet_get(struct buf *);

/* init/purge */
extern void sshcrypto_init(void);
extern void sshcrypto_purge(void);

#endif

#ifndef crypto_onetimeauth_poly1305_H
#define crypto_onetimeauth_poly1305_H
#define crypto_onetimeauth_poly1305_BYTES 16
#define crypto_onetimeauth_poly1305_KEYBYTES 32
extern int crypto_onetimeauth_poly1305(unsigned char *, const unsigned char *, unsigned long, const unsigned char *);
/* VMSSH: short external name (31-char VMS limit) */
#define crypto_onetimeauth_poly1305_verify crypto_ota_poly1305_verify
extern int crypto_onetimeauth_poly1305_verify(const unsigned char *, const unsigned char *, unsigned long, const unsigned char *);
#endif

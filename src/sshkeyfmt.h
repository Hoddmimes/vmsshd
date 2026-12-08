#ifndef SSHKEYFMT_H____
#define SSHKEYFMT_H____

#define SSHKEYFMT_ED25519 1   /* pk: 32 bytes */
#define SSHKEYFMT_NISTP384 2  /* pk: 97 bytes, 04 || X || Y */

/* base64 of len bytes into out (NUL-terminated); returns length */
extern unsigned long sshkeyfmt_base64(char *out, const unsigned char *in, unsigned long len, int pad);
/* SSH wire-format public key blob; returns length (<= 200) */
extern unsigned long sshkeyfmt_blob(unsigned char *blob, int type, const unsigned char *pk);
/* "type base64 [comment]" (out >= 400 bytes) */
extern void sshkeyfmt_line(char *out, int type, const unsigned char *pk, const char *comment);
/* "SHA256:..." as printed by ssh-keygen -l (out >= 64 bytes) */
extern void sshkeyfmt_fingerprint(char *out, int type, const unsigned char *pk);

#endif

/*
 * VMSSH: rsa-sha2-256 / rsa-sha2-512 user keys (RFC 8332), verification only.
 *
 * Key blob type is "ssh-rsa" (authorized_keys key type); the signature
 * algorithm names are rsa-sha2-256 and rsa-sha2-512.
 *
 * Internal fixed-size formats for the key table:
 *   public key RSA_PKBYTES : [0] elen (1..4), [1..4] e (left-aligned),
 *                            [5..6] nlen (big-endian), [7..] n (nlen <= 513)
 *   signature RSA_SIGBYTES : [0..1] slen (big-endian), [2..] s (slen <= 512)
 * NaCl-style open: sm = signature || message.
 */
#include "crypto.h"
#include "packetparser.h"
#include "buf.h"
#include "byte.h"
#include "str.h"
#include "purge.h"
#include "sshcrypto.h"

static const char keytype[] = "ssh-rsa";

static int rsa_open(unsigned char *m, unsigned long *mlen, const unsigned char *sm,
                    unsigned long smlen, const unsigned char *pk, int hash) {
    unsigned long slen, nlen, i;
    if (smlen < RSA_SIGBYTES) return -1;
    slen = ((unsigned long) sm[0] << 8) | sm[1];
    nlen = ((unsigned long) pk[5] << 8) | pk[6];
    if (slen > 512 || nlen > 513 || pk[0] < 1 || pk[0] > 4) return -1;
    if (rsa_verify(sm + 2, slen, sm + RSA_SIGBYTES, smlen - RSA_SIGBYTES,
                   pk + 7, nlen, pk + 1, pk[0], hash) != 0)
        return -1;
    *mlen = smlen - RSA_SIGBYTES;
    for (i = 0; i < *mlen; ++i) m[i] = sm[i + RSA_SIGBYTES];
    return 0;
}

int rsa256_ssh_open(unsigned char *m, unsigned long *mlen, const unsigned char *sm,
                    unsigned long smlen, const unsigned char *pk) {
    return rsa_open(m, mlen, sm, smlen, pk, RSA_SHA256);
}

int rsa512_ssh_open(unsigned char *m, unsigned long *mlen, const unsigned char *sm,
                    unsigned long smlen, const unsigned char *pk) {
    return rsa_open(m, mlen, sm, smlen, pk, RSA_SHA512);
}

/* the "ssh-rsa" public key blob from the internal format */
static long blob(unsigned char *out, const unsigned char *pk) {
    long n = 0, elen = pk[0], nlen = ((long) pk[5] << 8) | pk[6];
    out[n++] = 0; out[n++] = 0; out[n++] = 0; out[n++] = 7;
    byte_copy(out + n, 7, keytype); n += 7;
    out[n++] = 0; out[n++] = 0; out[n++] = 0; out[n++] = (unsigned char) elen;
    byte_copy(out + n, elen, pk + 1); n += elen;
    out[n++] = 0; out[n++] = 0;
    out[n++] = (unsigned char) (nlen >> 8); out[n++] = (unsigned char) nlen;
    byte_copy(out + n, nlen, pk + 7); n += nlen;
    return n;
}

#define BLOBMAX (4 + 7 + 4 + 4 + 4 + 513)

void rsa_putsignpk(struct buf *b, const unsigned char *pk) {
    unsigned char x[BLOBMAX];
    long n = blob(x, pk);
    buf_putstringlen(b, x, n);
    purge(x, sizeof x);
}

void rsa_putsignpkbase64(struct buf *b, const unsigned char *pk) {
    unsigned char x[BLOBMAX];
    long n = blob(x, pk);
    buf_putbase64(b, x, n);
    purge(x, sizeof x);
}

int rsa_parsesignpk(unsigned char *buf, const unsigned char *x, long xlen) {
    long pos = 0;
    crypto_uint32 len;
    const unsigned char *e, *n;
    crypto_uint32 elen, nlen;

    pos = packetparser_uint32(x, xlen, pos, &len);
    pos = packetparser_skip(x, xlen, pos, len);
    if (!str_equaln((const char *) x + pos - len, len, keytype)) return 0;
    pos = packetparser_uint32(x, xlen, pos, &elen);   /* mpint e */
    pos = packetparser_skip(x, xlen, pos, elen);
    e = x + pos - elen;
    pos = packetparser_uint32(x, xlen, pos, &nlen);   /* mpint n */
    pos = packetparser_skip(x, xlen, pos, nlen);
    n = x + pos - nlen;
    pos = packetparser_end(x, xlen, pos);

    /* non-negative, no redundant zeros beyond the sign byte */
    if (elen == 0 || (e[0] & 0x80) || nlen == 0 || (n[0] & 0x80)) return 0;
    while (elen > 0 && e[0] == 0) { ++e; --elen; }
    if (elen == 0 || elen > 4) return 0;
    if (nlen > 513) return 0;

    byte_zero(buf, RSA_PKBYTES);
    buf[0] = (unsigned char) elen;
    byte_copy(buf + 1, elen, e);
    buf[5] = (unsigned char) (nlen >> 8);
    buf[6] = (unsigned char) nlen;
    byte_copy(buf + 7, nlen, n);
    return 1;
}

static int parsesig(unsigned char *buf, const unsigned char *x, long xlen, const char *alg) {
    long pos = 0;
    crypto_uint32 len;
    pos = packetparser_uint32(x, xlen, pos, &len);
    pos = packetparser_skip(x, xlen, pos, len);
    if (!str_equaln((const char *) x + pos - len, len, alg)) return 0;
    pos = packetparser_uint32(x, xlen, pos, &len);
    if (len == 0 || len > 512) return 0;
    byte_zero(buf, RSA_SIGBYTES);
    buf[0] = (unsigned char) (len >> 8);
    buf[1] = (unsigned char) len;
    pos = packetparser_copy(x, xlen, pos, buf + 2, len);
    pos = packetparser_end(x, xlen, pos);
    return 1;
}

int rsa256_parsesignature(unsigned char *buf, const unsigned char *x, long xlen) {
    return parsesig(buf, x, xlen, "rsa-sha2-256");
}

int rsa512_parsesignature(unsigned char *buf, const unsigned char *x, long xlen) {
    return parsesig(buf, x, xlen, "rsa-sha2-512");
}

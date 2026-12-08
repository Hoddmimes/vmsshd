/*
 * VMSSH: ecdsa-sha2-nistp384 for the sshcrypto key table (RFC 5656).
 *
 * Internal formats (fixed size, as the key table expects):
 *   public key: 97 bytes  04 || X || Y
 *   secret key: 48 bytes  d
 *   signature : 96 bytes  r || s (48 bytes each, big-endian)
 * NaCl-style wrappers: sm = signature || message.
 */
#include "crypto.h"
#include "packetparser.h"
#include "buf.h"
#include "byte.h"
#include "str.h"
#include "purge.h"
#include "sshcrypto.h"

static const char name[] = "ecdsa-sha2-nistp384";
static const char curve[] = "nistp384";

int p384_ssh_sign(unsigned char *sm, unsigned long *smlen, const unsigned char *m,
                  unsigned long mlen, const unsigned char *sk) {
    unsigned long i;
    for (i = mlen; i > 0; --i) sm[P384_BYTES + i - 1] = m[i - 1];
    if (p384_sign(sm, sm + P384_BYTES, mlen, sk) != 0) return -1;
    *smlen = mlen + P384_BYTES;
    return 0;
}

int p384_ssh_open(unsigned char *m, unsigned long *mlen, const unsigned char *sm,
                  unsigned long smlen, const unsigned char *pk) {
    unsigned long i;
    if (smlen < P384_BYTES) return -1;
    if (p384_verify(sm, sm + P384_BYTES, smlen - P384_BYTES, pk) != 0) return -1;
    *mlen = smlen - P384_BYTES;
    for (i = 0; i < *mlen; ++i) m[i] = sm[i + P384_BYTES];
    return 0;
}

/* length of a 48-byte big-endian value as an SSH mpint body */
static long mpintlen(const unsigned char *x) {
    long i = 0;
    while (i < 48 && x[i] == 0) ++i;
    if (i == 48) return 0;
    return (48 - i) + ((x[i] & 0x80) ? 1 : 0);
}

static void putmpint(struct buf *b, const unsigned char *x) {
    long i = 0;
    while (i < 48 && x[i] == 0) ++i;
    if (i == 48) {
        buf_putnum32(b, 0);
        return;
    }
    if (x[i] & 0x80) {
        buf_putnum32(b, 48 - i + 1);
        buf_putnum8(b, 0);
    } else
        buf_putnum32(b, 48 - i);
    buf_put(b, x + i, 48 - i);
}

void p384_putsignature(struct buf *b, const unsigned char *x) {
    long sl = 8 + mpintlen(x) + mpintlen(x + 48);
    buf_putnum32(b, 4 + str_len(name) + 4 + sl);
    buf_putstring(b, name);
    buf_putnum32(b, sl);
    putmpint(b, x);
    putmpint(b, x + 48);
}

void p384_putsignpk(struct buf *b, const unsigned char *x) {
    buf_putnum32(b, 4 + str_len(name) + 4 + str_len(curve) + 4 + P384_PUBLICKEYBYTES);
    buf_putstring(b, name);
    buf_putstring(b, curve);
    buf_putstringlen(b, x, P384_PUBLICKEYBYTES);
}

void p384_putsignpkbase64(struct buf *b, const unsigned char *x) {
    unsigned char blob[4 + 19 + 4 + 8 + 4 + P384_PUBLICKEYBYTES];
    long n = 0;
    blob[n++] = 0; blob[n++] = 0; blob[n++] = 0; blob[n++] = 19;
    byte_copy(blob + n, 19, name); n += 19;
    blob[n++] = 0; blob[n++] = 0; blob[n++] = 0; blob[n++] = 8;
    byte_copy(blob + n, 8, curve); n += 8;
    blob[n++] = 0; blob[n++] = 0; blob[n++] = 0; blob[n++] = P384_PUBLICKEYBYTES;
    byte_copy(blob + n, P384_PUBLICKEYBYTES, x); n += P384_PUBLICKEYBYTES;
    buf_putbase64(b, blob, n);
    purge(blob, sizeof blob);
}

int p384_parsesignpk(unsigned char *buf, const unsigned char *x, long xlen) {
    long pos = 0;
    crypto_uint32 len;
    pos = packetparser_uint32(x, xlen, pos, &len);
    pos = packetparser_skip(x, xlen, pos, len);
    if (!str_equaln((const char *) x + pos - len, len, name)) return 0;
    pos = packetparser_uint32(x, xlen, pos, &len);
    pos = packetparser_skip(x, xlen, pos, len);
    if (!str_equaln((const char *) x + pos - len, len, curve)) return 0;
    pos = packetparser_uint32(x, xlen, pos, &len);
    if (len != P384_PUBLICKEYBYTES) return 0;
    pos = packetparser_copy(x, xlen, pos, buf, len);
    pos = packetparser_end(x, xlen, pos);
    return buf[0] == 0x04;
}

/* SSH mpint body (non-negative, minimal) -> 48 bytes big-endian */
static int getmpint48(unsigned char *out, const unsigned char *x, crypto_uint32 len) {
    crypto_uint32 i;
    if (len > 0 && (x[0] & 0x80)) return 0;          /* negative */
    while (len > 0 && x[0] == 0) { ++x; --len; }     /* leading zeros */
    if (len > 48) return 0;
    for (i = 0; i < 48 - len; ++i) out[i] = 0;
    byte_copy(out + 48 - len, len, x);
    return 1;
}

int p384_parsesignature(unsigned char *buf, const unsigned char *x, long xlen) {
    long pos = 0, end;
    crypto_uint32 len, blen;
    pos = packetparser_uint32(x, xlen, pos, &len);
    pos = packetparser_skip(x, xlen, pos, len);
    if (!str_equaln((const char *) x + pos - len, len, name)) return 0;
    pos = packetparser_uint32(x, xlen, pos, &blen);   /* signature blob */
    end = pos + blen;
    if (end != xlen) return 0;
    pos = packetparser_uint32(x, xlen, pos, &len);    /* mpint r */
    pos = packetparser_skip(x, xlen, pos, len);
    if (!getmpint48(buf, x + pos - len, len)) return 0;
    pos = packetparser_uint32(x, xlen, pos, &len);    /* mpint s */
    pos = packetparser_skip(x, xlen, pos, len);
    if (!getmpint48(buf + 48, x + pos - len, len)) return 0;
    pos = packetparser_end(x, xlen, pos);
    return 1;
}

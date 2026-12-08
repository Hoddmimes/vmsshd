/*
 * VMSSH: OpenSSH public key text ("type base64 comment") and SHA-256
 * fingerprints for host keys (ssh-ed25519, ecdsa-sha2-nistp384).
 */
#include <string.h>
#include "crypto_hash_sha256.h"
#include "sshkeyfmt.h"

static const char b64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

unsigned long sshkeyfmt_base64(char *out, const unsigned char *in, unsigned long len, int pad) {
    unsigned long i, o = 0;
    unsigned int v;
    for (i = 0; i + 2 < len; i += 3) {
        v = ((unsigned int) in[i] << 16) | ((unsigned int) in[i + 1] << 8) | in[i + 2];
        out[o++] = b64[(v >> 18) & 63];
        out[o++] = b64[(v >> 12) & 63];
        out[o++] = b64[(v >> 6) & 63];
        out[o++] = b64[v & 63];
    }
    if (len - i == 1) {
        v = (unsigned int) in[i] << 16;
        out[o++] = b64[(v >> 18) & 63];
        out[o++] = b64[(v >> 12) & 63];
        if (pad) { out[o++] = '='; out[o++] = '='; }
    } else if (len - i == 2) {
        v = ((unsigned int) in[i] << 16) | ((unsigned int) in[i + 1] << 8);
        out[o++] = b64[(v >> 18) & 63];
        out[o++] = b64[(v >> 12) & 63];
        out[o++] = b64[(v >> 6) & 63];
        if (pad) out[o++] = '=';
    }
    out[o] = 0;
    return o;
}

static unsigned long putstr(unsigned char *b, const unsigned char *s, unsigned long n) {
    b[0] = (unsigned char) (n >> 24);
    b[1] = (unsigned char) (n >> 16);
    b[2] = (unsigned char) (n >> 8);
    b[3] = (unsigned char) n;
    memcpy(b + 4, s, n);
    return n + 4;
}

unsigned long sshkeyfmt_blob(unsigned char *blob, int type, const unsigned char *pk) {
    unsigned long n = 0;
    if (type == SSHKEYFMT_ED25519) {
        n += putstr(blob + n, (const unsigned char *) "ssh-ed25519", 11);
        n += putstr(blob + n, pk, 32);
    } else {
        n += putstr(blob + n, (const unsigned char *) "ecdsa-sha2-nistp384", 19);
        n += putstr(blob + n, (const unsigned char *) "nistp384", 8);
        n += putstr(blob + n, pk, 97);
    }
    return n;
}

void sshkeyfmt_line(char *out, int type, const unsigned char *pk, const char *comment) {
    unsigned char blob[200];
    unsigned long n = sshkeyfmt_blob(blob, type, pk);
    strcpy(out, type == SSHKEYFMT_ED25519 ? "ssh-ed25519 " : "ecdsa-sha2-nistp384 ");
    sshkeyfmt_base64(out + strlen(out), blob, n, 1);
    if (comment && *comment) {
        strcat(out, " ");
        strcat(out, comment);
    }
}

void sshkeyfmt_fingerprint(char *out, int type, const unsigned char *pk) {
    unsigned char blob[200], h[32];
    unsigned long n = sshkeyfmt_blob(blob, type, pk);
    crypto_hash_sha256(h, blob, n);
    strcpy(out, "SHA256:");
    sshkeyfmt_base64(out + 7, h, 32, 0);
}

/*
 * VMSSH: RSA signature verification, RSASSA-PKCS1-v1_5 with SHA-256 or
 * SHA-512 (ssh "rsa-sha2-256" / "rsa-sha2-512", RFC 8332).
 * Verification only: the server never holds an RSA private key.
 */

#include "bn.h"
#include "cleanup.h"
#include "crypto_hash_sha256.h"
#include "crypto_hash_sha512.h"
#include "rsa.h"

/* DER DigestInfo prefixes (RFC 8017, section 9.2, note 1) */
static const unsigned char di_sha256[19] = {
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
static const unsigned char di_sha512[19] = {
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40};

int rsa_verify(const unsigned char *sig, unsigned long siglen,
               const unsigned char *m, unsigned long mlen,
               const unsigned char *n, unsigned long nlen,
               const unsigned char *e, unsigned long elen, int hash) {

    static bn_mont c; /* large; not reentrant (single-threaded server) */
    crypto_uint32 mod[BN_MAXLIMBS], s[BN_MAXLIMBS], x[BN_MAXLIMBS];
    unsigned char em[BN_MAXLIMBS * 4], want[BN_MAXLIMBS * 4], h[64];
    const unsigned char *di;
    unsigned long k, hlen, i, tlen;
    int limbs, bits, ret = -1;
    unsigned char d;

    if (hash == RSA_SHA256) { di = di_sha256; hlen = 32; }
    else if (hash == RSA_SHA512) { di = di_sha512; hlen = 64; }
    else return -1;

    /* modulus: strip leading zeros (ssh mpint), odd, 1024..4096 bits */
    while (nlen > 0 && *n == 0) { ++n; --nlen; }
    if (nlen == 0 || nlen > BN_MAXLIMBS * 4) return -1;
    limbs = (int) ((nlen + 3) / 4);
    if (bn_from_bytes(mod, limbs, n, nlen) != 0) return -1;
    bits = bn_bits(mod, limbs);
    if (bits < RSA_MINBITS || bits > RSA_MAXBITS) return -1;
    if (!(mod[0] & 1)) return -1;
    k = (unsigned long) (bits + 7) / 8; /* modulus length in bytes */

    /* exponent: odd, > 1, at most 4 bytes after stripping zeros */
    while (elen > 0 && *e == 0) { ++e; --elen; }
    if (elen == 0 || elen > 4 || !(e[elen - 1] & 1)) return -1;
    if (elen == 1 && e[0] == 1) return -1;

    /* signature: at most k bytes (OpenSSH may send it without leading zeros), < n */
    if (siglen > k) return -1;
    if (bn_from_bytes(s, limbs, sig, siglen) != 0) return -1;
    if (bn_cmp(s, mod, limbs) >= 0) return -1;

    /* x = s^e mod n */
    if (bn_mont_init(&c, mod, limbs) != 0) return -1;
    bn_tomont(x, s, &c);
    bn_montpow(x, x, e, elen, &c);
    bn_frommont(x, x, &c);
    bn_to_bytes(em, k, x, limbs);

    /* expected EM = 00 01 FF..FF 00 || DigestInfo || H(m) */
    tlen = 19 + hlen;
    if (k < tlen + 11) return -1;
    if (hash == RSA_SHA256) crypto_hash_sha256(h, m, mlen);
    else crypto_hash_sha512(h, m, mlen);
    want[0] = 0x00;
    want[1] = 0x01;
    for (i = 2; i < k - tlen - 1; ++i) want[i] = 0xff;
    want[k - tlen - 1] = 0x00;
    for (i = 0; i < 19; ++i) want[k - tlen + i] = di[i];
    for (i = 0; i < hlen; ++i) want[k - hlen + i] = h[i];

    d = 0;
    for (i = 0; i < k; ++i) d |= em[i] ^ want[i];
    if (d == 0) ret = 0;

    cleanup(s);
    cleanup(x);
    cleanup(em);
    cleanup(want);
    cleanup(h);
    return ret;
}

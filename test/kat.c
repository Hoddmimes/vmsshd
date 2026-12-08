/*
 * Crypto known-answer test.  The output must be identical to
 * KAT_EXPECTED.TXT, which upstream TinySSH (64-bit) produces from the same
 * program (built with -DREF); RUN_TESTS.COM compares them.
 *
 *   kat            all known-answer tests
 *   kat sha384     SHA-384 outputs
 *   kat speed      timings
 */
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "crypto_hash_sha256.h"
#include "crypto_hash_sha512.h"
#include "crypto_stream_chacha20.h"
#include "crypto_onetimeauth_poly1305.h"
#include "crypto_scalarmult_curve25519.h"
#include "crypto_sign_ed25519.h"
#include "sc25519.h"

#ifdef REF
#include "randombytes.h"
typedef unsigned long long LEN;
#else
typedef unsigned long LEN;
#endif

/* deterministic generator, identical in both builds */
static unsigned int rs = 1;
static unsigned int rnd(void) {
    rs ^= rs << 13;
    rs ^= rs >> 17;
    rs ^= rs << 5;
    return rs & 0xffffffffU;
}
static void fill(unsigned char *x, unsigned long n) {
    unsigned long i;
    for (i = 0; i < n; ++i) x[i] = (unsigned char) (rnd() >> 7);
}

/* randombytes used by ed25519 signing: deterministic for the test */
static unsigned int rbs = 12345;
#ifdef REF
void randombytes(void *xv, long long n) {
    unsigned char *x = (unsigned char *) xv;
#else
void randombytes(unsigned char *x, unsigned long n) {
#endif
    while (n-- > 0) {
        rbs = rbs * 1103515245U + 12345U;
        *x++ = (unsigned char) (rbs >> 16);
    }
}
#ifdef REF
const char *randombytes_source(void) { return "test"; }
#endif

static void hex(const char *tag, int n, const unsigned char *x, unsigned long len) {
    unsigned long i;
    printf("%s %d ", tag, n);
    for (i = 0; i < len; ++i) printf("%02x", x[i]);
    printf("\n");
}

static unsigned char m[4096], c[4096 + 64], o[4096 + 64];

static void t_sha(void) {
    unsigned char h[64];
    int n;
    for (n = 0; n < 300; ++n) {
        fill(m, n);
        crypto_hash_sha256(h, m, (LEN) n);
        hex("sha256", n, h, 32);
        crypto_hash_sha512(h, m, (LEN) n);
        hex("sha512", n, h, 64);
    }
    fill(m, 4000);
    crypto_hash_sha256(h, m, (LEN) 4000);
    hex("sha256", 4000, h, 32);
    crypto_hash_sha512(h, m, (LEN) 4000);
    hex("sha512", 4000, h, 64);
}

static void t_chacha(void) {
    unsigned char k[32], nn[8];
    int n;
    for (n = 0; n < 200; n += 7) {
        fill(k, 32);
        fill(nn, 8);
        fill(m, n);
        crypto_stream_chacha20_xor(c, m, (LEN) n, nn, k);
        hex("chachax", n, c, n);
        crypto_stream_chacha20(c, (LEN) n, nn, k);
        hex("chacha", n, c, n);
    }
    fill(k, 32);
    fill(nn, 8);
    crypto_stream_chacha20(c, (LEN) 4096, nn, k);
    hex("chacha", 4096, c + 4000, 96);
}

static void t_poly(void) {
    unsigned char k[32], a[16];
    int n, i;
    for (n = 0; n < 300; ++n) {
        fill(k, 32);
        fill(m, n);
        crypto_onetimeauth_poly1305(a, m, (LEN) n, k);
        hex("poly", n, a, 16);
        printf("polyv %d %d\n", n, crypto_onetimeauth_poly1305_verify(a, m, (LEN) n, k));
        a[n % 16] ^= 1;
        printf("polyv %d %d\n", n, crypto_onetimeauth_poly1305_verify(a, m, (LEN) n, k));
    }
    /* edge: all-ones message and key (exercises h near p) */
    for (n = 0; n < 4; ++n) {
        for (i = 0; i < 32; ++i) k[i] = 0xff;
        for (i = 0; i < 256; ++i) m[i] = 0xff;
        crypto_onetimeauth_poly1305(a, m, (LEN) (64 * n + 17), k);
        hex("polyedge", n, a, 16);
    }
}

static void t_x25519(void) {
    unsigned char s[32], p[32], q[32];
    int n, i;
    for (n = 0; n < 60; ++n) {
        fill(s, 32);
        fill(p, 32);
        crypto_scalarmult_curve25519(q, s, p);
        hex("x25519", n, q, 32);
        crypto_scalarmult_curve25519_base(q, s);
        hex("x25519b", n, q, 32);
    }
    /* edge u-coordinates: 0, 1, p-1, p, p+1, 2^255-1, 2^256-1 */
    for (n = 0; n < 7; ++n) {
        for (i = 0; i < 32; ++i) p[i] = 0;
        switch (n) {
        case 1: p[0] = 1; break;
        case 2: for (i = 0; i < 32; ++i) p[i] = 0xff; p[0] = 0xec; p[31] = 0x7f; break;
        case 3: for (i = 0; i < 32; ++i) p[i] = 0xff; p[0] = 0xed; p[31] = 0x7f; break;
        case 4: for (i = 0; i < 32; ++i) p[i] = 0xff; p[0] = 0xee; p[31] = 0x7f; break;
        case 5: for (i = 0; i < 32; ++i) p[i] = 0xff; p[31] = 0x7f; break;
        case 6: for (i = 0; i < 32; ++i) p[i] = 0xff; break;
        }
        fill(s, 32);
        crypto_scalarmult_curve25519(q, s, p);
        hex("x25519e", n, q, 32);
    }
    /* RFC 7748 iterated test, 100 rounds */
    {
        unsigned char k[32], u[32], r[32];
        for (i = 0; i < 32; ++i) k[i] = u[i] = 0;
        k[0] = u[0] = 9;
        for (n = 0; n < 100; ++n) {
            crypto_scalarmult_curve25519(r, k, u);
            memcpy(u, k, 32);
            memcpy(k, r, 32);
        }
        hex("x25519it", 100, k, 32);
    }
}

static void t_sc(void) {
    unsigned char a[64], b[32], cc[32], s[32];
    int n, i;
    for (n = 0; n < 100; ++n) {
        fill(a, 64);
        sc25519_reduce(a);
        hex("screduce", n, a, 32);
        fill(a, 32);
        fill(b, 32);
        fill(cc, 32);
        sc25519_muladd(s, a, b, cc);
        hex("scmuladd", n, s, 32);
    }
    for (i = 0; i < 64; ++i) a[i] = 0xff;
    sc25519_reduce(a);
    hex("screduce", 999, a, 32);
    for (i = 0; i < 32; ++i) a[i] = b[i] = cc[i] = 0xff;
    sc25519_muladd(s, a, b, cc);
    hex("scmuladd", 999, s, 32);
}

static void t_ed25519(void) {
    unsigned char pk[32], sk[64];
    LEN smlen, mlen;
    int n, r;
    for (n = 0; n < 24; ++n) {
        crypto_sign_ed25519_keypair(pk, sk);
        hex("edpk", n, pk, 32);
        fill(m, n * 13);
        crypto_sign_ed25519(c, &smlen, m, (LEN) (n * 13), sk);
        hex("edsig", n, c, (unsigned long) smlen);
        r = crypto_sign_ed25519_open(o, &mlen, c, smlen, pk);
        printf("edopen %d %d %lu\n", n, r, (unsigned long) mlen);
        c[n % (int) smlen] ^= 0x10;
        r = crypto_sign_ed25519_open(o, &mlen, c, smlen, pk);
        printf("edbad %d %d\n", n, r);
    }
}

#ifndef REF
static double secs(clock_t a, clock_t b) { return (double) (b - a) / CLOCKS_PER_SEC; }

#define REP(n, what, stmt) do { int r_; clock_t a_ = clock(); \
    for (r_ = 0; r_ < (n); ++r_) { stmt; } \
    printf("%-16s %7.3f s\n", what, secs(a_, clock()) / (n)); } while (0)

static void t_speed(void) {
    static unsigned char big[65536];
    unsigned char k[32], nn[8], h[64], pk[32], sk[64], q[32];
    LEN smlen, mlen;
    fill(k, 32); fill(nn, 8); fill(big, sizeof big);
    printf("(seconds per operation)\n");
    REP(5, "sha256 64KB", crypto_hash_sha256(h, big, sizeof big));
    REP(5, "sha512 64KB", crypto_hash_sha512(h, big, sizeof big));
    REP(5, "chacha20 64KB", crypto_stream_chacha20_xor(big, big, sizeof big, nn, k));
    REP(5, "poly1305 64KB", crypto_onetimeauth_poly1305(h, big, sizeof big, k));
    REP(10, "x25519", crypto_scalarmult_curve25519_base(q, k));
    REP(10, "ed25519 keypair", crypto_sign_ed25519_keypair(pk, sk));
    REP(10, "ed25519 sign", crypto_sign_ed25519(c, &smlen, m, (LEN) 100, sk));
    REP(10, "ed25519 verify", crypto_sign_ed25519_open(o, &mlen, c, smlen, pk));
}
#endif

int main(int argc, char **argv) {
#ifndef REF
    if (argc > 1 && !strcmp(argv[1], "speed")) { t_speed(); return 0; }
    if (argc > 1 && !strcmp(argv[1], "sha384")) {
        /* message i of length n: byte j = (j * 31 + n) & 255 */
        unsigned char h[48];
        static const int lens[] = {0, 1, 3, 55, 56, 63, 64, 111, 112, 113,
                                   127, 128, 129, 239, 240, 255, 256, 1000, 4000};
        int k, j;
        for (k = 0; k < (int) (sizeof lens / sizeof lens[0]); ++k) {
            for (j = 0; j < lens[k]; ++j) m[j] = (unsigned char) ((j * 31 + lens[k]) & 255);
            crypto_hash_sha384(h, m, (LEN) lens[k]);
            hex("sha384", lens[k], h, 48);
        }
        return 0;
    }
#endif
    (void) argc; (void) argv;
    t_sha();
    t_chacha();
    t_poly();
    t_sc();
    t_x25519();
    t_ed25519();
    printf("end\n");
    return 0;
}

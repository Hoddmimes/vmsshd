/*
 * Public-key test (RSA, P-384).  Reads the test vectors in PKVEC.TXT:
 *   pk VECTORFILE        prints a summary and any failures
 *   pk speed             timings
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "rsa.h"
#include "p384.h"

/* deterministic randombytes for the test (p384_keypair) */
static unsigned int rbs = 777;
void randombytes(unsigned char *x, unsigned long n) {
    while (n-- > 0) {
        rbs = rbs * 1103515245U + 12345U;
        *x++ = (unsigned char) (rbs >> 16);
    }
}

#define MAXB 4096

static int unhex(unsigned char *out, const char *s, unsigned long *len) {
    unsigned long n = 0;
    int hi, lo;
    if (!strcmp(s, "-")) { *len = 0; return 0; }
    while (s[0] && s[1]) {
        if (n >= MAXB) return -1;
        hi = s[0] <= '9' ? s[0] - '0' : (s[0] | 32) - 'a' + 10;
        lo = s[1] <= '9' ? s[1] - '0' : (s[1] | 32) - 'a' + 10;
        out[n++] = (unsigned char) (hi * 16 + lo);
        s += 2;
    }
    *len = n;
    return 0;
}

static char line[20000];
static unsigned char a[MAXB], b[MAXB], c[MAXB], d[MAXB], o[MAXB];

static double secs(clock_t x, clock_t y) { return (double) (y - x) / CLOCKS_PER_SEC; }

#define REP(n, what, stmt) do { int r_; clock_t a_ = clock(); \
    for (r_ = 0; r_ < (n); ++r_) { stmt; } \
    printf("%-16s %7.3f s\n", what, secs(a_, clock()) / (n)); } while (0)

static void speed(void) {
    unsigned char pk[97], sk[48], sig[96], msg[100];
    memset(msg, 'a', sizeof msg);
    printf("(seconds per operation)\n");
    REP(3, "p384 keypair", p384_keypair(pk, sk));
    REP(3, "p384 sign", p384_sign(sig, msg, sizeof msg, sk));
    REP(3, "p384 verify", p384_verify(sig, msg, sizeof msg, pk));
}

int main(int argc, char **argv) {
    FILE *f;
    char *tok[8];
    int nt, lineno = 0, pass = 0, fail = 0, r;
    unsigned long la, lb, lc, ld;
    int cnt_rsa = 0, cnt_pub = 0, cnt_v = 0, cnt_s = 0;
    clock_t t0 = clock(), tv;
    /* RSA verify time by modulus size (bytes / 128 -> 1024-bit buckets) */
    double rsa_t[6];
    int rsa_n[6], bk;
    for (bk = 0; bk < 6; ++bk) { rsa_t[bk] = 0; rsa_n[bk] = 0; }

    if (argc < 2) { fprintf(stderr, "usage: pk VECTORS | pk speed\n"); return 1; }
    if (!strcmp(argv[1], "speed")) { speed(); return 0; }
    f = fopen(argv[1], "r");
    if (!f) { perror(argv[1]); return 1; }

    while (fgets(line, sizeof line, f)) {
        char *p = line;
        ++lineno;
        for (nt = 0; nt < 8; ++nt) {
            while (*p == ' ' || *p == '\n' || *p == '\r') ++p;
            if (!*p) break;
            tok[nt] = p;
            while (*p && *p != ' ' && *p != '\n' && *p != '\r') ++p;
            if (*p) *p++ = 0;
        }
        if (nt == 0) continue;

        if (!strcmp(tok[0], "rsa") && nt == 7) {
            unhex(a, tok[2], &la); unhex(b, tok[3], &lb);
            unhex(c, tok[4], &lc); unhex(d, tok[5], &ld);
            tv = clock();
            {   /* repeat for timing if asked (pk VECTORS n) */
                int k, reps = argc > 2 ? atoi(argv[2]) : 1;
                for (k = 1; k < reps; ++k) rsa_verify(d, ld, c, lc, a, la, b, lb, atoi(tok[1]));
            }
            r = rsa_verify(d, ld, c, lc, a, la, b, lb, atoi(tok[1]));
            bk = (int) (la / 128);
            if (atoi(tok[6]) == 1 && bk < 6) {
                rsa_t[bk] += secs(tv, clock()) / (argc > 2 && atoi(argv[2]) > 1 ? atoi(argv[2]) : 1);
                ++rsa_n[bk];
            }
            r = (r == 0) == (atoi(tok[6]) == 1);
            ++cnt_rsa;
        } else if (!strcmp(tok[0], "p384pub") && nt == 3) {
            unhex(a, tok[1], &la); unhex(b, tok[2], &lb);
            r = p384_pubkey(o, a) == 0 && lb == 97 && !memcmp(o, b, 97);
            ++cnt_pub;
        } else if (!strcmp(tok[0], "p384v") && nt == 5) {
            unhex(a, tok[1], &la); unhex(b, tok[2], &lb); unhex(c, tok[3], &lc);
            r = p384_verify(c, b, lb, a);
            r = (r == 0) == (atoi(tok[4]) == 1);
            ++cnt_v;
        } else if (!strcmp(tok[0], "p384s") && nt == 4) {
            unhex(a, tok[1], &la); unhex(b, tok[2], &lb); unhex(c, tok[3], &lc);
            r = p384_sign(o, b, lb, a) == 0 && lc == 96 && !memcmp(o, c, 96);
            ++cnt_s;
        } else {
            printf("line %d: bad vector\n", lineno);
            r = 0;
        }
        if (r) ++pass;
        else {
            ++fail;
            printf("FAIL line %d (%s)\n", lineno, tok[0]);
        }
    }
    fclose(f);
    printf("rsa %d, p384pub %d, p384verify %d, p384sign %d\n", cnt_rsa, cnt_pub, cnt_v, cnt_s);
    for (bk = 0; bk < 6; ++bk)
        if (rsa_n[bk])
            printf("rsa verify ~%d bits: %.2f s avg (%d valid sigs)\n", bk * 1024,
                   rsa_t[bk] / rsa_n[bk], rsa_n[bk]);
    printf("%d passed, %d failed (%.1f s)\n", pass, fail, secs(t0, clock()));
    return fail ? 1 : 0;
}

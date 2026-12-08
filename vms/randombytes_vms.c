/*
 * VMSSH: randombytes() for OpenVMS VAX (no /dev/urandom).
 *
 * At the first call:
 *   1. lock and read the seed file RANDOMSEED (64 bytes, as 128 hex chars),
 *   2. gather fresh data: $GETTIM, process and system counters, disk
 *      operation counts, PID, and timing jitter (work done between clock
 *      ticks),
 *   3. pool = SHA-512("VMSSH pool" || seed || fresh),
 *   4. write SHA-512("VMSSH seed" || pool) back to the seed file and unlock
 *      it before any output is used, so no two runs share a seed,
 *   5. ChaCha20 key = first 32 bytes of SHA-512("VMSSH key" || pool).
 * Each call produces ChaCha20 output and then rekeys from that output
 * (fast key erasure).  randombytes_mix() adds more data (e.g. the peer
 * address, the client's KEXINIT) into the key.
 *
 * The seed file must be initialised from a good source at install time
 * (see vms/install notes); randombytes_status() reports whether it was used.
 */
#include <stdio.h>
#include <string.h>
#include <descrip.h>
#include <ssdef.h>
#include <jpidef.h>
#include <syidef.h>
#include <dvidef.h>
#include <starlet.h>
#include <lib$routines.h>

#include "crypto_hash_sha512.h"
#include "crypto_stream_chacha20.h"
#include "cleanup.h"
#include "randombytes.h"
#include "randombytes_vms.h"

#ifndef RANDOMSEED
#define RANDOMSEED "SYS$SYSDEVICE:[VMSSH]RANDOM.SEED"
#endif

static unsigned char key[32];
static unsigned char nonce[8];
static int inited = 0;
static int seedstatus = RANDOMBYTES_NOSEED;
int randombytes_seedtries = 0; /* lock retries at init (diagnostics) */

/* pool input buffer */
static unsigned char in[4096];
static unsigned long inlen;

static void add(const void *x, unsigned long n) {
    const unsigned char *p = (const unsigned char *) x;
    while (n-- > 0 && inlen < sizeof in) in[inlen++] = *p++;
}

typedef struct { unsigned short len, code; void *buf; void *ret; } item;

static void add_jpi(void) {
    unsigned int v[10];
    item it[11];
    int i;
    static const unsigned short codes[10] = {
        JPI$_PID, JPI$_CPUTIM, JPI$_BUFIO, JPI$_DIRIO, JPI$_PAGEFLTS,
        JPI$_PPGCNT, JPI$_GPGCNT, JPI$_WSSIZE, JPI$_OWNER, JPI$_MASTER_PID};
    for (i = 0; i < 10; ++i) {
        v[i] = 0;
        it[i].len = 4; it[i].code = codes[i]; it[i].buf = &v[i]; it[i].ret = 0;
    }
    memset(&it[10], 0, sizeof it[10]);
    sys$getjpiw(0, 0, 0, (void *) it, 0, 0, 0);
    add(v, sizeof v);
}

static void add_syi(void) {
    unsigned int v[6], boot[2];
    item it[8];
    int i;
    static const unsigned short codes[5] = {
        SYI$_FREE_GBLPAGES, SYI$_FREE_GBLSECTS, SYI$_CONTIG_GBLPAGES,
        SYI$_PAGEFILE_FREE, SYI$_SWAPFILE_FREE};
    for (i = 0; i < 5; ++i) {
        v[i] = 0;
        it[i].len = 4; it[i].code = codes[i]; it[i].buf = &v[i]; it[i].ret = 0;
    }
    it[5].len = 8; it[5].code = SYI$_BOOTTIME; it[5].buf = boot; it[5].ret = 0;
    memset(&it[6], 0, sizeof it[6]);
    sys$getsyiw(0, 0, 0, (void *) it, 0, 0, 0);
    add(v, sizeof v);
    add(boot, sizeof boot);
}

static void add_dvi(const char *name) {
    struct dsc$descriptor_s d;
    unsigned int ops = 0, errs = 0, free = 0;
    item it[4];
    d.dsc$b_dtype = DSC$K_DTYPE_T; d.dsc$b_class = DSC$K_CLASS_S;
    d.dsc$a_pointer = (char *) name; d.dsc$w_length = strlen(name);
    it[0].len = 4; it[0].code = DVI$_OPCNT; it[0].buf = &ops; it[0].ret = 0;
    it[1].len = 4; it[1].code = DVI$_ERRCNT; it[1].buf = &errs; it[1].ret = 0;
    it[2].len = 4; it[2].code = DVI$_FREEBLOCKS; it[2].buf = &free; it[2].ret = 0;
    memset(&it[3], 0, sizeof it[3]);
    sys$getdviw(0, 0, &d, (void *) it, 0, 0, 0, 0);
    add(&ops, 4); add(&errs, 4); add(&free, 4);
}

/* count hash rounds between system clock ticks; the counts jitter */
static void add_jitter(int samples) {
    unsigned int t0[2], t1[2], count;
    unsigned char h[64];
    int s;
    memset(h, 0, sizeof h);
    for (s = 0; s < samples; ++s) {
        sys$gettim((void *) t0);
        count = 0;
        do {
            crypto_hash_sha512(h, h, 16);
            ++count;
            sys$gettim((void *) t1);
        } while (t1[0] == t0[0] && t1[1] == t0[1] && count < 100000);
        add(&count, sizeof count);
        add(t1, sizeof t1);
    }
    add(h, sizeof h);
    cleanup(h);
}

static int unhex(unsigned char *out, const char *s, int n) {
    int i, hi, lo;
    for (i = 0; i < n; ++i) {
        hi = s[2 * i]; lo = s[2 * i + 1];
        if (!hi || !lo) return -1;
        hi = hi <= '9' ? hi - '0' : (hi | 32) - 'a' + 10;
        lo = lo <= '9' ? lo - '0' : (lo | 32) - 'a' + 10;
        if (hi < 0 || hi > 15 || lo < 0 || lo > 15) return -1;
        out[i] = (unsigned char) (hi * 16 + lo);
    }
    return 0;
}

/*
 * Lock and read the seed file; returns the open file (still locked) or 0.
 * DEC C opens files for update without sharing, so a second process gets
 * a lock error until we close: retry for up to about 5 seconds.
 */
static FILE *seed_open(unsigned char *seed) {
    char line[200];
    FILE *f = 0;
    float wait = 0.1f;
    int tries;

    for (tries = 0; tries < 50; ++tries) {
        f = fopen(RANDOMSEED, "r+", "shr=nil");
        if (f) break;
        ++randombytes_seedtries;
        lib$wait(&wait);
    }
    if (!f) return 0;
    if (!fgets(line, sizeof line, f) || unhex(seed, line, 64) != 0) {
        fclose(f);
        seedstatus = RANDOMBYTES_BADSEED;
        return 0;
    }
    return f;
}

static void seed_write(FILE *f, const unsigned char *seed) {
    char line[200];
    int i;
    for (i = 0; i < 64; ++i) sprintf(line + 2 * i, "%02x", seed[i]);
    line[128] = '\n';
    line[129] = 0;
    rewind(f);
    if (fputs(line, f) >= 0 && fflush(f) == 0) seedstatus = RANDOMBYTES_SEEDED;
    else seedstatus = RANDOMBYTES_BADSEED;
    fclose(f);
}

static void init(void) {
    unsigned char seed[64], pool[64], h[64];
    unsigned int t[2];
    FILE *f;

    inlen = 0;
    add("VMSSH pool", 10);
    sys$gettim((void *) t);
    add(t, sizeof t);

    memset(seed, 0, sizeof seed);
    f = seed_open(seed);
    add(seed, sizeof seed);

    add_jpi();
    add_syi();
    add_dvi("SYS$SYSDEVICE");
    add_jitter(16);
    sys$gettim((void *) t);
    add(t, sizeof t);
    crypto_hash_sha512(pool, in, inlen);

    /* new seed first, before any output is used */
    if (f) {
        inlen = 0;
        add("VMSSH seed", 10);
        add(pool, sizeof pool);
        crypto_hash_sha512(h, in, inlen);
        seed_write(f, h);
    }

    inlen = 0;
    add("VMSSH key", 9);
    add(pool, sizeof pool);
    crypto_hash_sha512(h, in, inlen);
    memcpy(key, h, 32);
    memset(nonce, 0, sizeof nonce);

    cleanup(seed);
    cleanup(pool);
    cleanup(h);
    cleanup(in);
    inited = 1;
}

void randombytes(unsigned char *x, unsigned long xlen) {
    unsigned char next[32];
    if (!inited) init();
    /* output, then derive the next key from a separate stream block */
    crypto_stream_chacha20(x, xlen, nonce, key);
    nonce[0] = 1;
    crypto_stream_chacha20(next, 32, nonce, key);
    nonce[0] = 0;
    memcpy(key, next, 32);
    cleanup(next);
}

void randombytes_mix(const unsigned char *x, unsigned long xlen) {
    unsigned char h[64];
    if (!inited) init();
    inlen = 0;
    add("VMSSH mix", 9);
    add(key, sizeof key);
    add(x, xlen);
    crypto_hash_sha512(h, in, inlen);
    memcpy(key, h, 32);
    cleanup(h);
    cleanup(in);
}

int randombytes_status(void) {
    if (!inited) init();
    return seedstatus;
}

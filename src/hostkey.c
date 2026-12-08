/*
 * VMSSH: host keys, in-process (replaces TinySSH's forked subprocess_sign
 * and binary key files).
 *
 * Key files are written by VMSSHD_MAKEKEY: one line of hex.  keydir is
 * prepended verbatim, so it must end in '/' (Unix) or ']' (VMS).
 */
#include <stdio.h>
#include <string.h>
#include "log.h"
#include "purge.h"
#include "bug.h"
#include "sshcrypto.h"
#include "subprocess.h"
#include "hostkey.h"

int hostkey_load(const char *keydir, const char *name, unsigned char *x, long n) {
    char path[300], line[300];
    FILE *f;
    long i;
    int hi, lo, ok = 0;

    if (strlen(keydir) + strlen(name) >= sizeof path) return -1;
    strcpy(path, keydir);
    strcat(path, name);
    f = fopen(path, "r");
    if (!f) return -1;
    if (fgets(line, sizeof line, f) && (long) strlen(line) >= 2 * n) {
        ok = 1;
        for (i = 0; i < n; ++i) {
            hi = line[2 * i];
            lo = line[2 * i + 1];
            hi = (hi >= '0' && hi <= '9') ? hi - '0' : (hi | 32) - 'a' + 10;
            lo = (lo >= '0' && lo <= '9') ? lo - '0' : (lo | 32) - 'a' + 10;
            if (hi < 0 || hi > 15 || lo < 0 || lo > 15) { ok = 0; break; }
            x[i] = (unsigned char) (hi * 16 + lo);
        }
    }
    fclose(f);
    purge(line, sizeof line);
    return ok ? 0 : -1;
}

/*
 * The 'subprocess_sign' interface of TinySSH, done in-process: sign the
 * exchange hash x (xlen) with the selected host key; y gets ylen
 * signature bytes.
 */
int subprocess_sign(unsigned char *y, long ylen, const char *keydir,
                    unsigned char *x, long xlen) {
    unsigned char sk[sshcrypto_sign_SECRETKEYMAX];
    unsigned char sm[sshcrypto_sign_MAX + sshcrypto_hash_MAX];
    unsigned long smlen;
    int r = -1;

    if (ylen != sshcrypto_sign_bytes) bug_inval();
    if (xlen != sshcrypto_hash_bytes) bug_inval();
    if (!y || !keydir || !x || !sshcrypto_sign) bug_inval();

    if (hostkey_load(keydir, sshcrypto_sign_secretkeyfilename, sk,
                     sshcrypto_sign_secretkeybytes) != 0) {
        log_w3("sign: unable to load secret key ", keydir,
               sshcrypto_sign_secretkeyfilename);
        goto done;
    }
    if (sshcrypto_sign(sm, &smlen, x, (unsigned long) xlen, sk) != 0) {
        log_w3("sign: unable to sign with ", keydir, sshcrypto_sign_secretkeyfilename);
        goto done;
    }
    memcpy(y, sm, (size_t) ylen);
    r = 0;
done:
    purge(sk, sizeof sk);
    purge(sm, sizeof sm);
    return r;
}

/* load the public keys of all enabled host key types; disable missing ones */
int hostkey_loadpublic(const char *keydir) {
    long i;
    int n = 0;
    for (i = 0; sshcrypto_keys[i].name; ++i) {
        if (!sshcrypto_keys[i].sign || !sshcrypto_keys[i].sign_publickeyfilename) {
            sshcrypto_keys[i].sign_flagserver = 0;
            continue;
        }
        if (!sshcrypto_keys[i].sign_flagserver) continue;
        if (hostkey_load(keydir, sshcrypto_keys[i].sign_publickeyfilename,
                         sshcrypto_keys[i].sign_publickey,
                         sshcrypto_keys[i].sign_publickeybytes) != 0) {
            sshcrypto_keys[i].sign_flagserver = 0;
            log_d3("hostkey: not available: ", keydir,
                   sshcrypto_keys[i].sign_publickeyfilename);
            continue;
        }
        ++n;
    }
    return n;
}

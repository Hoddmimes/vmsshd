/*
 * VMSSHD_MAKEKEY - create the server's host keys.
 *
 *   ED25519.PK / ED25519.SK     ssh-ed25519           (32 / 64 bytes)
 *   NISTP384.PK / NISTP384.SK   ecdsa-sha2-nistp384   (97 / 48 bytes)
 *
 * Keys are stored as one line of hex.  Existing keys are never
 * overwritten.  Secret key files are made readable by the owner only
 * (on VMS: SYSTEM).  Prints the OpenSSH public key lines and SHA-256
 * fingerprints.
 *
 * VMS:  VMSSHD_MAKEKEY [-p] [keydir]   (default SYS$SYSDEVICE:[VMSSH.KEYS])
 * host: makekey [-p] DIR/   (for testing; uses a stub randombytes)
 *   -p  only print the existing public keys and fingerprints
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#ifdef __VMS
#include <stat.h>
#else
#include <sys/stat.h>
#endif

#include "crypto_sign_ed25519.h"
#include "p384.h"
#include "sshkeyfmt.h"
#include "cleanup.h"

#ifdef __VMS
#define DEFAULTDIR "SYS$SYSDEVICE:[VMSSH.KEYS]"
#else
#define DEFAULTDIR "./"
#endif

static char dir[200];

static void path(char *out, const char *name) {
    strcpy(out, dir);
    strcat(out, name);
}

static int exists(const char *name) {
    char p[300];
    FILE *f;
    path(p, name);
    f = fopen(p, "r");
    if (f) fclose(f);
    return f != 0;
}

static int writehex(const char *name, const unsigned char *x, int n, int secret) {
    char p[300];
    FILE *f;
    int i;
    path(p, name);
    f = fopen(p, "w");
    if (!f) {
        fprintf(stderr, "makekey: cannot create %s\n", p);
        return -1;
    }
    /* owner read/write only (checked after the run on VMS with DIR/PROTECTION) */
    if (secret) chmod(p, 0600);
    for (i = 0; i < n; ++i) fprintf(f, "%02x", x[i]);
    fprintf(f, "\n");
    if (fclose(f) != 0) return -1;
    if (secret) chmod(p, 0600);
    return 0;
}

static int readhex(const char *name, unsigned char *x, int n) {
    char p[300], line[400];
    FILE *f;
    int i, hi, lo;
    path(p, name);
    f = fopen(p, "r");
    if (!f) return -1;
    if (!fgets(line, sizeof line, f)) { fclose(f); return -1; }
    fclose(f);
    for (i = 0; i < n; ++i) {
        hi = line[2 * i]; lo = line[2 * i + 1];
        if (!hi || !lo) return -1;
        hi = hi <= '9' ? hi - '0' : (hi | 32) - 'a' + 10;
        lo = lo <= '9' ? lo - '0' : (lo | 32) - 'a' + 10;
        x[i] = (unsigned char) (hi * 16 + lo);
    }
    return 0;
}

static void show(int type, const unsigned char *pk) {
    char line[400], fp[80];
    sshkeyfmt_line(line, type, pk, "vmssh-host");
    sshkeyfmt_fingerprint(fp, type, pk);
    printf("%s\n  %s\n", line, fp);
}

int main(int argc, char **argv) {
    unsigned char edpk[32], edsk[64], ecpk[97], ecsk[48];

    int printonly = 0;

    if (argc > 1 && !strcmp(argv[1], "-p")) {
        printonly = 1;
        --argc;
        ++argv;
    }
    strcpy(dir, argc > 1 ? argv[1] : DEFAULTDIR);

    if (printonly) {
        int ok = 0;
        if (readhex("ED25519.PK", edpk, 32) == 0) { show(SSHKEYFMT_ED25519, edpk); ++ok; }
        if (readhex("NISTP384.PK", ecpk, 97) == 0) { show(SSHKEYFMT_NISTP384, ecpk); ++ok; }
        if (!ok) fprintf(stderr, "makekey: no public keys in %s\n", dir);
        return ok ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    if (exists("ED25519.SK") || exists("ED25519.PK") ||
        exists("NISTP384.SK") || exists("NISTP384.PK")) {
        fprintf(stderr, "makekey: host keys already exist in %s, not overwriting\n", dir);
        return EXIT_FAILURE;
    }

    printf("makekey: generating ssh-ed25519 host key\n");
    crypto_sign_ed25519_keypair(edpk, edsk);
    if (writehex("ED25519.SK", edsk, 64, 1) || writehex("ED25519.PK", edpk, 32, 0)) return EXIT_FAILURE;

    printf("makekey: generating ecdsa-sha2-nistp384 host key (a few seconds on a VAX)\n");
    p384_keypair(ecpk, ecsk);
    if (writehex("NISTP384.SK", ecsk, 48, 1) || writehex("NISTP384.PK", ecpk, 97, 0)) return EXIT_FAILURE;

    cleanup(edsk);
    cleanup(ecsk);

    printf("makekey: host keys written to %s\n", dir);
    show(SSHKEYFMT_ED25519, edpk);
    show(SSHKEYFMT_NISTP384, ecpk);
    return EXIT_SUCCESS;
}

/*
 * VMSSH: account checks and authorized_keys lookup (see auth_vms.h).
 */
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <stat.h>
#include <descrip.h>
#include <ssdef.h>
#include <uaidef.h>
#include <libdef.h>
#include <rmsdef.h>
#include <starlet.h>
#include <lib$routines.h>
#include "auth_vms.h"

#define MAXSYSGROUP 8

typedef struct { unsigned short len, code; void *buf; void *ret; } item;

const char *vmsauth_strerror(int e) {
    switch (e) {
    case VMSAUTH_OK: return "ok";
    case VMSAUTH_NOUSER: return "no such account";
    case VMSAUTH_DISABLED: return "account disabled (DISUSER)";
    case VMSAUTH_EXPIRED: return "account expired";
    case VMSAUTH_PWDEXPIRED: return "password expired: public-key login refused";
    default: return "account lookup failed";
    }
}

static int isnull(const unsigned int q[2]) { return q[0] == 0 && q[1] == 0; }

/* 1 if absolute time t is in the past */
static int past(unsigned int t[2]) {
    unsigned int now[2], diff[2];
    sys$gettim((void *) now);
    /* now - t: LIB$_NEGTIM when t is later than now */
    return lib$sub_times((void *) now, (void *) t, (void *) diff) != LIB$_NEGTIM;
}

int vmsauth_account(const char *user, const char *keyname, struct vmsauth_account *a) {
    struct dsc$descriptor_s u;
    unsigned int flags = 0, uic = 0;
    unsigned int expir[2], pwdate[2], pwlife[2], pwexp[2];
    unsigned char defdev[32], defdir[64];
    unsigned int pwd2[2];
    item it[12];
    int i, st, n;
    char *b;

    memset(a, 0, sizeof *a);
    for (i = 0; user[i] && i < 12; ++i) {
        if (!isalnum((unsigned char) user[i]) && user[i] != '_' && user[i] != '$')
            return VMSAUTH_NOUSER;
        a->username[i] = (char) toupper((unsigned char) user[i]);
    }
    if (i == 0 || user[i]) return VMSAUTH_NOUSER;
    a->username[i] = 0;

    u.dsc$b_dtype = DSC$K_DTYPE_T; u.dsc$b_class = DSC$K_CLASS_S;
    u.dsc$a_pointer = a->username; u.dsc$w_length = (unsigned short) i;
    memset(defdev, 0, sizeof defdev);
    memset(defdir, 0, sizeof defdir);
    it[0].len = 4;  it[0].code = UAI$_FLAGS;      it[0].buf = &flags;  it[0].ret = 0;
    it[1].len = 4;  it[1].code = UAI$_UIC;        it[1].buf = &uic;    it[1].ret = 0;
    it[2].len = 8;  it[2].code = UAI$_EXPIRATION; it[2].buf = expir;   it[2].ret = 0;
    it[3].len = 8;  it[3].code = UAI$_PWD_DATE;   it[3].buf = pwdate;  it[3].ret = 0;
    it[4].len = 8;  it[4].code = UAI$_PWD_LIFETIME; it[4].buf = pwlife; it[4].ret = 0;
    it[5].len = 32; it[5].code = UAI$_DEFDEV;     it[5].buf = defdev;  it[5].ret = 0;
    it[6].len = 64; it[6].code = UAI$_DEFDIR;     it[6].buf = defdir;  it[6].ret = 0;
    it[7].len = 1;  it[7].code = UAI$_ENCRYPT;    it[7].buf = &a->encrypt; it[7].ret = 0;
    it[8].len = 2;  it[8].code = UAI$_SALT;       it[8].buf = &a->salt; it[8].ret = 0;
    it[9].len = 8;  it[9].code = UAI$_PWD;        it[9].buf = a->pwd;  it[9].ret = 0;
    it[10].len = 8; it[10].code = UAI$_PWD2;      it[10].buf = pwd2;   it[10].ret = 0;
    memset(&it[11], 0, sizeof it[11]);
    pwd2[0] = pwd2[1] = 0;
    st = sys$getuai(0, 0, &u, (void *) it, 0, 0, 0);
    if (st == RMS$_RNF) return VMSAUTH_NOUSER;
    if (!(st & 1)) return VMSAUTH_ERROR;
    a->uic = uic;
    a->haspwd2 = !isnull(pwd2);

    /*
     * DEFDEV and DEFDIR are counted strings.  Key file: DEV:[DIR]<keyname>.
     * Login directory file: DEV:[A.B]C.DIR for [A.B.C], DEV:[000000]A.DIR for [A].
     */
    n = defdev[0];
    if (n == 0 || defdir[0] < 3 || defdir[0] > 60) return VMSAUTH_ERROR;
    b = a->keyfile;
    memcpy(b, defdev + 1, n);
    memcpy(b + n, defdir + 1, defdir[0]);
    b[n + defdir[0]] = 0;
    {
        char dir[64], close, *dot;
        memcpy(dir, defdir + 1, defdir[0]);
        dir[defdir[0]] = 0;
        close = dir[strlen(dir) - 1];
        if ((dir[0] != '[' && dir[0] != '<') || (close != ']' && close != '>'))
            return VMSAUTH_ERROR;
        dir[strlen(dir) - 1] = 0;
        dot = strrchr(dir, '.');
        memcpy(a->logindir, defdev + 1, n);
        a->logindir[n] = 0;
        if (dot) {
            *dot = 0;
            sprintf(a->logindir + n, "%s%c%s.DIR", dir, close, dot + 1);
        } else
            sprintf(a->logindir + n, "%c000000%c%s.DIR", dir[0], close, dir + 1);
    }
    if (strlen(a->keyfile) + strlen(keyname) >= sizeof a->keyfile) return VMSAUTH_ERROR;
    strcat(a->keyfile, keyname);

    /* account state (paths above are filled in for every outcome) */
    if (flags & UAI$M_DISACNT) return VMSAUTH_DISABLED;
    if (!isnull(expir) && past(expir)) return VMSAUTH_EXPIRED;

    /* pre-expired: PWD_DATE = -1, or the PWD_EXPIRED flag */
    if ((pwdate[0] == 0xffffffff && pwdate[1] == 0xffffffff) ||
        (flags & (UAI$M_PWD_EXPIRED | UAI$M_PWD2_EXPIRED)))
        return VMSAUTH_PWDEXPIRED;
    /* expired: PWD_DATE + PWD_LIFETIME (a delta time; 0 = no lifetime) */
    if (!isnull(pwlife) && !isnull(pwdate)) {
        if (!(lib$add_times((void *) pwdate, (void *) pwlife, (void *) pwexp) & 1))
            return VMSAUTH_ERROR;
        if (past(pwexp)) return VMSAUTH_PWDEXPIRED;
    }

    return VMSAUTH_OK;
}

/* owner is the account or a system UIC, and no group/world write */
static int safe(const char *path, unsigned int uic, const char **why, const char *what) {
    struct stat st;
    unsigned int owner;

    if (stat(path, &st) != 0) {
        *why = what[0] == 'f' ? "no authorized keys file in the login directory"
                              : "cannot check the login directory";
        return 0;
    }
    owner = ((unsigned int) st.st_gid << 16) | ((unsigned int) st.st_uid & 0xffff);
    if (owner != uic && (owner >> 16) > MAXSYSGROUP) {
        *why = what[0] == 'f' ? "authorized keys file not owned by the account"
                              : "login directory not owned by the account";
        return 0;
    }
    if (st.st_mode & 022) {
        *why = what[0] == 'f' ? "authorized keys file writable by group or world"
                              : "login directory writable by group or world";
        return 0;
    }
    return 1;
}

/* from TinySSH subprocess_auth.c: line is "keyname key[ comment]" */
static int findnameandkey(const char *keyname, const char *key, const char *x) {
    unsigned long n = strlen(keyname), k = strlen(key);
    if (strncmp(x, keyname, n)) return 0;
    x += n;
    if (*x != ' ') return 0;
    x += 1;
    if (strncmp(x, key, k)) return 0;
    x += k;
    return *x == ' ' || *x == '\n' || *x == '\r' || *x == 0;
}

int vmsauth_authorized(const struct vmsauth_account *a, const char *keyname,
                       const char *key, const char **why) {
    static char line[16384];
    FILE *f;
    int found = 0;

    *why = "key not listed in the authorized keys file";
    if (!safe(a->logindir, a->uic, why, "dir")) return 0;
    if (!safe(a->keyfile, a->uic, why, "file")) return 0;
    f = fopen(a->keyfile, "r", "shr=get");
    if (!f) {
        *why = "cannot open the authorized keys file";
        return 0;
    }
    while (fgets(line, sizeof line, f)) {
        if (findnameandkey(keyname, key, line)) {
            found = 1;
            break;
        }
    }
    fclose(f);
    if (found) *why = "ok";
    return found;
}

/*
 * Password check against the UAF primary password ($HASH_PASSWORD with
 * the account's algorithm and salt).  VMS V7.1 passwords are not case
 * sensitive: LOGINOUT upper-cases them, so do the same.  Accounts with a
 * secondary password are refused (SSH carries only one password).
 */
int vmsauth_password(const struct vmsauth_account *a, const char *password,
                     const char **why) {
    char up[33];
    struct dsc$descriptor_s dp, du;
    unsigned int hash[2];
    int i, st;

    *why = "wrong password";
    if (a->haspwd2) {
        *why = "account has a secondary password: password login refused";
        return 0;
    }
    for (i = 0; password[i]; ++i) {
        if (i >= 32) return 0;
        up[i] = (char) toupper((unsigned char) password[i]);
    }
    up[i] = 0;
    if (i == 0) return 0;
    dp.dsc$b_dtype = du.dsc$b_dtype = DSC$K_DTYPE_T;
    dp.dsc$b_class = du.dsc$b_class = DSC$K_CLASS_S;
    dp.dsc$a_pointer = up;
    dp.dsc$w_length = (unsigned short) i;
    du.dsc$a_pointer = (char *) a->username;
    du.dsc$w_length = (unsigned short) strlen(a->username);
    st = sys$hash_password(&dp, a->encrypt, a->salt, &du, (void *) hash);
    memset(up, 0, sizeof up);
    if (!(st & 1)) {
        *why = "$HASH_PASSWORD failed";
        return 0;
    }
    if (hash[0] != a->pwd[0] || hash[1] != a->pwd[1]) return 0;
    *why = "ok";
    return 1;
}

#ifndef AUTH_VMS_H____
#define AUTH_VMS_H____

/*
 * VMSSH: account checks, authorized keys and passwords for SSH logins.
 * Replaces TinySSH's fork/setuid subprocess_auth (the per-connection
 * server runs as SYSTEM on VMS).
 */

struct vmsauth_account {
    char username[13];          /* upper case, blank-trimmed */
    unsigned int uic;           /* [group,member] as group << 16 | member */
    char keyfile[256];          /* DEFDEV:[DEFDIR]<AUTHORIZED_KEYS> */
    char logindir[256];         /* the login directory's directory file */
    unsigned char encrypt;      /* UAI$_ENCRYPT: password hash algorithm */
    unsigned short salt;        /* UAI$_SALT */
    unsigned int pwd[2];        /* UAI$_PWD: password hash */
    int haspwd2;                /* secondary password set */
};

#define VMSAUTH_OK 0
#define VMSAUTH_NOUSER 1        /* no such account */
#define VMSAUTH_DISABLED 2      /* DISUSER flag */
#define VMSAUTH_EXPIRED 3       /* account expiration date passed */
#define VMSAUTH_PWDEXPIRED 4    /* password pre-expired or expired */
#define VMSAUTH_ERROR 5

/*
 * Look up and check an account; keyname is the AUTHORIZED_KEYS file name
 * in the login directory.  Returns VMSAUTH_*; *a is filled in whenever
 * the account exists, whatever the verdict.
 */
extern int vmsauth_account(const char *user, const char *keyname, struct vmsauth_account *a);

/*
 * Is "keyname key" listed in the account's authorized keys file?  The
 * file and the login directory must be owned by the account (or a system
 * UIC, group <= 8) and not writable by group or world.
 * Returns 1 authorized, 0 not; *why gets a short reason for the log.
 */
extern int vmsauth_authorized(const struct vmsauth_account *a, const char *keyname,
                              const char *key, const char **why);

/* 1 if password matches the UAF primary password; *why as above */
extern int vmsauth_password(const struct vmsauth_account *a, const char *password,
                            const char **why);

extern const char *vmsauth_strerror(int);

#endif

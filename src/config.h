#ifndef CONFIG_H____
#define CONFIG_H____

/*
 * VMSSH: VMSSHD.CONFIG (see vms/vmsshd.config_template).
 * Format: "KEYWORD = value" per line, "!" starts a comment, keywords and
 * YES/NO are case-insensitive.
 */

#define CONFIG_MAXDISABLED 50
#define CONFIG_NAMELEN 64

struct config {
    unsigned int port;                         /* PORT, default 22 */
    char authorized_keys[CONFIG_NAMELEN];      /* file name in SYS$LOGIN */
    int password_authentication;               /* YES (1) default */
    char disabled[CONFIG_MAXDISABLED][13];     /* DISABLE_USER, upper case */
    int ndisabled;
    unsigned int max_sessions;                 /* 1..16, default 8 */
    char login_timeout[24];                    /* VMS delta time, "0" = none */
};

extern void config_defaults(struct config *);

/*
 * Read a configuration file into *c (defaults first).  Returns 0 if the
 * file was read without errors, 1 if it does not exist (defaults are
 * used), -1 on an error; *line and *why then describe the first error.
 */
extern int config_read(struct config *c, const char *path, int *line, const char **why);

/* 1 if the user (any case) is listed in DISABLE_USER */
extern int config_disabled(const struct config *c, const char *user);

#endif

/*
 * VMSSH: configuration file parser (see config.h).
 */
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include "config.h"

void config_defaults(struct config *c) {
    memset(c, 0, sizeof *c);
    c->port = 22;
    strcpy(c->authorized_keys, "SSH_AUTHORIZED_KEYS.TXT");
    c->password_authentication = 1;
    c->max_sessions = 8;
    strcpy(c->login_timeout, "0 00:02:00");
}

static void upcase(char *s) {
    for (; *s; ++s) *s = (char) toupper((unsigned char) *s);
}

/* trim leading and trailing white space in place; returns the start */
static char *trim(char *s) {
    char *e;
    while (*s == ' ' || *s == '\t') ++s;
    e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\n' || e[-1] == '\r')) --e;
    *e = 0;
    return s;
}

static int yesno(const char *v, int *out) {
    char u[8];
    if (strlen(v) >= sizeof u) return 0;
    strcpy(u, v);
    upcase(u);
    if (!strcmp(u, "YES") || !strcmp(u, "Y") || !strcmp(u, "TRUE")) { *out = 1; return 1; }
    if (!strcmp(u, "NO") || !strcmp(u, "N") || !strcmp(u, "FALSE")) { *out = 0; return 1; }
    return 0;
}

static int number(const char *v, unsigned int lo, unsigned int hi, unsigned int *out) {
    unsigned long n = 0;
    if (!*v) return 0;
    for (; *v; ++v) {
        if (!isdigit((unsigned char) *v)) return 0;
        n = n * 10 + (unsigned long) (*v - '0');
        if (n > hi) return 0;
    }
    if (n < lo) return 0;
    *out = (unsigned int) n;
    return 1;
}

/* VMS user name: 1..12 of A-Z 0-9 _ $ */
static int username(const char *v, char *out) {
    int i;
    for (i = 0; v[i]; ++i) {
        if (i >= 12) return 0;
        if (!isalnum((unsigned char) v[i]) && v[i] != '_' && v[i] != '$') return 0;
        out[i] = (char) toupper((unsigned char) v[i]);
    }
    out[i] = 0;
    return i > 0;
}

/* plain file name for the login directory: no device, directory or version */
static int filename(const char *v, char *out) {
    unsigned long n = strlen(v), i;
    if (n == 0 || n >= CONFIG_NAMELEN) return 0;
    for (i = 0; i < n; ++i)
        if (strchr(":[]<>;/ ", v[i])) return 0;
    strcpy(out, v);
    upcase(out);
    return 1;
}

/* VMS delta time "d hh:mm:ss" or "hh:mm:ss", or "0" for no limit */
static int deltatime(const char *v, char *out) {
    unsigned long n = strlen(v), i;
    if (n == 0 || n >= 24) return 0;
    for (i = 0; i < n; ++i)
        if (!isdigit((unsigned char) v[i]) && !strchr(" :.-", v[i])) return 0;
    strcpy(out, v);
    return 1;
}

int config_read(struct config *c, const char *path, int *line, const char **why) {
    char buf[256], *p, *k, *v, *bang;
    FILE *f;
    int n = 0, flag;

    config_defaults(c);
    *line = 0;
    *why = "ok";
    f = fopen(path, "r");
    if (!f) {
        *why = "file not found, using defaults";
        return 1;
    }
    while (fgets(buf, sizeof buf, f)) {
        ++n;
        *line = n;
        if (!strchr(buf, '\n') && !feof(f)) {
            *why = "line too long";
            goto bad;
        }
        bang = strchr(buf, '!');
        if (bang) *bang = 0;
        p = trim(buf);
        if (!*p) continue;
        v = strchr(p, '=');
        if (!v) {
            *why = "expected KEYWORD = value";
            goto bad;
        }
        *v++ = 0;
        k = trim(p);
        v = trim(v);
        upcase(k);

        if (!strcmp(k, "PORT")) {
            if (!number(v, 1, 65535, &c->port)) { *why = "PORT must be 1-65535"; goto bad; }
        } else if (!strcmp(k, "AUTHORIZED_KEYS")) {
            if (!filename(v, c->authorized_keys)) {
                *why = "AUTHORIZED_KEYS must be a plain file name (no device, directory or version)";
                goto bad;
            }
        } else if (!strcmp(k, "PASSWORD_AUTHENTICATION")) {
            if (!yesno(v, &flag)) { *why = "PASSWORD_AUTHENTICATION must be YES or NO"; goto bad; }
            c->password_authentication = flag;
        } else if (!strcmp(k, "DISABLE_USER")) {
            if (c->ndisabled >= CONFIG_MAXDISABLED) { *why = "more than 50 DISABLE_USER lines"; goto bad; }
            if (!username(v, c->disabled[c->ndisabled])) { *why = "DISABLE_USER: not a valid user name"; goto bad; }
            ++c->ndisabled;
        } else if (!strcmp(k, "MAX_SESSIONS")) {
            if (!number(v, 1, 16, &c->max_sessions)) { *why = "MAX_SESSIONS must be 1-16"; goto bad; }
        } else if (!strcmp(k, "LOGIN_TIMEOUT")) {
            if (!deltatime(v, c->login_timeout)) { *why = "LOGIN_TIMEOUT must be a delta time, e.g. 0 00:02:00"; goto bad; }
        } else {
            *why = "unknown keyword";
            goto bad;
        }
    }
    fclose(f);
    *line = 0;
    *why = "ok";
    return 0;
bad:
    fclose(f);
    return -1;
}

int config_disabled(const struct config *c, const char *user) {
    char u[13];
    int i;
    if (!username(user, u)) return 0;
    for (i = 0; i < c->ndisabled; ++i)
        if (!strcmp(c->disabled[i], u)) return 1;
    return 0;
}

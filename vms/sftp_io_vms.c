/*
 * VMSSH: VMSSHD_SFTP.EXE - the SFTP server process on VMS.
 *
 * Started by the worker as the logged-in user (a detached LOGINOUT
 * running a command procedure, like "ssh host command"), with two
 * mailboxes named by logical names:
 *   VMSSH_SFTP_IN   client data (records of raw bytes; end-of-file when
 *                   the client closes)
 *   VMSSH_SFTP_OUT  server data (raw bytes, at most SFTPMSG per record)
 * SYS$OUTPUT is not used, so SYLOGIN.COM / LOGIN.COM output cannot
 * corrupt the SFTP stream.  The starting directory is HOME (SYS$LOGIN)
 * in Unix form; the C RTL then handles Unix-style paths like Unix.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <descrip.h>
#include <iodef.h>
#include <ssdef.h>
#include <starlet.h>
#include <unixlib.h>
#include <ctype.h>
#include <rmsdef.h>
#include <stat.h>
#include <lib$routines.h>
#include "sftp_io.h"
#include "sftp_server.h"

#define SFTPMSG 4096 /* must match the worker's mailbox size (channel_vms.c) */

static unsigned short inchan, outchan;
static unsigned char rec[SFTPMSG];
static long rpos = 0, rlen = 0;
static int eof = 0;
static char home[512];

static int assign(const char *name, unsigned short *chan) {
    struct dsc$descriptor_s d;
    d.dsc$b_dtype = DSC$K_DTYPE_T;
    d.dsc$b_class = DSC$K_CLASS_S;
    d.dsc$a_pointer = (char *) name;
    d.dsc$w_length = strlen(name);
    return (sys$assign(&d, chan, 0, 0) & 1) ? 0 : -1;
}

int sftpio_init(void) {
    char *h = getenv("HOME"), *u;
    if (assign("VMSSH_SFTP_IN", &inchan) || assign("VMSSH_SFTP_OUT", &outchan)) return -1;
    u = h ? decc$translate_vms(h) : 0;
    if (!u || (long) u == -1 || strlen(u) >= sizeof home) return -1;
    strcpy(home, u);
    return 0;
}

long sftpio_read(unsigned char *buf, long len) {
    unsigned short iosb[4];
    int st;
    long n;
    while (rpos >= rlen) {
        if (eof) return 0;
        st = sys$qiow(0, inchan, IO$_READVBLK, (void *) iosb, 0, 0, rec, SFTPMSG, 0, 0, 0, 0);
        if (st & 1) st = iosb[0];
        if (st == SS$_ENDOFFILE) {
            eof = 1;
            return 0;
        }
        if (!(st & 1)) return -1;
        rpos = 0;
        rlen = iosb[1];
    }
    n = rlen - rpos;
    if (n > len) n = len;
    memcpy(buf, rec + rpos, (size_t) n);
    rpos += n;
    return n;
}

int sftpio_write(const unsigned char *buf, long len) {
    unsigned short iosb[4];
    long n;
    int st;
    while (len > 0) {
        n = len > SFTPMSG ? SFTPMSG : len;
        st = sys$qiow(0, outchan, IO$_WRITEVBLK, (void *) iosb, 0, 0, (void *) buf, n, 0, 0, 0, 0);
        if (st & 1) st = iosb[0];
        if (!(st & 1)) return -1;
        buf += n;
        len -= n;
    }
    return 0;
}

const char *sftpio_home(void) { return home; }

/* runs as the user, who cannot write VMSSHD.LOG: nowhere to log */
void sftpio_log(const char *msg) { (void) msg; }

#ifdef VMSSH_OLDRTL
/*
 * VMS before V7.0: directory functions the C RTL lacks, for the absolute,
 * normalised Unix-style paths the SFTP server uses ("/dev/dir/sub").
 * Names are returned as the V7 RTL shows them: lower case, no version,
 * directories without ".dir", no trailing "." for files without a type.
 */
struct sftpio_dir {
    char spec[300];                 /* wildcard spec for LIB$FIND_FILE */
    unsigned int ctx;
    int done;                       /* end reached: LIB$FIND_FILE would restart */
    struct sftpio_dirent ent;
};

/* "/dev/d1/d2" -> "dev:[d1.d2]" (or "dev:[000000]"); -1 if not convertible */
static int vmsdir(const char *p, char *out, int max) {
    const char *dev, *rest;
    int n;
    if (*p != '/') return -1;
    dev = p + 1;
    rest = strchr(dev, '/');
    n = rest ? (int) (rest - dev) : (int) strlen(dev);
    if (n == 0 || n + 20 > max) return -1;
    memcpy(out, dev, n);
    strcpy(out + n, ":[");
    if (!rest || !rest[1]) {
        strcat(out, "000000]");
        return 0;
    }
    if (strlen(out) + strlen(rest) + 2 > (unsigned) max) return -1;
    strcat(out, rest + 1);
    for (n = strlen(out) - strlen(rest + 1); out[n]; ++n)
        if (out[n] == '/') out[n] = '.';
    strcat(out, "]");
    return 0;
}

SFTPIO_DIR *sftpio_opendir(const char *path) {
    SFTPIO_DIR *d = (SFTPIO_DIR *) calloc(1, sizeof *d);
    if (!d) return 0;
    if (vmsdir(path, d->spec, sizeof d->spec - 10) != 0) {
        free(d);
        errno = ENOENT;
        return 0;
    }
    strcat(d->spec, "*.*;0");
    return d;
}

struct sftpio_dirent *sftpio_readdir(SFTPIO_DIR *d) {
    struct dsc$descriptor_s in, out;
    char res[300], *b, *e;
    unsigned short n;
    int st, i;
    if (d->done) return 0;
    in.dsc$b_dtype = out.dsc$b_dtype = DSC$K_DTYPE_T;
    in.dsc$b_class = out.dsc$b_class = DSC$K_CLASS_S;
    in.dsc$a_pointer = d->spec;
    in.dsc$w_length = strlen(d->spec);
    out.dsc$a_pointer = res;
    out.dsc$w_length = sizeof res - 1;
    st = lib$find_file(&in, &out, &d->ctx, 0, 0, 0, 0);
    if (!(st & 1)) { /* RMS$_NMF / RMS$_FNF: end (a further call would restart) */
        d->done = 1;
        return 0;
    }
    n = sizeof res - 1;
    while (n > 0 && res[n - 1] == ' ') --n;
    res[n] = 0;
    b = strrchr(res, ']');
    if (!b) b = strrchr(res, '>');
    b = b ? b + 1 : res;
    e = strchr(b, ';');
    if (e) *e = 0;
    n = strlen(b);
    if (n > 4 && !strcmp(b + n - 4, ".DIR")) b[n - 4] = 0;
    else if (n > 0 && b[n - 1] == '.') b[n - 1] = 0;
    for (i = 0; b[i] && i < (int) sizeof d->ent.d_name - 1; ++i)
        d->ent.d_name[i] = (char) tolower((unsigned char) b[i]);
    d->ent.d_name[i] = 0;
    return &d->ent;
}

int sftpio_closedir(SFTPIO_DIR *d) {
    if (d->ctx) lib$find_file_end(&d->ctx);
    free(d);
    return 0;
}

/* remove an EMPTY directory: "/dev/a/sub" -> delete "dev:[a]sub.dir;1" */
int sftpio_rmdir(const char *path) {
    char p[300], spec[300], *slash;
    SFTPIO_DIR *d;
    if (strlen(path) >= sizeof p) return -1;
    d = sftpio_opendir(path);
    if (!d) return -1;
    if (sftpio_readdir(d)) {
        sftpio_closedir(d);
        errno = EEXIST; /* not empty */
        return -1;
    }
    sftpio_closedir(d);
    strcpy(p, path);
    slash = strrchr(p, '/');
    if (!slash || slash == p) {
        errno = EINVAL;
        return -1;
    }
    *slash = 0;
    if (vmsdir(p[0] ? p : "/", spec, sizeof spec - 80) != 0) return -1;
    strcat(spec, slash + 1);
    strcat(spec, ".DIR;1");
    /* directory files usually lack owner delete access: grant it first
       (the C RTL maps write to write + delete), then delete */
    (void) chmod(spec, 0700);
    return remove(spec);
}
#endif

#ifndef SFTPIO_NOMAIN
int main(void) {
    int r = sftp_server();
    if (outchan) {
        unsigned short iosb[4];
        sys$qiow(0, outchan, IO$_WRITEOF, (void *) iosb, 0, 0, 0, 0, 0, 0, 0, 0);
    }
    return r == 0 ? SS$_NORMAL : SS$_ABORT;
}
#endif

/*
 * VMSSH: SFTP server, protocol version 3 (draft-ietf-secsh-filexfer-02),
 * as spoken by OpenSSH's sftp and scp (OpenSSH >= 9.0 uses SFTP for scp).
 *
 * Runs as the logged-in user (on VMS as its own process, started like a
 * command); byte I/O and the login directory come from sftp_io.h.  File
 * access is through the C library's POSIX calls with Unix-style paths,
 * so the operating system checks permissions.  Paths are kept absolute
 * internally; the starting directory is the login directory.
 *
 * C89, 32-bit: 64-bit offsets and sizes above 4 GB are refused.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#ifdef __VMS
#include <unixio.h>
#include <unistd.h>
#include <fcntl.h>
#include <stat.h>
#ifndef VMSSH_OLDRTL
#include <dirent.h>
#endif
#else
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>
#endif
#include "sftp_io.h"
#include "sftp_server.h"

#define SSH_FXP_INIT 1
#define SSH_FXP_VERSION 2
#define SSH_FXP_OPEN 3
#define SSH_FXP_CLOSE 4
#define SSH_FXP_READ 5
#define SSH_FXP_WRITE 6
#define SSH_FXP_LSTAT 7
#define SSH_FXP_FSTAT 8
#define SSH_FXP_SETSTAT 9
#define SSH_FXP_FSETSTAT 10
#define SSH_FXP_OPENDIR 11
#define SSH_FXP_READDIR 12
#define SSH_FXP_REMOVE 13
#define SSH_FXP_MKDIR 14
#define SSH_FXP_RMDIR 15
#define SSH_FXP_REALPATH 16
#define SSH_FXP_STAT 17
#define SSH_FXP_RENAME 18
#define SSH_FXP_READLINK 19
#define SSH_FXP_SYMLINK 20
#define SSH_FXP_STATUS 101
#define SSH_FXP_HANDLE 102
#define SSH_FXP_DATA 103
#define SSH_FXP_NAME 104
#define SSH_FXP_ATTRS 105
#define SSH_FXP_EXTENDED 200

#define SSH_FX_OK 0
#define SSH_FX_EOF 1
#define SSH_FX_NO_SUCH_FILE 2
#define SSH_FX_PERMISSION_DENIED 3
#define SSH_FX_FAILURE 4
#define SSH_FX_BAD_MESSAGE 5
#define SSH_FX_OP_UNSUPPORTED 8

#define ATTR_SIZE 0x1
#define ATTR_UIDGID 0x2
#define ATTR_PERMISSIONS 0x4
#define ATTR_ACMODTIME 0x8
#define ATTR_EXTENDED 0x80000000UL

#define PF_READ 0x1
#define PF_WRITE 0x2
#define PF_APPEND 0x4
#define PF_CREAT 0x8
#define PF_TRUNC 0x10
#define PF_EXCL 0x20

#define MAXPACKET 70000     /* OpenSSH sends up to 32 KB of data per request */
#define MAXDATA 32768
#define MAXHANDLES 16
#define MAXPATH 512
#define DIRBATCH 32

typedef unsigned long u32; /* at least 32 bits */

static unsigned char in[MAXPACKET];
static unsigned char out[MAXPACKET + 64];
static unsigned long inlen, inpos, outlen;
static int bad; /* request parse error */

static struct handle {
    int used, isdir;
    int fd;
    DIR *dir;
    unsigned long pos;
    char path[MAXPATH];
} handles[MAXHANDLES];

static char cwd[MAXPATH];

/* ---- request parsing */

static u32 get32(void) {
    u32 v;
    if (inpos + 4 > inlen) { bad = 1; return 0; }
    v = ((u32) in[inpos] << 24) | ((u32) in[inpos + 1] << 16) | ((u32) in[inpos + 2] << 8) | in[inpos + 3];
    inpos += 4;
    return v & 0xffffffffUL;
}

static u32 get64(void) { /* 0 and bad if the high word is not 0 */
    u32 hi = get32(), lo = get32();
    if (hi) { bad = 2; return 0; }
    return lo;
}

static unsigned char get8(void) {
    if (inpos + 1 > inlen) { bad = 1; return 0; }
    return in[inpos++];
}

/* string as a NUL-terminated copy (at most max-1 bytes) */
static int getstr(char *s, unsigned long max) {
    u32 n = get32();
    if (bad || n > inlen - inpos || n >= max) { bad = 1; s[0] = 0; return -1; }
    memcpy(s, in + inpos, n);
    s[n] = 0;
    if (strlen(s) != n) { bad = 1; return -1; } /* embedded NUL */
    inpos += n;
    return (int) n;
}

/* string in place: pointer and length */
static const unsigned char *getbytes(u32 *n) {
    const unsigned char *p;
    *n = get32();
    if (bad || *n > inlen - inpos) { bad = 1; return 0; }
    p = in + inpos;
    inpos += *n;
    return p;
}


static u32 attrperms(int *have) {
    u32 f = get32(), p = 0;
    *have = 0;
    if (f & ATTR_SIZE) { get32(); get32(); }
    if (f & ATTR_UIDGID) { get32(); get32(); }
    if (f & ATTR_PERMISSIONS) { p = get32(); *have = 1; }
    if (f & ATTR_ACMODTIME) { get32(); get32(); }
    if (f & ATTR_EXTENDED) {
        u32 n = get32(), i, l;
        for (i = 0; i < n && !bad; ++i) { getbytes(&l); getbytes(&l); }
    }
    return p;
}

static void skipattrs(void) {
    int have;
    (void) attrperms(&have);
}

/* ---- replies */

static void put8(unsigned char v) { out[outlen++] = v; }
static void put32(u32 v) {
    out[outlen++] = (unsigned char) (v >> 24);
    out[outlen++] = (unsigned char) (v >> 16);
    out[outlen++] = (unsigned char) (v >> 8);
    out[outlen++] = (unsigned char) v;
}
static void put64(u32 v) { put32(0); put32(v); }
static void putbytes(const void *p, unsigned long n) {
    put32(n);
    memcpy(out + outlen, p, n);
    outlen += n;
}
static void putstr(const char *s) { putbytes(s, strlen(s)); }

static void begin(unsigned char type, u32 id) {
    outlen = 4;
    put8(type);
    put32(id);
}

static int sendpkt(void) {
    u32 n = outlen - 4;
    out[0] = (unsigned char) (n >> 24);
    out[1] = (unsigned char) (n >> 16);
    out[2] = (unsigned char) (n >> 8);
    out[3] = (unsigned char) n;
    return sftpio_write(out, (long) outlen);
}

static int status(u32 id, u32 code, const char *msg) {
    begin(SSH_FXP_STATUS, id);
    put32(code);
    putstr(msg);
    putstr("");
    return sendpkt();
}

static int errstatus(u32 id) {
    switch (errno) {
    case ENOENT: return status(id, SSH_FX_NO_SUCH_FILE, "No such file");
    case EACCES:
#ifdef EPERM
    case EPERM:
#endif
        return status(id, SSH_FX_PERMISSION_DENIED, "Permission denied");
    default: return status(id, SSH_FX_FAILURE, strerror(errno));
    }
}

static void putattrs(const struct stat *st) {
    put32(ATTR_SIZE | ATTR_UIDGID | ATTR_PERMISSIONS | ATTR_ACMODTIME);
    put64((u32) st->st_size);
    put32((u32) st->st_uid);
    put32((u32) st->st_gid);
    put32((u32) st->st_mode);
    put32((u32) st->st_atime);
    put32((u32) st->st_mtime);
}

/* "ls -l" style line for READDIR */
static void longname(char *buf, const char *name, const struct stat *st) {
    char mode[11], when[16];
    unsigned int m = (unsigned int) st->st_mode;
    struct tm *tm = localtime(&st->st_mtime);
    mode[0] = S_ISDIR(st->st_mode) ? 'd' : '-';
    mode[1] = (m & 0400) ? 'r' : '-';
    mode[2] = (m & 0200) ? 'w' : '-';
    mode[3] = (m & 0100) ? 'x' : '-';
    mode[4] = (m & 040) ? 'r' : '-';
    mode[5] = (m & 020) ? 'w' : '-';
    mode[6] = (m & 010) ? 'x' : '-';
    mode[7] = (m & 04) ? 'r' : '-';
    mode[8] = (m & 02) ? 'w' : '-';
    mode[9] = (m & 01) ? 'x' : '-';
    mode[10] = 0;
    if (!tm || !strftime(when, sizeof when, "%b %d %H:%M", tm)) strcpy(when, "?");
    sprintf(buf, "%s 1 %-8lu %-8lu %8lu %s %.300s", mode, (unsigned long) st->st_uid,
            (unsigned long) st->st_gid, (unsigned long) st->st_size, when, name);
}

/* ---- paths */

/* absolute, normalised path for a client path (relative to cwd) */
static int resolve(char *outp, const char *p) {
    char tmp[2 * MAXPATH], *seg, *q;
    unsigned long n = 0;
    if (strlen(p) >= MAXPATH) return -1;
    if (p[0] == '/') strcpy(tmp, p);
    else {
        strcpy(tmp, cwd);
        strcat(tmp, "/");
        strcat(tmp, p);
    }
    outp[0] = 0;
    for (seg = tmp; seg; seg = q) {
        q = strchr(seg, '/');
        if (q) *q++ = 0;
        if (!*seg || !strcmp(seg, ".")) continue;
        if (!strcmp(seg, "..")) {
            while (n > 0 && outp[n] != '/') --n;
            outp[n] = 0;
            continue;
        }
        if (n + 1 + strlen(seg) >= MAXPATH) return -1;
        outp[n++] = '/';
        strcpy(outp + n, seg);
        n += strlen(seg);
    }
    if (n == 0) strcpy(outp, "/");
    return 0;
}

/* ---- handles */

static int newhandle(int isdir) {
    int i;
    for (i = 0; i < MAXHANDLES; ++i)
        if (!handles[i].used) {
            memset(&handles[i], 0, sizeof handles[i]);
            handles[i].used = 1;
            handles[i].isdir = isdir;
            handles[i].fd = -1;
            return i;
        }
    return -1;
}

static void puthandle(int h) {
    char s[8];
    sprintf(s, "%d", h);
    putstr(s);
}

static struct handle *gethandle(int wantdir) {
    char s[16];
    int h;
    if (getstr(s, sizeof s) < 1) return 0;
    h = atoi(s);
    if (h < 0 || h >= MAXHANDLES || !handles[h].used || handles[h].isdir != wantdir) return 0;
    return &handles[h];
}

/* ---- requests */

static int do_open(u32 id) {
    char p[MAXPATH], path[MAXPATH];
    u32 pf, perm;
    int flags = 0, have, h, fd;
    getstr(p, sizeof p);
    pf = get32();
    perm = attrperms(&have);
    if (bad) return status(id, SSH_FX_BAD_MESSAGE, "bad message");
    if (resolve(path, p)) return status(id, SSH_FX_FAILURE, "path too long");
    if ((pf & PF_READ) && (pf & PF_WRITE)) flags = O_RDWR;
    else if (pf & PF_WRITE) flags = O_WRONLY;
    else flags = O_RDONLY;
    if (pf & PF_CREAT) flags |= O_CREAT;
    if (pf & PF_TRUNC) flags |= O_TRUNC;
    if (pf & PF_EXCL) flags |= O_EXCL;
    if (pf & PF_APPEND) flags |= O_APPEND;
    h = newhandle(0);
    if (h < 0) return status(id, SSH_FX_FAILURE, "too many open files");
#ifdef __VMS
    /* mode 0: the user's default file protection */
    (void) have;
    (void) perm;
    fd = open(path, flags, 0);
#else
    fd = open(path, flags, have ? (int) (perm & 0777) : 0666);
#endif
    if (fd < 0) {
        handles[h].used = 0;
        return errstatus(id);
    }
    handles[h].fd = fd;
    handles[h].pos = 0;
    strcpy(handles[h].path, path);
    begin(SSH_FXP_HANDLE, id);
    puthandle(h);
    return sendpkt();
}

static int do_close(u32 id) {
    char s[16];
    int h, r = 0;
    if (getstr(s, sizeof s) < 1) return status(id, SSH_FX_BAD_MESSAGE, "bad handle");
    h = atoi(s);
    if (h < 0 || h >= MAXHANDLES || !handles[h].used) return status(id, SSH_FX_FAILURE, "bad handle");
    if (handles[h].isdir) closedir(handles[h].dir);
    else r = close(handles[h].fd);
    handles[h].used = 0;
    if (r < 0) return errstatus(id);
    return status(id, SSH_FX_OK, "");
}

static int do_read(u32 id) {
    struct handle *f = gethandle(0);
    u32 off = get64(), len = get32();
    long got = 0, r;
    if (!f || bad) return status(id, bad == 2 ? SSH_FX_FAILURE : SSH_FX_BAD_MESSAGE, "bad request");
    if (len > MAXDATA) len = MAXDATA;
    if (off != f->pos) {
        if (lseek(f->fd, (off_t) off, SEEK_SET) < 0) return errstatus(id);
        f->pos = off;
    }
    begin(SSH_FXP_DATA, id);
    outlen += 4; /* length filled in below */
    /* record files on VMS return one record per read(): fill the request */
    while ((u32) got < len) {
        r = read(f->fd, out + outlen + got, (unsigned) (len - got));
        if (r < 0) return errstatus(id);
        if (r == 0) break;
        got += r;
    }
    if (got == 0) return status(id, SSH_FX_EOF, "end of file");
    out[outlen - 4] = (unsigned char) (got >> 24);
    out[outlen - 3] = (unsigned char) (got >> 16);
    out[outlen - 2] = (unsigned char) (got >> 8);
    out[outlen - 1] = (unsigned char) got;
    outlen += got;
    f->pos += got;
    return sendpkt();
}

static int do_write(u32 id) {
    struct handle *f = gethandle(0);
    u32 off = get64(), n;
    const unsigned char *data = getbytes(&n);
    long w;
    if (!f || bad) return status(id, bad == 2 ? SSH_FX_FAILURE : SSH_FX_BAD_MESSAGE, "bad request");
    if (off != f->pos) {
        if (lseek(f->fd, (off_t) off, SEEK_SET) < 0) return errstatus(id);
        f->pos = off;
    }
    while (n > 0) {
        w = write(f->fd, (void *) data, (unsigned) n);
        if (w <= 0) return errstatus(id);
        data += w;
        n -= w;
        f->pos += w;
    }
    return status(id, SSH_FX_OK, "");
}

static int do_stat(u32 id, int which) {
    char p[MAXPATH], path[MAXPATH];
    struct stat st;
    int r;
    if (which == SSH_FXP_FSTAT) {
        struct handle *f = gethandle(0);
        if (!f) return status(id, SSH_FX_FAILURE, "bad handle");
        r = fstat(f->fd, &st);
    } else {
        getstr(p, sizeof p);
        if (bad) return status(id, SSH_FX_BAD_MESSAGE, "bad message");
        if (resolve(path, p)) return status(id, SSH_FX_FAILURE, "path too long");
        r = stat(path, &st);
    }
    if (r < 0) return errstatus(id);
    begin(SSH_FXP_ATTRS, id);
    putattrs(&st);
    return sendpkt();
}

static int do_setstat(u32 id, int which) {
    char p[MAXPATH];
    if (which == SSH_FXP_FSETSTAT) {
        if (!gethandle(0)) return status(id, SSH_FX_FAILURE, "bad handle");
    } else
        getstr(p, sizeof p);
    skipattrs();
    if (bad) return status(id, SSH_FX_BAD_MESSAGE, "bad message");
    /* attributes (times, modes) are not changed: VMS keeps its own */
    return status(id, SSH_FX_OK, "");
}

static int do_opendir(u32 id) {
    char p[MAXPATH], path[MAXPATH];
    int h;
    DIR *d;
    getstr(p, sizeof p);
    if (bad) return status(id, SSH_FX_BAD_MESSAGE, "bad message");
    if (resolve(path, p)) return status(id, SSH_FX_FAILURE, "path too long");
    d = opendir(path);
    if (!d) return errstatus(id);
    h = newhandle(1);
    if (h < 0) {
        closedir(d);
        return status(id, SSH_FX_FAILURE, "too many open directories");
    }
    handles[h].dir = d;
    strcpy(handles[h].path, path);
    begin(SSH_FXP_HANDLE, id);
    puthandle(h);
    return sendpkt();
}

static int do_readdir(u32 id) {
    struct handle *d = gethandle(1);
    struct dirent *e;
    struct stat st;
    char full[2 * MAXPATH], line[400];
    unsigned long countpos;
    u32 count = 0;
    if (!d) return status(id, SSH_FX_FAILURE, "bad handle");
    begin(SSH_FXP_NAME, id);
    countpos = outlen;
    put32(0);
    while (count < DIRBATCH && (e = readdir(d->dir)) != 0) {
        sprintf(full, "%.500s/%.400s", d->path, e->d_name);
        if (stat(full, &st) < 0) continue;
        putstr(e->d_name);
        longname(line, e->d_name, &st);
        putstr(line);
        putattrs(&st);
        ++count;
    }
    if (count == 0) return status(id, SSH_FX_EOF, "end of directory");
    out[countpos] = (unsigned char) (count >> 24);
    out[countpos + 1] = (unsigned char) (count >> 16);
    out[countpos + 2] = (unsigned char) (count >> 8);
    out[countpos + 3] = (unsigned char) count;
    return sendpkt();
}

static int do_path1(u32 id, int which) {
    char p[MAXPATH], path[MAXPATH];
    int r;
    getstr(p, sizeof p);
    if (which == SSH_FXP_MKDIR) skipattrs();
    if (bad) return status(id, SSH_FX_BAD_MESSAGE, "bad message");
    if (resolve(path, p)) return status(id, SSH_FX_FAILURE, "path too long");
    switch (which) {
    case SSH_FXP_REMOVE: r = remove(path); break;
#ifdef __VMS
    case SSH_FXP_MKDIR: r = mkdir(path, 0); break;
#else
    case SSH_FXP_MKDIR: r = mkdir(path, 0777); break;
#endif
    default: r = rmdir(path); break;
    }
    if (r < 0) return errstatus(id);
    return status(id, SSH_FX_OK, "");
}

static int do_rename(u32 id) {
    char a[MAXPATH], b[MAXPATH], pa[MAXPATH], pb[MAXPATH];
    struct stat st;
    getstr(a, sizeof a);
    getstr(b, sizeof b);
    if (bad) return status(id, SSH_FX_BAD_MESSAGE, "bad message");
    if (resolve(pa, a) || resolve(pb, b)) return status(id, SSH_FX_FAILURE, "path too long");
    if (stat(pb, &st) == 0) return status(id, SSH_FX_FAILURE, "target exists");
    if (rename(pa, pb) < 0) return errstatus(id);
    return status(id, SSH_FX_OK, "");
}

static int do_realpath(u32 id) {
    char p[MAXPATH], path[MAXPATH];
    struct stat st;
    getstr(p, sizeof p);
    if (bad) return status(id, SSH_FX_BAD_MESSAGE, "bad message");
    if (resolve(path, p[0] ? p : ".")) return status(id, SSH_FX_FAILURE, "path too long");
    begin(SSH_FXP_NAME, id);
    put32(1);
    putstr(path);
    putstr(path);
    if (stat(path, &st) == 0) putattrs(&st);
    else put32(0);
    return sendpkt();
}

/* ---- main loop */

static long readfull(unsigned char *b, long n) {
    long got = 0, r;
    while (got < n) {
        r = sftpio_read(b + got, n - got);
        if (r <= 0) return got ? -1 : r;
        got += r;
    }
    return got;
}

int sftp_server(void) {
    unsigned char hdr[4];
    u32 len, id, version;
    int type, r;
    char m[100];

    if (sftpio_init() != 0) return 1;
    if (resolve(cwd, sftpio_home())) strcpy(cwd, "/");

    for (;;) {
        r = (int) readfull(hdr, 4);
        if (r == 0) return 0; /* client closed */
        if (r < 0) return 1;
        len = ((u32) hdr[0] << 24) | ((u32) hdr[1] << 16) | ((u32) hdr[2] << 8) | hdr[3];
        if (len < 1 || len > MAXPACKET) {
            sprintf(m, "sftp: bad packet length %lu", (unsigned long) len);
            sftpio_log(m);
            return 1;
        }
        if (readfull(in, (long) len) != (long) len) return 1;
        inlen = len;
        inpos = 0;
        bad = 0;
        type = get8();
        if (type == SSH_FXP_INIT) {
            version = get32();
            (void) version;
            outlen = 4;
            put8(SSH_FXP_VERSION);
            put32(3);
            if (sendpkt() != 0) return 1;
            continue;
        }
        id = get32();
        if (bad) return 1;
        switch (type) {
        case SSH_FXP_OPEN: r = do_open(id); break;
        case SSH_FXP_CLOSE: r = do_close(id); break;
        case SSH_FXP_READ: r = do_read(id); break;
        case SSH_FXP_WRITE: r = do_write(id); break;
        case SSH_FXP_LSTAT:
        case SSH_FXP_STAT:
        case SSH_FXP_FSTAT: r = do_stat(id, type); break;
        case SSH_FXP_SETSTAT:
        case SSH_FXP_FSETSTAT: r = do_setstat(id, type); break;
        case SSH_FXP_OPENDIR: r = do_opendir(id); break;
        case SSH_FXP_READDIR: r = do_readdir(id); break;
        case SSH_FXP_REMOVE:
        case SSH_FXP_MKDIR:
        case SSH_FXP_RMDIR: r = do_path1(id, type); break;
        case SSH_FXP_REALPATH: r = do_realpath(id); break;
        case SSH_FXP_RENAME: r = do_rename(id); break;
        default: r = status(id, SSH_FX_OP_UNSUPPORTED, "operation not supported");
        }
        if (r != 0) return 1;
    }
}

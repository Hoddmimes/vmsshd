/*
 * VMSSH: the TinySSH channel API (channel.h) on VMS.
 *
 * The session process is LOGINOUT, created as the authenticated user
 * (kernel-mode username swap around $CREPRC, UIC from the UAF), with a
 * termination mailbox (read completes on IO_EFN_EXIT).
 *
 * Shell sessions (no command):
 *   an FTA pseudo-terminal (PTD$CREATE, VT100, client's width/rows);
 *   LOGINOUT with PRC$M_DETACH|INTER|NOPASSWORD on it.
 *   output: PTD$READ (IO_EFN_PTD); input: PTD$WRITE.
 *
 * Commands ("ssh host command"):
 *   a command procedure [VMSSH.TMP]SSH_X<pid>.COM owned by the user,
 *   run by a detached LOGINOUT (no terminal, no prompts);
 *   SYS$OUTPUT and SYS$ERROR = output mailbox: each record is sent to the
 *   client as one line ending in "\n" (IO_EFN_PTD);
 *   the command's SYS$INPUT = input mailbox: client data split into
 *   records at line ends, client EOF -> mailbox end-of-file;
 * SFTP ("sftp" subsystem; also modern scp):
 *   like a command, but the procedure runs VMSSHD_SFTP.EXE with two
 *   dedicated data mailboxes (logicals VMSSH_SFTP_IN / VMSSH_SFTP_OUT),
 *   raw bytes both ways; SYS$OUTPUT is NL: so login procedure output
 *   cannot corrupt the stream.
 *
 *   exit status: the procedure stores $STATUS after the command, writes
 *   "VMSSH-EXIT-<random> <status>" to the output mailbox (recognised and
 *   not forwarded) and ends with STOP/IDENTIFICATION=0, which also skips
 *   LOGINOUT's "job terminated" accounting trailer.  0 = success, else 1.
 */
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include <unixio.h>
#include <unistd.h>
#include <stat.h>
#include <descrip.h>
#include <ssdef.h>
#include <iodef.h>
#include <dvidef.h>
#include <prcdef.h>
#include <ttdef.h>
#include <tt2def.h>
#include <ossdef.h>
#include <starlet.h>
#include "crypto_uint32.h"
#include "byte.h"
#include "str.h"
#include "bug.h"
#include "log.h"
#include "e.h"
#include "channel.h"
#include "io_vms.h"
#include "session_vms.h"
#include "randombytes.h"

extern int VMSSH_SET_USERNAME(char *newname, char *oldname); /* setuser.mar */

#define TMPDIR "SYS$SYSDEVICE:[VMSSH.TMP]"

#define PAGE 512
#define RDATA (2 * PAGE - 4) /* data bytes per PTD read buffer */
#define WDATA (2 * PAGE - 4)
#define OMSG 1024            /* output mailbox: max record */
#define IMSG 512             /* input mailbox: max record */
#define BMSG 4096            /* SFTP mailboxes: max record (sftp_io_vms.c) */
#define SFTPIMAGE "SYS$SYSDEVICE:[VMSSH]VMSSHD_SFTP.EXE"
#define TERMMSG 256          /* termination message (> ACC$K_TERMLEN) */

#define MODE_NONE 0
#define MODE_SHELL 1
#define MODE_EXEC 2

struct channel channel;

static int mode = MODE_NONE;
static unsigned short ptdchan = 0;     /* shell: pseudo-terminal */
static unsigned short outchan = 0;     /* exec: output mailbox */
static unsigned short inchan = 0;      /* exec: input mailbox */
static unsigned short termchan = 0;    /* termination mailbox */
static unsigned char *ptdr, *ptdw;     /* PTD buffers (page aligned) */
static unsigned int ptdrange[2];
static unsigned char obuf[BMSG + 1];   /* exec output record (+ '\n') */
static int binary = 0;                 /* SFTP: raw data, no marker */
static unsigned short oiosb[4];
static unsigned char *rdata;           /* current output data */
static int reading = 0;                /* output read outstanding */
static long rpos = 0, rlen = 0;        /* unread output */
static int inblocked = 0;              /* input mailbox full */
static int ineofsent = 0;              /* exec: EOF written to input */
static int exited = 0;                 /* session process has ended */
static int drained = 0;                /* exec: output mailbox emptied */
static unsigned int exitstatus = SS$_NORMAL;
static unsigned char accmsg[TERMMSG];
static unsigned short termiosb[4];
static char devnam[64];                /* shell: FTA device */
static char comfile[128];              /* exec: command procedure */
static char marker[40];                /* exec: "VMSSH-EXIT-<random> " */
static int sawmarker = 0;
static unsigned int markerstatus = SS$_NORMAL;

typedef struct { unsigned short len, code; void *buf; void *ret; unsigned int end; } item1;

/* ---- channel state, as in TinySSH channel.c */

int channel_open(const char *user, crypto_uint32 id, crypto_uint32 remotewindow,
                 crypto_uint32 maxpacket, crypto_uint32 *localwindow) {
    if (channel.maxpacket != 0) return 0;
    if (channel.pid != 0) return 0;
    if (!localwindow || !maxpacket || !remotewindow) bug_inval();
    if (!str_copyn(channel.user, sizeof channel.user, user)) bug_nomem();
    channel.id = id;
    channel.maxpacket = maxpacket;
    channel.remotewindow = remotewindow;
    channel.localwindow = *localwindow = CHANNEL_BUFSIZE;
    channel.len0 = 0;
    channel.remoteeof = 0;
    channel.flagclosed = 0;
    channel.flagterminal = 0;
    channel.a = 80;
    channel.b = 24;
    return 1;
}

int channel_openterminal(const char *name, crypto_uint32 a, crypto_uint32 b,
                         crypto_uint32 x, crypto_uint32 y) {
    if (channel.maxpacket == 0) bug_proto();
    if (channel.pid != 0) bug_proto();
    if (!str_copyn(channel.termname, sizeof channel.termname, name)) bug_nomem();
    channel.flagterminal = 1;
    channel.a = a ? a : 80;
    channel.b = b ? b : 24;
    channel.x = x;
    channel.y = y;
    return 1;
}

/* width / page length of the FTA device (start and window-change) */
static void setsize(void) {
    struct dsc$descriptor_s d;
    unsigned short ch = 0, iosb[4];
    unsigned int chars[3];
    d.dsc$b_dtype = DSC$K_DTYPE_T;
    d.dsc$b_class = DSC$K_CLASS_S;
    d.dsc$a_pointer = devnam;
    d.dsc$w_length = strlen(devnam);
    if (!(sys$assign(&d, &ch, 0, 0) & 1)) return;
    if (sys$qiow(0, ch, IO$_SENSEMODE, (void *) iosb, 0, 0, chars, 12, 0, 0, 0, 0) & 1) {
        unsigned int w = channel.a > 511 ? 511 : channel.a;
        unsigned int l = channel.b > 255 ? 255 : channel.b;
        /* byte 0 class, byte 1 type, word 1 width; longword 1: chars + length in top byte */
        chars[0] = (chars[0] & 0x0000ffff) | (w << 16);
        chars[0] = (chars[0] & 0xffff00ff) | (TT$_VT100 << 8);
        chars[1] = (chars[1] & 0x00ffffff) | (l << 24);
        chars[1] |= TT$M_SCOPE | TT$M_LOWER;
        chars[2] |= TT2$M_ANSICRT | TT2$M_DECCRT | TT2$M_AVO;
        sys$qiow(0, ch, IO$_SETMODE, (void *) iosb, 0, 0, chars, 12, 0, 0, 0, 0);
    }
    sys$dassgn(ch);
}

void channel_ptyresize(crypto_uint32 a, crypto_uint32 b, crypto_uint32 x, crypto_uint32 y) {
    if (channel.maxpacket == 0) bug_proto();
    channel.a = a ? a : channel.a;
    channel.b = b ? b : channel.b;
    channel.x = x;
    channel.y = y;
    if (mode == MODE_SHELL && channel.pid > 0) setsize();
}

int channel_env(const char *x, const char *y) {
    (void) x;
    (void) y;
    if (channel.pid != 0) bug_proto();
    return 1; /* accepted, not passed on (LOGINOUT builds the environment) */
}

/* ---- process creation */

static unsigned int devunit(unsigned short chan) {
    unsigned int unit = 0; /* DVI$_UNIT is a longword item */
    item1 it;
    it.len = 4;
    it.code = DVI$_UNIT;
    it.buf = &unit;
    it.ret = 0;
    it.end = 0;
    sys$getdviw(0, chan, 0, (void *) &it, 0, 0, 0, 0);
    return unit;
}

/*
 * Make the session user the owner of a device we created (pseudo-terminal,
 * mailboxes): the worker runs as SYSTEM, and LOGINOUT running as a user
 * outside the system UIC groups could not open them (%RMS-E-PRV).
 */
static int setowner(const char *dev) {
    struct dsc$descriptor_s cls, obj;
    struct { unsigned short len, code; void *buf; void *ret; unsigned int end; } it;
    unsigned int owner = vmssh_account.uic;
    int st;
    cls.dsc$b_dtype = obj.dsc$b_dtype = DSC$K_DTYPE_T;
    cls.dsc$b_class = obj.dsc$b_class = DSC$K_CLASS_S;
    cls.dsc$a_pointer = "DEVICE";
    cls.dsc$w_length = 6;
    obj.dsc$a_pointer = (char *) dev;
    obj.dsc$w_length = (unsigned short) strlen(dev);
    it.len = 4;
    it.code = OSS$_OWNER;
    it.buf = &owner;
    it.ret = 0;
    it.end = 0;
    st = sys$set_security(&cls, &obj, 0, 0, (void *) &it, 0, 0);
    if (!(st & 1)) {
        char m[96];
        sprintf(m, "%s, status %%X%08X", dev, st);
        log_w2("session: cannot give the device to the user: ", m);
        return 0;
    }
    return 1;
}

static int mailbox(unsigned short *chan, unsigned int maxmsg, unsigned int bufquo,
                   unsigned int *unit) {
    if (!(sys$crembx(0, chan, maxmsg, bufquo, 0, 0, 0, 0) & 1)) return 0;
    *unit = devunit(*chan);
    return *unit != 0;
}

static void startexitwait(void) {
    termiosb[0] = 0;
    sys$clref(IO_EFN_EXIT);
    sys$qio(IO_EFN_EXIT, termchan, IO$_READVBLK, (void *) termiosb, 0, 0,
            accmsg, sizeof accmsg, 0, 0, 0, 0);
}

/* swap the process username in kernel mode (12 blank-padded chars) */
static int swapuser(char *newname, char *oldname) {
    unsigned int args[3];
    args[0] = 2;
    args[1] = (unsigned int) newname;
    args[2] = (unsigned int) oldname;
    return sys$cmkrnl(VMSSH_SET_USERNAME, args);
}

static void dsc(struct dsc$descriptor_s *d, const char *s) {
    d->dsc$b_dtype = DSC$K_DTYPE_T;
    d->dsc$b_class = DSC$K_CLASS_S;
    d->dsc$a_pointer = (char *) s;
    d->dsc$w_length = (unsigned short) strlen(s);
}

/* LOGINOUT as the authenticated user; returns the PID or 0 */
static unsigned int launch(const char *in, const char *out, const char *name,
                           unsigned int flags) {
    struct dsc$descriptor_s img, din, dout, prc;
    char newname[12], oldname[12];
    unsigned int pid = 0, termunit;
    int i, st;

    if (!mailbox(&termchan, TERMMSG, 2 * TERMMSG, &termunit)) {
        log_w1("session: cannot create termination mailbox");
        return 0;
    }
    dsc(&img, "SYS$SYSTEM:LOGINOUT.EXE");
    dsc(&din, in);
    dsc(&dout, out);
    dsc(&prc, name);
    memset(newname, ' ', 12);
    for (i = 0; vmssh_account.username[i] && i < 12; ++i) newname[i] = vmssh_account.username[i];

    st = swapuser(newname, oldname);
    if (!(st & 1)) {
        log_w1("session: username swap failed (needs CMKRNL)");
        return 0;
    }
    st = sys$creprc(&pid, &img, &din, &dout, &dout, 0, 0, &prc, 4, vmssh_account.uic,
                    termunit, flags);
    swapuser(oldname, 0);
    if (!(st & 1)) {
        log_w1("session: $CREPRC LOGINOUT failed");
        return 0;
    }
    exited = 0;
    startexitwait();
    return pid;
}

static void startread(void);

static int startshell(void) {
    unsigned int retadr[2], pid;
    unsigned short devlen = 0;
    item1 it;
    char pname[16];

    if (!(sys$expreg(4, (void *) retadr, 0, 0) & 1)) return 0;
    ptdrange[0] = retadr[0];
    ptdrange[1] = retadr[1];
    ptdr = (unsigned char *) retadr[0];
    ptdw = ptdr + 2 * PAGE;
    if (!(ptd$create(&ptdchan, 0, 0, 0, 0, 0, 0, ptdrange) & 1)) {
        log_w1("session: PTD$CREATE failed");
        return 0;
    }
    it.len = sizeof devnam - 1;
    it.code = DVI$_DEVNAM;
    it.buf = devnam;
    it.ret = &devlen;
    it.end = 0;
    sys$getdviw(0, ptdchan, 0, (void *) &it, 0, 0, 0, 0);
    devnam[devlen] = 0;
    setsize();
    if (!setowner(devnam)) return 0;

    sprintf(pname, "SSH_%.11s", devnam[0] == '_' ? devnam + 1 : devnam);
    if (pname[strlen(pname) - 1] == ':') pname[strlen(pname) - 1] = 0;

    mode = MODE_SHELL;
    pid = launch(devnam, devnam, pname, PRC$M_DETACH | PRC$M_INTER | PRC$M_NOPASSWORD);
    if (!pid) return 0;
    channel.pid = (long) pid;
    startread();
    {
        char m[64];
        sprintf(m, "%s pid %08X", devnam, pid);
        log_i4("session: ", vmssh_account.username, " shell on ", m);
    }
    return 1;
}

/* write the command procedure for "cmd"; owned by the user, owner read only */
static int writecom(const char *cmd, unsigned int inunit) {
    FILE *f;
    const char *p;
    unsigned int me = (unsigned int) getpid();

    sprintf(comfile, "%sSSH_X%08X.COM", TMPDIR, me);
    f = fopen(comfile, "w", "rfm=var", "rat=cr");
    if (!f) {
        log_w2("session: cannot create ", comfile);
        return 0;
    }
    {   /* random marker for the status line */
        unsigned char r[8];
        int i;
        randombytes(r, sizeof r);
        strcpy(marker, "VMSSH-EXIT-");
        for (i = 0; i < 8; ++i) sprintf(marker + 11 + 2 * i, "%02X", r[i]);
        strcat(marker, " ");
    }
    /* turn verify off without echoing this line (LOGIN.COM may SET VERIFY) */
    fprintf(f, "$ VMSSH_V = 'F$VERIFY(0)'\n");
    fprintf(f, "$ SET NOON\n");
    fprintf(f, "$ DEFINE/USER_MODE/NOLOG SYS$INPUT _MBA%u:\n", inunit);
    /* each line of the command becomes a DCL command line */
    p = cmd;
    while (*p) {
        const char *e = p;
        while (*e && *e != '\n' && *e != '\r') ++e;
        if (e > p) fprintf(f, "%s%.*s\n", *p == '$' ? "" : "$ ", (int) (e - p), p);
        p = e;
        while (*p == '\n' || *p == '\r') ++p;
    }
    fprintf(f, "$ VMSSH_STATUS = $STATUS\n");
    fprintf(f, "$ WRITE SYS$OUTPUT \"%s''VMSSH_STATUS'\"\n", marker);
    fprintf(f, "$ STOP/IDENTIFICATION=0\n");
    if (fclose(f) != 0) return 0;
    chown(comfile, vmssh_account.uic & 0xffff, vmssh_account.uic >> 16);
    chmod(comfile, 0400);
    return 1;
}

static int startexec(const char *cmd) {
    unsigned int outunit, inunit, pid;
    char out[32], pname[16];

    if (!mailbox(&outchan, OMSG, 8 * OMSG, &outunit)) return 0;
    if (!mailbox(&inchan, IMSG, 8 * IMSG, &inunit)) return 0;
    if (!writecom(cmd, inunit)) return 0;
    sprintf(out, "_MBA%u:", outunit);
    {
        char in[32];
        sprintf(in, "_MBA%u:", inunit);
        if (!setowner(out) || !setowner(in)) {
            remove(comfile);
            return 0;
        }
    }
    sprintf(pname, "SSH_X%08X", (unsigned int) getpid());

    mode = MODE_EXEC;
    drained = 0;
    ineofsent = 0;
    sawmarker = 0;
    pid = launch(comfile, out, pname, PRC$M_DETACH);
    if (!pid) {
        remove(comfile);
        return 0;
    }
    channel.pid = (long) pid;
    startread();
    {
        char m[16];
        sprintf(m, "%08X", pid);
        log_i6("session: ", vmssh_account.username, " command, pid ", m, ": ", cmd);
    }
    return 1;
}

/* SFTP: VMSSHD_SFTP.EXE as the user, raw data over two mailboxes */
static int startsftp(void) {
    unsigned int outunit, inunit, pid;
    char pname[16];
    FILE *f;

    if (!mailbox(&outchan, BMSG, 4 * BMSG, &outunit)) return 0;
    if (!mailbox(&inchan, BMSG, 4 * BMSG, &inunit)) return 0;
    sprintf(comfile, "%sSSH_X%08X.COM", TMPDIR, (unsigned int) getpid());
    f = fopen(comfile, "w", "rfm=var", "rat=cr");
    if (!f) {
        log_w2("session: cannot create ", comfile);
        return 0;
    }
    fprintf(f, "$ VMSSH_V = 'F$VERIFY(0)'\n");
    fprintf(f, "$ SET NOON\n");
    fprintf(f, "$ DEFINE/USER_MODE/NOLOG VMSSH_SFTP_IN _MBA%u:\n", inunit);
    fprintf(f, "$ DEFINE/USER_MODE/NOLOG VMSSH_SFTP_OUT _MBA%u:\n", outunit);
    fprintf(f, "$ RUN %s\n", SFTPIMAGE);
    fprintf(f, "$ STOP/IDENTIFICATION=0\n");
    if (fclose(f) != 0) return 0;
    chown(comfile, vmssh_account.uic & 0xffff, vmssh_account.uic >> 16);
    chmod(comfile, 0400);
    {
        char in[32], out[32];
        sprintf(in, "_MBA%u:", inunit);
        sprintf(out, "_MBA%u:", outunit);
        if (!setowner(out) || !setowner(in)) {
            remove(comfile);
            return 0;
        }
    }
    sprintf(pname, "SSH_X%08X", (unsigned int) getpid());
    mode = MODE_EXEC;
    binary = 1;
    drained = 0;
    ineofsent = 0;
    sawmarker = 0;
    pid = launch(comfile, "NL:", pname, PRC$M_DETACH);
    if (!pid) {
        remove(comfile);
        return 0;
    }
    channel.pid = (long) pid;
    startread();
    {
        char m[16];
        sprintf(m, "%08X", pid);
        log_i4("session: ", vmssh_account.username, " sftp, pid ", m);
    }
    return 1;
}

int channel_exec(const char *cmd) {
    int ok;
    if (channel.maxpacket == 0) bug_proto();
    if (channel.pid != 0) bug_proto();
    if (!vmssh_account_ok) {
        log_w1("session: no authenticated account");
        return 0;
    }
    if (cmd && !strcmp(cmd, VMSSH_SFTP_SUBSYSTEM)) ok = startsftp();
    else ok = cmd ? startexec(cmd) : startshell();
    if (!ok) {
        channel.pid = -1;
        return 0;
    }
    if (channel.remoteeof) channel_puteof();
    return 1;
}

/* ---- client data to the session */

void channel_put(unsigned char *buf, long len) {
    if (channel.maxpacket == 0) bug_proto();
    if (!buf || len < 0) bug_inval();
    if ((crypto_uint32) len > channel.localwindow) bug_proto();
    channel.localwindow -= len;
    /* no session (yet): a client may pipeline data behind a request that
       is then refused (e.g. sftp's subsystem request); discard it */
    if (channel.pid <= 0 || exited || channel.remoteeof) return;
    if (channel.len0 + len > CHANNEL_BUFSIZE) bug_nomem();
    byte_copy(channel.buf0 + channel.len0, len, buf);
    channel.len0 += len;
}

void channel_putextended(long len) {
    if (channel.maxpacket == 0) bug_proto();
    if (len < 0 || (crypto_uint32) len > channel.localwindow) bug_proto();
    channel.localwindow -= len;
}

void channel_puteof(void) {
    if (channel.maxpacket == 0) bug_proto();
    channel.remoteeof = 1;
}

void channel_close(void) {
    if (channel.maxpacket == 0) bug_proto();
    channel.flagclosed = 1;
    channel.remoteeof = 1;
    if (channel.pid > 0 && !exited) sys$delprc((unsigned int *) &channel.pid, 0);
    if (channel.pid == 0) channel.pid = -1;
}

/* exec: is there a whole record (or the end) to pass on? */
static long execrecord(void) {
    long i;
    if (binary) return channel.len0 > BMSG ? BMSG : channel.len0;
    for (i = 0; i < channel.len0; ++i)
        if (channel.buf0[i] == '\n') return i + 1;
    if (channel.len0 >= IMSG) return IMSG;
    if (channel.remoteeof && channel.len0 > 0) return channel.len0;
    return 0;
}

int channel_writeisready(void) {
    if (channel.pid <= 0 || exited) return 0;
    if (mode == MODE_SHELL) return channel.len0 > 0;
    if (mode == MODE_EXEC) {
        if (inblocked) return 0;
        if (execrecord() > 0) return 1;
        return channel.remoteeof && !ineofsent;
    }
    return 0;
}

static int writeshell(void) {
    long n = channel.len0 > WDATA ? WDATA : channel.len0;
    unsigned short st;
    byte_copy(ptdw + 4, n, channel.buf0);
    if (!(ptd$write(ptdchan, 0, 0, ptdw, (unsigned short) n, 0, 0) & 1)) return 1;
    st = *(unsigned short *) ptdw;
    if (st == SS$_DATAOVERUN || st == SS$_DATALOST)
        n = *(unsigned short *) (ptdw + 2); /* typeahead full: rest later */
    else if (!(st & 1))
        return 1;
    byte_copy(channel.buf0, channel.len0 - n, channel.buf0 + n);
    channel.len0 -= n;
    return 1;
}

static int writeexec(void) {
    unsigned short iosb[4];
    long n, m;
    int st;
    while ((n = execrecord()) > 0) {
        m = n;
        if (!binary && m > 0 && channel.buf0[m - 1] == '\n') --m;
        if (!binary && m > 0 && channel.buf0[m - 1] == '\r') --m;
        st = sys$qiow(0, inchan, IO$_WRITEVBLK | IO$M_NOW, (void *) iosb, 0, 0,
                      channel.buf0, m, 0, 0, 0, 0);
        if (st & 1) st = iosb[0];
        if (st == SS$_MBFULL) {
            inblocked = 1;
            return 1;
        }
        byte_copy(channel.buf0, channel.len0 - n, channel.buf0 + n);
        channel.len0 -= n;
    }
    if (channel.remoteeof && channel.len0 == 0 && !ineofsent) {
        st = sys$qiow(0, inchan, IO$_WRITEOF | IO$M_NOW, (void *) iosb, 0, 0, 0, 0, 0, 0, 0, 0);
        if (st & 1) st = iosb[0];
        if (st == SS$_MBFULL) {
            inblocked = 1;
            return 1;
        }
        ineofsent = 1;
    }
    return 1;
}

int channel_write(void) {
    if (!channel_writeisready()) return 1;
    if (mode == MODE_SHELL) return writeshell();
    return writeexec();
}

void channel_writehangup(void) { channel.len0 = 0; }

/* ---- session output to the client */

static void startread(void) {
    if (reading || channel.pid <= 0) return;
    if (mode == MODE_SHELL) {
        if (exited) return;
        sys$clref(IO_EFN_PTD);
        if (!(ptd$read(IO_EFN_PTD, ptdchan, 0, 0, ptdr, RDATA) & 1)) return;
        reading = 1;
    } else if (mode == MODE_EXEC) {
        if (drained) return;
        oiosb[0] = 0;
        sys$clref(IO_EFN_PTD);
        if (!(sys$qio(IO_EFN_PTD, outchan, IO$_READVBLK, (void *) oiosb, 0, 0,
                      obuf, binary ? BMSG : OMSG, 0, 0, 0, 0) & 1))
            return;
        reading = 1;
    }
}

/* exec: one output record (status st, n bytes in obuf) -> rdata */
static void execrecordout(unsigned short st, unsigned short n) {
    unsigned long ml = strlen(marker);
    if (binary) {
        if (st & 1) {
            rdata = obuf;
            rpos = 0;
            rlen = n;
        }
        return;
    }
    if ((st & 1) && n > ml && !memcmp(obuf, marker, ml)) {
        /* the status line: keep the status, do not forward */
        /* DCL substitutes $STATUS as "%Xhhhhhhhh"; accept decimal too */
        unsigned long v = 0;
        unsigned short i = (unsigned short) ml;
        if (i + 1 < n && obuf[i] == '%' && (obuf[i + 1] | 32) == 'x') {
            for (i += 2; i < n && isxdigit(obuf[i]); ++i)
                v = v * 16 + (isdigit(obuf[i]) ? obuf[i] - '0' : (obuf[i] | 32) - 'a' + 10);
        } else
            for (; i < n && isdigit(obuf[i]); ++i) v = v * 10 + (obuf[i] - '0');
        markerstatus = (unsigned int) v;
        sawmarker = 1;
        return;
    }
    if (st & 1) {
        obuf[n] = '\n';
        rdata = obuf;
        rpos = 0;
        rlen = n + 1;
    }
    /* SS$_ENDOFFILE (writer closed) and errors carry no data */
}

static void collect(void) {
    unsigned int state;
    if (reading) {
        if (sys$readef(IO_EFN_PTD, &state) != SS$_WASSET) return;
        if (mode == MODE_EXEC && oiosb[0] == 0) return; /* flag shared, not ours */
        reading = 0;
        if (mode == MODE_SHELL) {
            unsigned short st = *(unsigned short *) ptdr;
            rdata = ptdr + 4;
            rpos = 0;
            rlen = (st & 1) ? *(unsigned short *) (ptdr + 2) : 0;
        } else
            execrecordout(oiosb[0], oiosb[1]);
        return;
    }
    if (mode == MODE_EXEC && exited && !drained && rpos >= rlen) {
        /* process gone: take what is left in the mailbox without waiting */
        unsigned short iosb[4];
        int st = sys$qiow(0, outchan, IO$_READVBLK | IO$M_NOW, (void *) iosb, 0, 0,
                          obuf, binary ? BMSG : OMSG, 0, 0, 0, 0);
        if (st & 1) st = iosb[0];
        if (st & 1) execrecordout((unsigned short) st, iosb[1]);
        else if (st != SS$_ENDOFFILE || iosb[1] == 0) drained = 1;
    }
}

static void checkexit(void);

int channel_readisready(void) {
    if (channel.maxpacket == 0 || channel.pid <= 0) return 0;
    inblocked = 0; /* retry the input mailbox on every round */
    checkexit();
    collect();
    if (rpos < rlen) return channel.flagclosed || channel.remotewindow > 0;
    startread();
    return 0;
}

long channel_read(unsigned char *buf, long len) {
    long r;
    if (channel.maxpacket == 0) bug_proto();
    if (!buf || len < 0) bug_inval();
    collect();
    if (rpos >= rlen) {
        startread();
        return 0;
    }
    if (!channel.flagclosed && channel.remotewindow == 0) return 0;
    r = rlen - rpos;
    if (r > len) r = len;
    if (!channel.flagclosed && r > (long) channel.remotewindow) r = channel.remotewindow;
    byte_copy(buf, r, rdata + rpos);
    rpos += r;
    if (rpos >= rlen) startread();
    if (channel.flagclosed) return 0;
    channel.remotewindow -= r;
    return r;
}

/* stdout and stderr are merged (DCL writes errors to both) */
int channel_extendedreadisready(void) { return 0; }
long channel_extendedread(unsigned char *buf, long len) { (void) buf; (void) len; return 0; }

/* ---- end of session */

static void checkexit(void) {
    unsigned int state;
    if (exited || channel.pid <= 0) return;
    if (sys$readef(IO_EFN_EXIT, &state) != SS$_WASSET) return;
    if (termiosb[0] == 0) return;
    /* the final status is only known if the whole message was read */
    exitstatus = (termiosb[0] & 1) ? *(unsigned int *) (accmsg + 4) /* ACC$L_FINALSTS */
                                   : SS$_NORMAL;
    exited = 1;
    if (mode == MODE_EXEC) {
        if (reading) {
            /* stop the blocking read; remaining records are drained with IO$M_NOW */
            sys$cancel(outchan);
            sys$waitfr(IO_EFN_PTD);
            reading = 0;
            execrecordout(oiosb[0], oiosb[1]);
        }
        remove(comfile);
    }
    {
        char m[16];
        sprintf(m, "%%X%08X", exitstatus);
        log_i4("session: ended for ", vmssh_account.username, ", status ", m);
    }
}

int channel_iseof(void) {
    if (channel.pid < 0) return 1;
    if (channel.pid == 0) return 0;
    checkexit();
    collect();
    if (!exited || rpos < rlen) return 0;
    return mode != MODE_EXEC || drained;
}

int channel_waitnohang(int *s, int *e) {
    unsigned int st;
    if (!channel_iseof()) return 0;
    st = (mode == MODE_EXEC && sawmarker) ? markerstatus : exitstatus;
    *s = 0;
    *e = (st & 1) ? 0 : 1;
    return 1;
}

/* ---- accessors as in TinySSH channel.c */

int channel_getfd0(void) { return -1; }
int channel_getfd1(void) { return -1; }
int channel_getfd2(void) { return -1; }
long channel_getlen0(void) { return channel.len0; }
crypto_uint32 channel_getid(void) { return channel.id; }
crypto_uint32 channel_getlocalwindow(void) { return channel.localwindow; }

void channel_incrementremotewindow(crypto_uint32 x) {
    if (channel.maxpacket == 0) bug_proto();
    channel.remotewindow += x;
    if (channel.remotewindow < x) bug_proto();
}

void channel_incrementlocalwindow(crypto_uint32 x) {
    if (channel.maxpacket == 0) bug_proto();
    channel.localwindow += x;
    if (channel.localwindow < x) bug_proto();
}

void channel_init(void) {
    memset(&channel, 0, sizeof channel);
    channel.fd0 = channel.fd1 = channel.fd2 = -1;
    channel.master = channel.slave = -1;
}

void channel_purge(void) {
    if (channel.pid > 0 && !exited) sys$delprc((unsigned int *) &channel.pid, 0);
    if (ptdchan) ptd$delete(ptdchan);
    ptdchan = 0;
    if (mode == MODE_EXEC && comfile[0]) remove(comfile);
    memset(channel.buf0, 0, sizeof channel.buf0);
}

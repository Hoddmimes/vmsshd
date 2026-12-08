/*
 * VMSSHD_SERVER - the VMSSH daemon.
 *
 * Runs as a detached process (VMSSHD_STARTUP.COM START), listens on the
 * configured PORT (MultiNet socket library, or the C RTL sockets on UCX
 * when built with VMSSH_UCX) and, for every
 * connection, creates a worker process running VMSSHD.EXE with the
 * connection's INETn: device as SYS$INPUT - the same hand-over the
 * MultiNet master server uses for "Run Program" services, so the worker
 * is unchanged.
 *
 *   - MAX_SESSIONS is checked before a worker is created (workers rename
 *     themselves VMSSHD_<pid>; this process is called VMSSHD).
 *   - The daemon keeps its channel to a new connection until the worker
 *     has assigned its own (device reference count), then deassigns it
 *     with $DASSGN, which does not close the connection.
 *   - VMSSHD.CONFIG is read at start (PORT) and for every connection
 *     (MAX_SESSIONS); a configuration error refuses connections.
 *
 * Compiled with /PREFIX=(ALL,EXCEPT=(socket,bind,...)): the socket calls
 * must come from MULTINET_SOCKET_LIBRARY, everything else from DECC$SHR.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <descrip.h>
#include <ssdef.h>
#include <dvidef.h>
#include <jpidef.h>
#include <pqldef.h>
#include <prcdef.h>
#include <starlet.h>
#include <lib$routines.h>
#ifdef VMSSH_UCX
#include <unixio.h>
#include <socket.h>
#include <in.h>
#include <inet.h>
typedef int conn_t;
#define CONN_BAD(c) ((c) < 0)
#define CONN_CHAN(c) ((unsigned short) decc$get_sdc(c))
#define conn_write(c, b, n) send((c), (b), (n), 0)
#define conn_close(c) close(c)
static void conn_release(conn_t c) {
    sys$dassgn(CONN_CHAN(c));
    (void) close(c); /* channel already gone: frees the descriptor only */
}
#else
#include "multinet_root:[multinet.include.sys]types.h"
#include "multinet_root:[multinet.include.sys]socket.h"
#include "multinet_root:[multinet.include.netinet]in.h"
#include "multinet_root:[multinet.include.arpa]inet.h"
typedef unsigned short conn_t;
#define CONN_BAD(c) ((short) (c) < 0)
#define CONN_CHAN(c) (c)
#define conn_write(c, b, n) socket_write((c), (b), (n))
#define conn_close(c) socket_close(c)
#define conn_release(c) sys$dassgn(c) /* not socket_close: the worker owns it */
#endif
#include "config.h"

#define CONFIGFILE "SYS$SYSDEVICE:[VMSSH]VMSSHD.CONFIG"
#define WORKER "SYS$SYSDEVICE:[VMSSH]VMSSHD.EXE"
#define LOGDEFAULT "SYS$SYSDEVICE:[VMSSH]VMSSHD.LOG"

static unsigned int mypid = 0;

/* same log file and format as the workers (log_vms.c) */
static void logline(const char *level, const char *msg) {
    char t[24];
    struct dsc$descriptor_s d;
    unsigned short tl = 0;
    const char *fn = getenv("VMSSHD_LOG");
    FILE *f;
    d.dsc$b_dtype = DSC$K_DTYPE_T;
    d.dsc$b_class = DSC$K_CLASS_S;
    d.dsc$a_pointer = t;
    d.dsc$w_length = 23;
    sys$asctim(&tl, &d, 0, 0);
    t[tl > 20 ? 20 : tl] = 0;
    f = fopen(fn ? fn : LOGDEFAULT, "a", "shr=put", "ctx=rec");
    if (!f) f = stderr;
    fprintf(f, "%s %08X vmsshd-server: %s: %s\n", t, mypid, level, msg);
    if (f != stderr) fclose(f);
}

static int readconfig(struct config *c) {
    const char *cf = getenv("VMSSHD_CONFIG"), *why;
    char m[300];
    int line, r;
    if (!cf) cf = CONFIGFILE;
    r = config_read(c, cf, &line, &why);
    if (r < 0) {
        sprintf(m, "configuration error: %.200s line %d: %.60s", cf, line, why);
        logline("fatal", m);
        return -1;
    }
    return 0;
}

/* count worker processes (named VMSSHD_<pid>) */
static unsigned int sessions(void) {
    char pname[16];
    unsigned short nl;
    unsigned int ctx = 0xffffffff, pid, n = 0;
    struct { unsigned short len, code; void *buf; void *ret; } it[3];
    int st;
    it[0].len = sizeof pname - 1; it[0].code = JPI$_PRCNAM; it[0].buf = pname; it[0].ret = &nl;
    it[1].len = 4; it[1].code = JPI$_PID; it[1].buf = &pid; it[1].ret = 0;
    memset(&it[2], 0, sizeof it[2]);
    for (;;) {
        nl = 0;
        st = sys$getjpiw(0, &ctx, 0, (void *) it, 0, 0, 0);
        if (st == SS$_NOMOREPROC) break;
        if (!(st & 1)) continue;
        if (nl >= 7 && !memcmp(pname, "VMSSHD_", 7)) ++n;
    }
    return n;
}

static void devname(unsigned short chan, char *out, int max) {
    unsigned short l = 0;
    struct { unsigned short len, code; void *buf; void *ret; unsigned int end; } it;
    it.len = (unsigned short) (max - 1);
    it.code = DVI$_DEVNAM;
    it.buf = out;
    it.ret = &l;
    it.end = 0;
    sys$getdviw(0, chan, 0, (void *) &it, 0, 0, 0, 0);
    out[l] = 0;
}

static unsigned int refcount(unsigned short chan) {
    unsigned int n = 0;
    struct { unsigned short len, code; void *buf; void *ret; unsigned int end; } it;
    it.len = 4;
    it.code = DVI$_REFCNT;
    it.buf = &n;
    it.ret = 0;
    it.end = 0;
    sys$getdviw(0, chan, 0, (void *) &it, 0, 0, 0, 0);
    return n;
}

/* quotas for a worker (it holds session mailboxes and $QIOs) */
static struct {
    unsigned char type;
    unsigned int value;
} quotas[] = {
    {PQL$_ASTLM, 100},  {PQL$_BIOLM, 100},   {PQL$_BYTLM, 100000}, {PQL$_CPULM, 0},
    {PQL$_DIOLM, 100},  {PQL$_FILLM, 100},   {PQL$_PGFLQUOTA, 60000},
    {PQL$_PRCLM, 10},   {PQL$_TQELM, 50},    {PQL$_WSDEFAULT, 1024},
    {PQL$_WSQUOTA, 4096}, {PQL$_WSEXTENT, 8192}, {PQL$_ENQLM, 300},
    {PQL$_LISTEND, 0}};

/* pack the quota list as $CREPRC wants it: byte type + longword value */
static unsigned char quotalist[sizeof quotas / sizeof quotas[0] * 5];

static void packquotas(void) {
    unsigned int i, p = 0;
    for (i = 0; i < sizeof quotas / sizeof quotas[0]; ++i) {
        quotalist[p++] = quotas[i].type;
        memcpy(quotalist + p, &quotas[i].value, 4);
        p += 4;
    }
}

static int startworker(const char *dev, unsigned int *pid) {
    struct dsc$descriptor_s img, in, nl;
    img.dsc$b_dtype = in.dsc$b_dtype = nl.dsc$b_dtype = DSC$K_DTYPE_T;
    img.dsc$b_class = in.dsc$b_class = nl.dsc$b_class = DSC$K_CLASS_S;
    img.dsc$a_pointer = WORKER;
    img.dsc$w_length = strlen(WORKER);
    in.dsc$a_pointer = (char *) dev;
    in.dsc$w_length = strlen(dev);
    nl.dsc$a_pointer = "NL:";
    nl.dsc$w_length = 3;
    /* same privileges and UIC as this process (SYSTEM); detached */
    return sys$creprc(pid, &img, &in, &nl, &nl, 0, (void *) quotalist, 0, 4, 0, 0,
                      PRC$M_DETACH);
}

int main(void) {
    struct config c;
    struct sockaddr_in sin, peer;
    conn_t s, vs;
    int on = 1, n, st, i;
    unsigned int pid;
    char dev[64], m[200];
    int code = JPI$_PID;
    float wait1 = 1.0f, wait01 = 0.1f;

    lib$getjpi(&code, 0, 0, &mypid, 0, 0);
    packquotas();
    if (readconfig(&c) != 0) return SS$_ABORT;

    s = socket(AF_INET, SOCK_STREAM, 0);
    if (CONN_BAD(s)) { logline("fatal", "socket() failed"); return SS$_ABORT; }
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (char *) &on, sizeof on);
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = INADDR_ANY;
    sin.sin_port = htons((unsigned short) c.port);
    if (bind(s, (struct sockaddr *) &sin, sizeof sin) < 0) {
        sprintf(m, "cannot listen on port %u (bind failed: in use?)", c.port);
        logline("fatal", m);
        return SS$_ABORT;
    }
    if (listen(s, 10) < 0) { logline("fatal", "listen() failed"); return SS$_ABORT; }
    sprintf(m, "listening on port %u, MAX_SESSIONS %u", c.port, c.max_sessions);
    logline("info", m);

    for (;;) {
        n = sizeof peer;
        vs = accept(s, (struct sockaddr *) &peer, (void *) &n);
        if (CONN_BAD(vs)) {
            logline("warning", "accept() failed");
            lib$wait(&wait1);
            continue;
        }
        devname(CONN_CHAN(vs), dev, sizeof dev);

        /* configuration and session limit for this connection */
        if (readconfig(&c) != 0) {
            conn_close(vs);
            continue;
        }
        if (sessions() >= c.max_sessions) {
            static const char busy[] = "SSH-2.0-VMSSH too many sessions, try again later\r\n";
            sprintf(m, "too many sessions (MAX_SESSIONS %u), connection from %s refused",
                    c.max_sessions, inet_ntoa(peer.sin_addr));
            logline("warning", m);
            conn_write(vs, (char *) busy, sizeof busy - 1);
            conn_close(vs);
            continue;
        }

        st = startworker(dev, &pid);
        if (!(st & 1)) {
            sprintf(m, "cannot create worker for %s (%%X%08X)", inet_ntoa(peer.sin_addr), st);
            logline("warning", m);
            conn_close(vs);
            continue;
        }
        /* keep our channel until the worker has its own, at most ~30 s */
        for (i = 0; i < 300 && refcount(CONN_CHAN(vs)) < 2; ++i) lib$wait(&wait01);
        if (refcount(CONN_CHAN(vs)) < 2) {
            sprintf(m, "worker %08X did not take connection %s", pid, dev);
            logline("warning", m);
            conn_close(vs);
            continue;
        }
        conn_release(vs); /* the worker owns the connection now */
        sprintf(m, "connection from %s:%u -> worker %08X on %s", inet_ntoa(peer.sin_addr),
                ntohs(peer.sin_port), pid, dev);
        logline("info", m);
    }
}

/*
 * VMSSH: network I/O for the protocol layer on VMS (replaces TinySSH's
 * packet_recv.c, packet_send.c, packet_getall(), getln() and writeall()
 * on file descriptors 0 and 1).
 *
 * One asynchronous read is kept outstanding on the connection into a
 * staging buffer; it completes on event flag IO_EFN_NET, which the main
 * loop waits on together with the session and the timer.  getln() (the
 * version line), packet_recv() and the blocking packet_getall() all take
 * their input from the staging buffer, so nothing is read past a line.
 */
#include <string.h>
#include <ssdef.h>
#include <starlet.h>
#include "e.h"
#include "buf.h"
#include "purge.h"
#include "log.h"
#include "getln.h"
#include "writeall.h"
#include "packet.h"
#include "vmsnet.h"
#include "io_vms.h"

#define NBUF 16384

static unsigned char nbuf[NBUF];
static long npos = 0, nlen = 0; /* unconsumed data: nbuf[npos .. nlen) */
static int pending = 0;         /* async read outstanding */
static int eof = 0;             /* peer closed or error */

/* make sure a read is outstanding when the staging buffer is empty */
void io_net_arm(void) {
    if (pending || eof || npos < nlen) return;
    npos = nlen = 0;
    sys$clref(IO_EFN_NET);
    if (vmsnet_read_start(IO_EFN_NET, nbuf, NBUF) != 0) {
        log_w1("net: read start failed");
        eof = 1;
        sys$setef(IO_EFN_NET);
        return;
    }
    pending = 1;
}

/* collect a completed read; returns 1 if data or EOF is now available */
int io_net_poll(void) {
    unsigned int state;
    long r;
    if (npos < nlen || eof) return 1;
    if (!pending) return 0;
    if (sys$readef(IO_EFN_NET, &state) != SS$_WASSET) return 0;
    pending = 0;
    r = vmsnet_read_result();
    if (r <= 0) {
        if (r < 0) log_w1("net: read error");
        eof = 1;
        return 1;
    }
    npos = 0;
    nlen = r;
    return 1;
}

/* block until data or EOF; returns 1 data, 0 EOF */
static int net_wait(void) {
    for (;;) {
        io_net_arm();
        if (io_net_poll()) return npos < nlen;
        sys$waitfr(IO_EFN_NET);
    }
}

int io_net_eof(void) { return eof && npos >= nlen; }

void io_net_close(void) {
    if (pending) {
        vmsnet_read_cancel();
        sys$waitfr(IO_EFN_NET);
        pending = 0;
    }
    vmsnet_close();
}

/* ---- getln: only fd 0 (the connection) is used, for the version line */

static int getln_(int fd, void *xv, long xmax, int nul_as_newline) {
    char *x = (char *) xv;
    long xlen = 0;
    char ch;

    if (xmax < 1) { errno = EINVAL; return -1; }
    x[0] = 0;
    if (fd != 0) { errno = EBADF; return -1; }
    for (;;) {
        if (xlen >= xmax - 1) {
            x[xmax - 1] = 0;
            errno = ENOMEM;
            return -1;
        }
        if (npos >= nlen && !net_wait()) {
            x[xlen] = 0;
            return 0; /* EOF */
        }
        ch = (char) nbuf[npos++];
        if (ch == 0) {
            if (!nul_as_newline) {
                x[xlen] = 0;
                errno = EPROTO;
                return -1;
            }
            ch = '\n';
        }
        x[xlen++] = ch;
        if (ch == '\n') break;
    }
    x[xlen] = 0;
    return 1;
}

int getln(int fd, void *xv, long xmax) { return getln_(fd, xv, xmax, 0); }
int getln_nul_as_newline(int fd, void *xv, long xmax) { return getln_(fd, xv, xmax, 1); }

/* ---- writeall: fd 1 is the connection, fd 2 goes to the log */

int writeall(int fd, const void *xv, long xlen) {
    if (xlen <= 0) return 0;
    if (fd == 1) return vmsnet_write((const unsigned char *) xv, (unsigned long) xlen);
    if (fd == 2) {
        log_output((const char *) xv, (unsigned long) xlen);
        return 0;
    }
    errno = EBADF;
    return -1;
}

/* ---- packet layer receive / send */

int packet_recvisready(void) {
    return buf_ready(&packet.recvbuf, TRANSPORT_PACKET_LIMIT);
}

/* move whatever the network has delivered into packet.recvbuf */
int packet_recv(void) {
    struct buf *b = &packet.recvbuf;
    long n;

    if (b->len < PACKET_ZEROBYTES) {
        b->len = PACKET_ZEROBYTES;
        purge(b->buf, PACKET_ZEROBYTES);
    }
    if (!packet_recvisready()) return 1;
    io_net_poll();
    if (npos < nlen) {
        n = nlen - npos;
        if (n > TRANSPORT_PACKET_LIMIT) n = TRANSPORT_PACKET_LIMIT;
        memcpy(b->buf + b->len, nbuf + npos, (size_t) n);
        b->len += n;
        npos += n;
        purge(nbuf, npos);
    } else if (eof) {
        errno = ECONNRESET;
        return 0;
    }
    io_net_arm();
    return 1;
}

int packet_sendisready(void) { return packet.sendbuf.len > 0; }

int packet_send(void) { return packet_sendall(); }

int packet_sendall(void) {
    if (packet.sendbuf.len <= 0) return 1;
    if (vmsnet_write(packet.sendbuf.buf, (unsigned long) packet.sendbuf.len) != 0) return 0;
    purge(packet.sendbuf.buf, packet.sendbuf.len);
    packet.sendbuf.len = 0;
    return 1;
}

/* blocking: wait for the next whole packet (of type ch, if ch != 0) */
int packet_getall(struct buf *b, crypto_uint8 ch) {
    long before;
    buf_purge(b);
    for (;;) {
        before = packet.recvbuf.len;
        if (!packet_get(b, ch)) return 0;
        if (b->len > 0) break;
        if (before != packet.recvbuf.len) continue;
        if (npos >= nlen && !net_wait()) {
            errno = ECONNRESET;
            return 0;
        }
        if (!packet_recv()) return 0;
    }
    return 1;
}

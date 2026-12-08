/*
 * VMSSH network connection layer (see vmsnet.h).
 *
 * The connection is SYS$INPUT: an INETn: device (MultiNet) or a BGn:
 * device (UCX, built with VMSSH_UCX).  Data is $QIO IO$_READVBLK /
 * IO$_WRITEVBLK on both; they differ in how the client's address is
 * obtained and in how a closed connection is reported.
 */
#include <string.h>
#include <stdio.h>
#include <descrip.h>
#include <iodef.h>
#include <ssdef.h>
#include <starlet.h>
#include "vmsnet.h"

#ifndef VMSSH_UCX
/* from MULTINET_ROOT:[MULTINET.INCLUDE.VMS]INETIODEF.H (non-BSD44 form) */
#ifndef IO$S_FCODE
#define IO$S_FCODE 6
#endif
#define VMSNET_IO_GETPEERNAME (IO$_ACCESS | (15 << IO$S_FCODE))
#endif

/* BSD 4.3 sockaddr_in, as both MultiNet and UCX return it */
struct vmsnet_sin {
    unsigned short family;
    unsigned char port[2];   /* network order */
    unsigned char addr[4];
    unsigned char zero[8];
};

int vmsnet_status = SS$_NORMAL;

static unsigned short chan = 0;
static unsigned short riosb[4];
static int reading = 0;

int vmsnet_open(void) {
    $DESCRIPTOR(dev, "SYS$INPUT");
    vmsnet_status = sys$assign(&dev, &chan, 0, 0);
    return (vmsnet_status & 1) ? 0 : -1;
}

int vmsnet_peer(char *ip, unsigned int *port) {
    struct vmsnet_sin sin;
    unsigned short iosb[4];
#ifdef VMSSH_UCX
    /* UCX: IO$_SENSEMODE, P4 = item_list_3 receiving the remote socket name */
    struct { unsigned short len, type; void *addr; unsigned int *retlen; } il;
    unsigned int retlen = 0;
    memset(&sin, 0, sizeof sin);
    il.len = sizeof sin;
    il.type = 0;
    il.addr = &sin;
    il.retlen = &retlen;
    vmsnet_status = sys$qiow(0, chan, IO$_SENSEMODE, (void *) iosb, 0, 0,
                             0, 0, 0, &il, 0, 0);
#else
    unsigned short len = sizeof sin;
    /* MultiNet: P1 = sockaddr buffer, P2 = address of word buffer length */
    memset(&sin, 0, sizeof sin);
    vmsnet_status = sys$qiow(0, chan, VMSNET_IO_GETPEERNAME, (void *) iosb, 0, 0,
                             &sin, &len, 0, 0, 0, 0);
#endif
    if ((vmsnet_status & 1)) vmsnet_status = iosb[0];
    if (!(vmsnet_status & 1)) {
        strcpy(ip, "unknown");
        *port = 0;
        return -1;
    }
    sprintf(ip, "%u.%u.%u.%u", sin.addr[0], sin.addr[1], sin.addr[2], sin.addr[3]);
    *port = (unsigned int) sin.port[0] * 256 + sin.port[1];
    return 0;
}

int vmsnet_read_start(unsigned int efn, unsigned char *buf, unsigned long len) {
    if (len > 32767) len = 32767;
    vmsnet_status = sys$qio(efn, chan, IO$_READVBLK, (void *) riosb, 0, 0,
                            buf, len, 0, 0, 0, 0);
    reading = (vmsnet_status & 1) != 0;
    return reading ? 0 : -1;
}

long vmsnet_read_result(void) {
    reading = 0;
    vmsnet_status = riosb[0];
    /* peer closed: MultiNet reports 0 bytes with success, UCX an error status */
    if (riosb[0] == SS$_LINKDISCON || riosb[0] == SS$_LINKABORT ||
        riosb[0] == SS$_CONNECFAIL)
        return 0;
    if (!(riosb[0] & 1)) return -1;
    return (long) riosb[1]; /* 0 bytes: peer closed */
}

void vmsnet_read_cancel(void) {
    if (reading) {
        sys$cancel(chan);
        reading = 0;
    }
}

int vmsnet_write(const unsigned char *buf, unsigned long len) {
    unsigned short iosb[4];
    unsigned long n;

    while (len > 0) {
        n = len > 32767 ? 32767 : len;
        vmsnet_status = sys$qiow(0, chan, IO$_WRITEVBLK, (void *) iosb, 0, 0,
                                 (void *) buf, n, 0, 0, 0, 0);
        if (vmsnet_status & 1) vmsnet_status = iosb[0];
        if (!(vmsnet_status & 1)) return -1;
        if (iosb[1] == 0) return -1;
        buf += iosb[1];
        len -= iosb[1];
    }
    return 0;
}

void vmsnet_close(void) {
    vmsnet_read_cancel();
    if (chan) sys$dassgn(chan);
    chan = 0;
}

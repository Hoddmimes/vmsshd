/*
 * VMSSHD worker: one SSH connection, on VMS.
 *
 * Started with the connection on SYS$INPUT (an INETn: device), by the
 * MultiNet master server (Run Program service) or by the VMSSHD daemon.
 * Based on TinySSH main_tinysshd.c (Jan Mojzis, public domain); the
 * poll() loop is replaced by a $WFLOR wait on event flags:
 *   IO_EFN_NET  network read completed      (io_vms.c)
 *   IO_EFN_PTD  session output available    (channel_vms.c)
 *   IO_EFN_EXIT session process ended       (channel_vms.c)
 *   IO_EFN_TMR  timer
 *
 * Logical names: VMSSHD_CONFIG configuration file (default
 *                              SYS$SYSDEVICE:[VMSSH]VMSSHD.CONFIG)
 *                VMSSHD_KEYS   host key directory (default
 *                              SYS$SYSDEVICE:[VMSSH.KEYS])
 *                VMSSHD_DEBUG  0..4 log verbosity (default 2 = info)
 *
 * The worker renames itself VMSSHD_<pid>; MAX_SESSIONS counts those
 * processes.  LOGIN_TIMEOUT is a timer AST that ends the connection if
 * authentication has not completed in time.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ssdef.h>
#include <descrip.h>
#include <starlet.h>
#include <jpidef.h>
#include <lib$routines.h>
#include "ssh.h"
#include "e.h"
#include "buf.h"
#include "packet.h"
#include "channel.h"
#include "log.h"
#include "sshcrypto.h"
#include "global.h"
#include "die.h"
#include "hostkey.h"
#include "vmsnet.h"
#include "randombytes_vms.h"
#include "io_vms.h"
#include "subprocess.h"
#include "config.h"
#include "session_vms.h"

#define KEYDIR "SYS$SYSDEVICE:[VMSSH.KEYS]"
#define CONFIGFILE "SYS$SYSDEVICE:[VMSSH]VMSSHD.CONFIG"
#define LOGINTIMER 2 /* $SETIMR request id */

struct config vmssh_config;

static struct buf b1 = {global_bspace1, 0, sizeof global_bspace1};
static struct buf b2 = {global_bspace2, 0, sizeof global_bspace2};

static unsigned int deltasecs[2];

static void settimer(const char *t) {
    struct dsc$descriptor_s d;
    d.dsc$b_dtype = DSC$K_DTYPE_T;
    d.dsc$b_class = DSC$K_CLASS_S;
    d.dsc$a_pointer = (char *) t;
    d.dsc$w_length = strlen(t);
    sys$bintim(&d, (void *) deltasecs);
}

/* LOGIN_TIMEOUT expired (AST) */
static void logintimeout(int reqidt) {
    (void) reqidt;
    log_w1("login timeout: closing the connection");
    io_net_close();
    global_die(0);
}

/* rename this process VMSSHD_<pid> and count VMSSHD_ processes */
static unsigned int sessions(void) {
    char name[16], pname[16];
    unsigned short nl;
    unsigned int me = 0, ctx = 0xffffffff, pid, n = 0;
    struct { unsigned short len, code; void *buf; void *ret; } it[3];
    struct dsc$descriptor_s d;
    int code = JPI$_PID, st;

    lib$getjpi(&code, 0, 0, &me, 0, 0);
    sprintf(name, "VMSSHD_%08X", me);
    d.dsc$b_dtype = DSC$K_DTYPE_T;
    d.dsc$b_class = DSC$K_CLASS_S;
    d.dsc$a_pointer = name;
    d.dsc$w_length = strlen(name);
    sys$setprn(&d);

    it[0].len = sizeof pname - 1; it[0].code = JPI$_PRCNAM; it[0].buf = pname; it[0].ret = &nl;
    it[1].len = 4; it[1].code = JPI$_PID; it[1].buf = &pid; it[1].ret = 0;
    memset(&it[2], 0, sizeof it[2]);
    for (;;) {
        nl = 0;
        st = sys$getjpiw(0, &ctx, 0, (void *) it, 0, 0, 0);
        if (st == SS$_NOMOREPROC) break;
        if (!(st & 1)) continue; /* SS$_SUSPENDED, SS$_NOPRIV, ... */
        if (nl >= 7 && !memcmp(pname, "VMSSHD_", 7)) ++n;
    }
    return n;
}

static int isset(int efn) {
    unsigned int state;
    return sys$readef(efn, &state) == SS$_WASSET;
}

int main(void) {
    const char *keydir;
    char *x;
    char peer[32], port[16];
    unsigned int peerport;
    long i;
    int exitsignal, exitcode, verbose = 2; /* info: connections, logins, sessions */
    int flagnet, flagptd, flagtmr;

    x = getenv("VMSSHD_DEBUG");
    if (x && *x >= '0' && *x <= '4') verbose = *x - '0';
    log_init(verbose, "vmsshd", 0, 0);

    if (vmsnet_open() != 0) die_fatal("unable to assign SYS$INPUT connection", 0, 0);
    vmsnet_peer(peer, &peerport);
    sprintf(port, "%u", peerport);

    /* configuration: an error refuses connections until it is fixed */
    {
        const char *cf = getenv("VMSSHD_CONFIG"), *why;
        int line, r;
        char ln[16];
        if (!cf) cf = CONFIGFILE;
        r = config_read(&vmssh_config, cf, &line, &why);
        if (r < 0) {
            sprintf(ln, "%d", line);
            log_f6("configuration error, connection refused: ", cf, " line ", ln, ": ", why);
            global_die(111);
        }
        if (r > 0) log_d2("configuration: ", why);
        packet_auth_password = vmssh_config.password_authentication;
    }
    {
        unsigned int n = sessions();
        if (n > vmssh_config.max_sessions) {
            char m[32];
            sprintf(m, "%u > MAX_SESSIONS %u", n, vmssh_config.max_sessions);
            log_w3("too many sessions (", m, "), connection from refused");
            {
                static const char busy[] = "SSH-2.0-VMSSH too many sessions, try again later\r\n";
                vmsnet_write((const unsigned char *) busy, sizeof busy - 1);
            }
            global_die(0);
        }
    }
    if (strcmp(vmssh_config.login_timeout, "0") != 0) {
        unsigned int t[2];
        struct dsc$descriptor_s d;
        d.dsc$b_dtype = DSC$K_DTYPE_T;
        d.dsc$b_class = DSC$K_CLASS_S;
        d.dsc$a_pointer = vmssh_config.login_timeout;
        d.dsc$w_length = strlen(vmssh_config.login_timeout);
        if (sys$bintim(&d, (void *) t) & 1)
            sys$setimr(0, (void *) t, logintimeout, LOGINTIMER, 0);
        else
            log_w2("LOGIN_TIMEOUT not a valid delta time: ", vmssh_config.login_timeout);
    }

    global_init();
    strncpy(channel.remoteip, peer, sizeof channel.remoteip - 1);
    strncpy(channel.remoteport, port, sizeof channel.remoteport - 1);
    log_i4("connection from ", peer, ":", port);

    randombytes_mix((unsigned char *) peer, strlen(peer));
    if (randombytes_status() != RANDOMBYTES_SEEDED)
        log_w1("random: seed file missing or locked - weak randomness");

    /* SFTP (sftp, and scp from OpenSSH 9.0 on): see channel_vms.c */
    channel_subsystem_add("sftp=" VMSSH_SFTP_SUBSYSTEM);

    keydir = getenv("VMSSHD_KEYS");
    if (!keydir) keydir = KEYDIR;
    for (i = 0; sshcrypto_keys[i].name; ++i) {
        sshcrypto_keys[i].sign_flagserver |= sshcrypto_keys[i].cryptotype & sshcrypto_TYPENEWCRYPTO;
        sshcrypto_keys[i].sign_flagclient |= sshcrypto_keys[i].cryptotype & sshcrypto_TYPENEWCRYPTO;
    }
    for (i = 0; sshcrypto_kexs[i].name; ++i)
        sshcrypto_kexs[i].flagenabled |= sshcrypto_kexs[i].cryptotype & sshcrypto_TYPENEWCRYPTO;
    for (i = 0; sshcrypto_ciphers[i].name; ++i)
        sshcrypto_ciphers[i].flagenabled |= sshcrypto_ciphers[i].cryptotype & sshcrypto_TYPENEWCRYPTO;
    if (hostkey_loadpublic(keydir) == 0) die_fatal("no host keys in", keydir, 0);

    /* send and receive hello, kex */
    if (!packet_hello_send()) die_fatal("unable to send hello-string", 0, 0);
    if (!packet_hello_receive()) die_fatal("unable to receive hello-string", 0, 0);
    if (!packet_kex_send()) die_fatal("unable to send kex-message", 0, 0);
    if (!packet_kex_receive()) die_fatal("unable to receive kex-message", 0, 0);

rekeying:
    if (packet.flagrekeying == 1) {
        if (!packet_kex_receive_rekey(&b1)) die_fatal("unable to receive rekey-message", 0, 0);
        if (!packet_kex_send()) die_fatal("unable to send kex-message", 0, 0);
    }
    if (!packet_kexdh(keydir, &b1, &b2)) die_fatal("unable to process kexdh", 0, 0);
    if (packet.flagkeys) log_d1("rekeying: done");
    else if (sshcrypto_kex_flags & sshcrypto_FLAGEXTINFO) {
        /* RFC 8308 server-sig-algs, first message after NEWKEYS */
        packet.flagkeys = 1;
        buf_purge(&b2);
        sshcrypto_extinfo_put(&b2);
        packet_put(&b2);
        if (!packet_sendall()) die_fatal("unable to send ext-info", 0, 0);
    }
    packet.flagkeys = 1;

    if (packet.flagauthorized == 0) {
        if (!packet_auth(&b1, &b2, 0)) {
            if (io_net_eof()) {
                log_i1("client closed the connection before logging in");
                io_net_close();
                global_die(0);
            }
            die_fatal("authentication failed", 0, 0);
        }
        packet.flagauthorized = 1;
        sys$cantim(LOGINTIMER, 0); /* logged in: LOGIN_TIMEOUT no longer applies */
    }

    settimer("0 01:00:00.00"); /* idle limit */

    /* main loop */
    for (;;) {
        if (channel_iseof())
            if (!packet.sendbuf.len)
                if (packet.flagchanneleofreceived)
                    if (packet.flagclosesent) break;

        /* arm the event sources */
        if (packet_recvisready()) io_net_arm();
        sys$clref(IO_EFN_TMR);
        sys$setimr(IO_EFN_TMR, (void *) deltasecs, 0, 1, 0);

        flagnet = flagptd = 0;
        if (!(channel_readisready() && packet_putisready()) && !io_net_poll() &&
            !channel_writeisready() && !channel_iseof() && !packet_sendisready())
            sys$wflor(IO_EFN_NET, (1 << IO_EFN_NET) | (1 << IO_EFN_PTD) |
                                      (1 << IO_EFN_TMR) | (1 << IO_EFN_EXIT));
        sys$cantim(1, 0);
        flagtmr = isset(IO_EFN_TMR);
        flagnet = io_net_poll();
        flagptd = channel_readisready() && packet_putisready();

        if (flagtmr && !flagnet && !flagptd && !channel_writeisready()) {
            log_i1("idle timeout");
            break;
        }

        /* client data to the session */
        if (channel_writeisready()) {
            if (!channel_write()) die_fatal("unable to write data to session", 0, 0);
            if (!packet_channel_send_windowadjust(&b1))
                die_fatal("unable to send data to network", 0, 0);
        }

        /* session output to the client */
        if (flagptd) packet_channel_send_data(&b2);

        /* session ended */
        if (channel_iseof()) {
            if (channel_waitnohang(&exitsignal, &exitcode)) {
                packet_channel_send_eof(&b2);
                if (!packet_channel_send_close(&b2, exitsignal, exitcode))
                    die_fatal("unable to close channel", 0, 0);
            }
        }

        if (packet_sendisready())
            if (!packet_send()) die_fatal("unable to send data to network", 0, 0);

        if (flagnet) {
            if (!packet_recv()) {
                if (channel_iseof()) break;
                if (io_net_eof()) {
                    log_i1("client closed the connection");
                    break;
                }
                die_fatal("unable to receive data from network", 0, 0);
            }
        }

        /* process packets */
        for (;;) {
            if (!packet_get(&b1, 0)) {
                if (!errno) goto finished;
                die_fatal("unable to get packets from network", 0, 0);
            }
            if (b1.len < 1) break;

            switch (b1.buf[0]) {
                case SSH_MSG_GLOBAL_REQUEST:
                    if (!packet_global_request(&b1)) die_fatal("unable to handle global-request", 0, 0);
                    break;
                case SSH_MSG_CHANNEL_OPEN:
                    if (!packet_channel_open(&b1, &b2)) die_fatal("unable to open channel", 0, 0);
                    break;
                case SSH_MSG_CHANNEL_REQUEST:
                    if (!packet_channel_request(&b1, &b2, 0)) die_fatal("unable to handle channel-request", 0, 0);
                    break;
                case SSH_MSG_CHANNEL_DATA:
                    if (!packet_channel_recv_data(&b1)) die_fatal("unable to handle channel-data", 0, 0);
                    break;
                case SSH_MSG_CHANNEL_EXTENDED_DATA:
                    if (!packet_channel_recv_extendeddata(&b1)) die_fatal("unable to handle channel-extended-data", 0, 0);
                    break;
                case SSH_MSG_CHANNEL_WINDOW_ADJUST:
                    if (!packet_channel_recv_windowadjust(&b1)) die_fatal("unable to handle channel-window-adjust", 0, 0);
                    break;
                case SSH_MSG_CHANNEL_EOF:
                    if (!packet_channel_recv_eof(&b1)) die_fatal("unable to handle channel-eof", 0, 0);
                    break;
                case SSH_MSG_CHANNEL_CLOSE:
                    if (!packet_channel_recv_close(&b1)) die_fatal("unable to handle channel-close", 0, 0);
                    break;
                case SSH_MSG_KEXINIT:
                    goto rekeying;
                default:
                    if (!packet_unimplemented(&b1)) die_fatal("unable to send SSH_MSG_UNIMPLEMENTED message", 0, 0);
            }
        }
    }

finished:
    log_i1("finished");
    io_net_close();
    global_die(0);
    return SS$_NORMAL;
}

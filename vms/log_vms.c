/*
 * VMSSH: log output back end for VMS.
 *
 * Lines are appended to VMSSHD_LOG (logical name; default
 * SYS$SYSDEVICE:[VMSSH]VMSSHD.LOG), prefixed with the time and the
 * process ID.  Several worker processes append concurrently, so every
 * line is written with shared PUT access and the file is closed again.
 * If the log cannot be opened the line goes to SYS$ERROR.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <descrip.h>
#include <jpidef.h>
#include <starlet.h>
#include <lib$routines.h>
#include "log.h"

#define LOGFILE "VMSSHD_LOG"
#define LOGDEFAULT "SYS$SYSDEVICE:[VMSSH]VMSSHD.LOG"

static unsigned int pid = 0;

int log_output_init(const char *text, int flagsyslog) {
    int code = JPI$_PID;
    (void) text;
    (void) flagsyslog;
    lib$getjpi(&code, 0, 0, &pid, 0, 0);
    return 0; /* keep TinySSH's own prefix (name, session tag, level) */
}

void log_output(const char *buf, unsigned long len) {
    char t[24];
    struct dsc$descriptor_s d;
    unsigned short tl = 0;
    FILE *f;
    const char *fn = getenv(LOGFILE); /* DEC C getenv translates logical names */

    d.dsc$b_dtype = DSC$K_DTYPE_T;
    d.dsc$b_class = DSC$K_CLASS_S;
    d.dsc$a_pointer = t;
    d.dsc$w_length = 23;
    sys$asctim(&tl, &d, 0, 0);
    t[tl > 20 ? 20 : tl] = 0; /* dd-mmm-yyyy hh:mm:ss */

    /* drop the trailing newline: one record per line */
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) --len;

    f = fopen(fn ? fn : LOGDEFAULT, "a", "shr=put", "ctx=rec");
    if (!f) f = stderr;
    fprintf(f, "%s %08X %.*s\n", t, pid, (int) len, buf);
    if (f != stderr) fclose(f);
}

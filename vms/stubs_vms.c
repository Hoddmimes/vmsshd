/*
 * VMSSH: platform functions with nothing to do on VMS.
 *   trymlock: VMS has no mlock for this purpose (pages could be locked
 *             with $LKWSET, but the server process is not swapped out
 *             in a way that matters here).
 *   newenv:   SSH "env" requests are accepted but not passed to the
 *             session (LOGINOUT builds the DCL environment).
 */
#include "trymlock.h"
#include "newenv.h"

void trymlock(void *x, long len) { (void) x; (void) len; }
void trymunlock(void *x, long len) { (void) x; (void) len; }

void newenv_init(void) {}
void newenv_purge(void) {}
int newenv_env_(int overwrite, const char *name, const char *value) {
    (void) overwrite; (void) name; (void) value;
    return 1;
}
int newenv_copyenv(const char *name) { (void) name; return 1; }
void newenv_exec(char *path, char **argv) { (void) path; (void) argv; }

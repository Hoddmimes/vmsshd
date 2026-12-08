/*
 * VMSSH: portable mulacc (see mulacc.h).  Not compiled into the VAX
 * MACRO-32 build (VMSSH_MACRO), which uses [.VMS]MULACC.MAR instead.
 */
#include "mulacc.h"

#ifndef VMSSH_MACRO
crypto_uint32 mulacc(crypto_uint32 *t, const crypto_uint32 *v, crypto_uint32 s, long n) {
    crypto_uint32 c = 0, ph, pl, tj;
    long j;

    for (j = 0; j < n; ++j) {
        MUL32(ph, pl, s, v[j]);
        pl += c;
        ph += (pl < c);
        tj = t[j];
        pl += tj;
        ph += (pl < tj);
        t[j] = pl;
        c = ph;
    }
    return c;
}
#else
/* ISO C requires at least one declaration in a translation unit */
typedef int mulacc_c_not_used;
#endif

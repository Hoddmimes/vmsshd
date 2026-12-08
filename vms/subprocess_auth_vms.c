/*
 * VMSSH: TinySSH's authentication hooks on VMS -> auth_vms.c.
 *
 * subprocess_auth()     public key: 0 if "keyname key" is listed in the
 *                       account's authorized keys file (AUTHORIZED_KEYS)
 * subprocess_password() password: 0 accepted, 1 refused, 2 refused and
 *                       disconnect (3rd failure); 2 s pause per failure
 *
 * Both refuse DISABLE_USER accounts and accounts that are disabled,
 * expired, or whose password has expired.  The checked account is kept in
 * vmssh_account for the session code.
 */
#include <string.h>
#include <lib$routines.h>
#include "log.h"
#include "subprocess.h"
#include "config.h"
#include "auth_vms.h"
#include "session_vms.h"

struct vmsauth_account vmssh_account;
int vmssh_account_ok = 0;

#define MAXPWFAIL 3

/* common account checks; 0 ok */
static int account(const char *user) {
    int r;
    vmssh_account_ok = 0;
    if (config_disabled(&vmssh_config, user)) {
        log_w3("auth: ", user, ": disabled for SSH (DISABLE_USER)");
        return 1;
    }
    r = vmsauth_account(user, vmssh_config.authorized_keys, &vmssh_account);
    if (r != VMSAUTH_OK) {
        log_w4("auth: ", user, ": ", vmsauth_strerror(r));
        return 1;
    }
    return 0;
}

int subprocess_auth(const char *user, const char *keyname, const char *key) {
    const char *why;
    if (account(user) != 0) return 1;
    if (!vmsauth_authorized(&vmssh_account, keyname, key, &why)) {
        log_w4("auth: ", user, ": ", why);
        return 1;
    }
    vmssh_account_ok = 1;
    return 0;
}

int subprocess_password(const char *user, const char *password) {
    static int failures = 0;
    const char *why = "account refused";
    float pause = 2.0f;

    if (account(user) == 0) {
        if (vmsauth_password(&vmssh_account, password, &why)) {
            vmssh_account_ok = 1; /* packet_auth logs "auth: <user>: password accepted" */
            return 0;
        }
        log_w4("auth: ", user, ": password refused: ", why);
    }
    lib$wait(&pause);
    if (++failures >= MAXPWFAIL) {
        log_w2("auth: too many failed password attempts for ", user);
        return 2;
    }
    return 1;
}

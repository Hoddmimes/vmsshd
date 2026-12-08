#ifndef SESSION_VMS_H____
#define SESSION_VMS_H____

#include "auth_vms.h"
#include "config.h"

/* the authenticated account (set by the authentication hooks) */
extern struct vmsauth_account vmssh_account;
extern int vmssh_account_ok;

/* program name registered for the "sftp" subsystem (main_vms.c) and
   recognised by channel_exec (channel_vms.c) */
#define VMSSH_SFTP_SUBSYSTEM "VMSSHD_SFTP"

/* VMSSHD.CONFIG, read by main_vms.c at connection start */
extern struct config vmssh_config;

#endif

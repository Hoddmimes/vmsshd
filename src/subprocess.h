#ifndef SUBPROCESS_H____
#define SUBPROCESS_H____

extern int subprocess_sign(unsigned char *, long, const char *,
                           unsigned char *, long);
extern int subprocess_auth(const char *, const char *, const char *);
/* VMSSH: password check; 0 accepted, 1 refused, 2 refused and disconnect
   (too many failures).  Enabled when packet_auth_password is set. */
extern int subprocess_password(const char *account, const char *password);
extern int packet_auth_password;

#endif

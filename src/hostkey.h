#ifndef HOSTKEY_H____
#define HOSTKEY_H____

/* read n bytes of hex from keydir+name; 0 ok, -1 error */
extern int hostkey_load(const char *keydir, const char *name, unsigned char *x, long n);
/* load public keys of enabled host key types; returns how many are usable */
extern int hostkey_loadpublic(const char *keydir);

#endif

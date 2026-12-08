#ifndef RANDOMBYTES_VMS_H____
#define RANDOMBYTES_VMS_H____

#define RANDOMBYTES_SEEDED 0  /* seed file read and updated */
#define RANDOMBYTES_NOSEED 1  /* seed file missing or locked: weak, log a warning */
#define RANDOMBYTES_BADSEED 2 /* seed file unreadable or not updated */

/* mix extra data (peer address, client KEXINIT, ...) into the generator */
extern void randombytes_mix(const unsigned char *, unsigned long);
extern int randombytes_status(void);
extern int randombytes_seedtries; /* lock retries at init (diagnostics) */

#endif

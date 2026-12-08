#ifndef VMSNET_H____
#define VMSNET_H____

/*
 * VMSSH network connection layer for MultiNet "Run Program" services.
 *
 * The MultiNet master server starts one process per TCP connection with
 * SYS$INPUT / SYS$OUTPUT / SYS$ERROR on the connection's INETn: device
 * (SYS$NET is not defined, and the C RTL socket layer cannot use INET
 * devices).  All I/O is $QIO on a channel to SYS$INPUT.
 */

/* assign the connection; 0 ok, -1 error (VMS status in vmsnet_status) */
extern int vmsnet_open(void);

/* client address "a.b.c.d" and port; 0 ok, -1 unknown */
extern int vmsnet_peer(char *ip, unsigned int *port);

/*
 * Asynchronous read: start with vmsnet_read_start(); efn is set on
 * completion.  vmsnet_read_result() then returns bytes read (> 0),
 * 0 for end of connection, -1 for error.
 */
extern int vmsnet_read_start(unsigned int efn, unsigned char *buf, unsigned long len);
extern long vmsnet_read_result(void);
extern void vmsnet_read_cancel(void);

/* write all bytes (synchronous); 0 ok, -1 error */
extern int vmsnet_write(const unsigned char *buf, unsigned long len);

extern void vmsnet_close(void);

extern int vmsnet_status; /* last VMS status, for logging */

#endif

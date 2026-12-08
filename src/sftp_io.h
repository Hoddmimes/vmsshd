#ifndef SFTP_IO_H____
#define SFTP_IO_H____

/*
 * VMSSH SFTP server: byte stream to and from the SSH channel.
 *   VMS  (vms/sftp_io_vms.c):   the session's data mailboxes
 */

extern int sftpio_init(void);                         /* 0 ok */
extern long sftpio_read(unsigned char *buf, long len);  /* >0 bytes, 0 EOF, -1 error */
extern int sftpio_write(const unsigned char *buf, long len); /* 0 ok, -1 error */

/* platform hooks for paths and logging (same files) */
extern const char *sftpio_home(void);                 /* login directory, Unix style */
extern void sftpio_log(const char *msg);


/*
 * VMS before V7.0: the C RTL has no opendir/readdir/closedir/rmdir.
 * BUILD.COM defines VMSSH_OLDRTL there, and vms/sftp_io_vms.c provides
 * these (LIB$FIND_FILE based) for absolute Unix-style paths.
 */
#ifdef VMSSH_OLDRTL
struct sftpio_dirent { char d_name[256]; };
typedef struct sftpio_dir SFTPIO_DIR;
extern SFTPIO_DIR *sftpio_opendir(const char *path);
extern struct sftpio_dirent *sftpio_readdir(SFTPIO_DIR *d);
extern int sftpio_closedir(SFTPIO_DIR *d);
extern int sftpio_rmdir(const char *path);
#define DIR SFTPIO_DIR
#define dirent sftpio_dirent
#define opendir sftpio_opendir
#define readdir sftpio_readdir
#define closedir sftpio_closedir
#define rmdir sftpio_rmdir
#endif

#endif

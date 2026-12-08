#ifndef IO_VMS_H____
#define IO_VMS_H____

/* event flags used by the VMS worker main loop */
#define IO_EFN_NET 1   /* network read completed */
#define IO_EFN_PTD 2   /* session (pseudo-terminal / mailbox) read completed */
#define IO_EFN_TMR 3   /* timer */
#define IO_EFN_EXIT 4  /* session process terminated */

extern void io_net_arm(void);   /* keep a network read outstanding */
extern int io_net_poll(void);   /* 1 if data or EOF is available */
extern int io_net_eof(void);
extern void io_net_close(void);

#endif

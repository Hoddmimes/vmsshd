#ifndef CLEANUP_H____
#define CLEANUP_H____
extern void cleanup_(void *, unsigned long);
#define cleanup(x) cleanup_((x), sizeof(x))
#endif

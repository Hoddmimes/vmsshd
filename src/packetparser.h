#ifndef PACKETPARSER_H____
#define PACKETPARSER_H____

#include "crypto_uint32.h"
#include "crypto_uint8.h"

extern long packetparser_uint8_(const char *, unsigned long,
                                     const unsigned char *, long,
                                     long, crypto_uint8 *);
extern long packetparser_uint32_(const char *, unsigned long,
                                      const unsigned char *, long,
                                      long, crypto_uint32 *);
extern long packetparser_copy_(const char *, unsigned long,
                                    const unsigned char *, long, long,
                                    unsigned char *, long);
extern long packetparser_skip_(const char *, unsigned long,
                                    const unsigned char *, long, long,
                                    long);
extern long packetparser_end_(const char *, unsigned long,
                                   const unsigned char *, long, long);

#define packetparser_uint8(a, b, cc, d)                                        \
    packetparser_uint8_(__FILE__, __LINE__, (a), (b), (cc), (d))
#define packetparser_uint32(a, b, cc, d)                                       \
    packetparser_uint32_(__FILE__, __LINE__, (a), (b), (cc), (d))
#define packetparser_copy(a, b, cc, d, e)                                      \
    packetparser_copy_(__FILE__, __LINE__, (a), (b), (cc), (d), (e))
#define packetparser_skip(a, b, cc, d)                                         \
    packetparser_skip_(__FILE__, __LINE__, (a), (b), (cc), (d))
#define packetparser_end(a, b, cc)                                             \
    packetparser_end_(__FILE__, __LINE__, (a), (b), (cc))

#endif

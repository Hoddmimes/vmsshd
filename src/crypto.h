/*
 * VMSSH: umbrella header for the crypto primitives (replaces TinySSH's
 * crypto.h; no sntrup761, no 64-bit types).
 */
#ifndef CRYPTO_H____
#define CRYPTO_H____

#include "crypto_uint32.h"
#include "crypto_verify_16.h"
#include "crypto_verify_32.h"
#include "randombytes.h"
#include "crypto_hash_sha256.h"
#include "crypto_hash_sha512.h"
#include "crypto_onetimeauth_poly1305.h"
#include "crypto_scalarmult_curve25519.h"
#include "crypto_dh_x25519.h"
#include "crypto_sign_ed25519.h"
#include "crypto_stream_chacha20.h"
#include "p384.h"
#include "rsa.h"

#endif

/* SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSSL headers raw/ffi.rs is generated from, by bindgen, with the
 * allowlist in bindings.list (the command is in raw/ffi.rs's header):
 * Debian 13's libssl-dev, OpenSSL 3.5, under /usr/include/openssl.
 *
 * The headers are read as OpenSSL 3.5's interface with nothing deprecated
 * in it (openssl_user_macros(7)): a symbol OpenSSL deprecated is not
 * declared, so that bindings.list cannot name one -- the generator's
 * comparison of the list with what it declared fails on it.
 */
#define OPENSSL_API_COMPAT 30500
#define OPENSSL_NO_DEPRECATED
#include <openssl/asn1.h>
#include <openssl/async.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/conf.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ct.h>
#include <openssl/dsa.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/param_build.h>
#include <openssl/ssl.h>
#include <openssl/thread.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

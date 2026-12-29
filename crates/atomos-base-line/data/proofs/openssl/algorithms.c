/* SPDX-License-Identifier: Apache-2.0 */

/* Verifies: REQ-BUILD-755. Technique: partition. Oracle: specification, relation.

   OpenSSL's providers and the algorithms atomos uses, as the line builds
   it (atomos-cryptography, decisions 0040 and 0261): the default and
   the legacy provider loaded from where the library looks of itself, the
   legacy one for the algorithms its decisions keep (MD4, DES and RC4,
   D-20261223-0556-2, D-20261223-0640); and each algorithm held to the
   known answer its standard publishes -- SHA-1, SHA-2 and SHA-3 and MD5
   (FIPS 180-4's and 202's examples, RFC 1321), MD4 (RFC 1320), HMAC-SHA-256
   (RFC 4231 case 2), HKDF-SHA-256 (RFC 5869 case 1), PBKDF2-HMAC-SHA-256
   (RFC 7914 section 11), Argon2id (RFC 9106 section 5.3), AES-128 and
   AES-256 (FIPS 197 appendix C), AES-GCM (the GCM specification's cases
   2 and 14), ChaCha20-Poly1305 (RFC 8439 section 2.8.2), single and triple
   DES (FIPS 46's worked example), RC4, X25519 (RFC 7748 section 6.1),
   Ed25519 (RFC 8032 section 7.1, test 1), ECDSA over P-256 with SHA-256
   (RFC 6979 A.2.5, "sample"). Each algorithm atomos-openssl fetches by
   its name has its known answer too, its name written here as it is
   fetched, and a test of that crate reads the names from its code and
   finds each one here (crates/atomos-openssl/tests/proved.rs):
   AES-256-GCM-SIV (RFC 8452 C.2), AES-128-SIV (RFC 5297 A.1),
   AES-256-SIV (Wycheproof), AES-128-GCM and AES-256-GCM, AES-128-ECB and
   AES-256-ECB, AES-128-CFB and AES-256-CFB (SP 800-38A F.3.13 and
   F.3.17), AES-128-CBC and AES-256-CBC (SP 800-38A F.2.1 and F.2.5),
   SHA2-224, SHA2-256, SHA2-384 and SHA2-512 and SHAKE-256 (FIPS 180-4's
   and 202's examples), RSA (RFC 8017 section 8.2, a signature of "abc"
   with SHA-256 under PKCS #1 v1.5, computed by the section's formula
   outside OpenSSL, under a key of this file's own), HKDF, ARGON2ID, TLS13-KDF (RFC 9001 A.1), ML-KEM-1024
   (draft-ietf-hpke-pq-05 A.3), ML-DSA-87 (RFC 10073 appendix E) and DH
   (RFC 2409's second Oakley group). Those without a fixed answer are
   held by a round trip besides: ML-KEM-1024's shared secret decapsulated
   as it was encapsulated, ML-DSA-87's signature verified, an ECDH
   agreement over P-384 equal on both sides. The model read is the
   release's own test/recipes (evp_test's data, the known-answer files),
   never run (D-20261225-0414-8). */

#include <stdio.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/dh.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/provider.h>

static int cases;
static int failed;

static void held(int holds, const char *what)
{
    ++cases;
    if (!holds) {
        ++failed;
        printf("atomos proof openssl: %s\n", what);
        ERR_print_errors_fp(stdout);
    }
    ERR_clear_error();
}

/* `hex` as bytes into `into`; their number. */
static size_t bytes_of(const char *hex, unsigned char *into, size_t room)
{
    size_t length = 0;
    while (hex[0] != 0 && hex[1] != 0 && length < room) {
        unsigned int byte = 0;
        sscanf(hex, "%2x", &byte);
        into[length++] = (unsigned char)byte;
        hex += 2;
    }
    return length;
}

/* Whether `got` (`length` bytes) is `hex`. */
static int is(const unsigned char *got, size_t length, const char *hex)
{
    unsigned char expected[256];
    size_t count = bytes_of(hex, expected, sizeof expected);
    return count == length && memcmp(got, expected, length) == 0;
}

static void digests(void)
{
    static const struct {
        const char *name;
        const char *digest;
    } abc[] = {
        {"SHA1", "a9993e364706816aba3e25717850c26c9cd0d89d"},
        {"SHA2-224", "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"},
        {"SHA2-256", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
        {"SHA2-384", "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                     "8086072ba1e7cc2358baeca134c825a7"},
        {"SHA2-512", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                     "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"},
        {"SHA3-256", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"},
        {"MD5", "900150983cd24fb0d6963f7d28e17f72"},
        {"MD4", "a448017aaf21d8525fc10ae87aa6729d"},
    };
    char what[96];
    for (size_t each = 0; each < sizeof abc / sizeof abc[0]; ++each) {
        unsigned char digest[64];
        size_t length = 0;
        int done = EVP_Q_digest(NULL, abc[each].name, NULL, "abc", 3, digest, &length);
        snprintf(what, sizeof what, "%s of \"abc\"", abc[each].name);
        held(done && is(digest, length, abc[each].digest), what);
    }

    /* SHAKE-256 has no length of its own: 32 bytes asked of it. */
    unsigned char shake[32];
    EVP_MD *xof = EVP_MD_fetch(NULL, "SHAKE-256", NULL);
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    held(xof != NULL && context != NULL && EVP_DigestInit_ex2(context, xof, NULL) == 1
             && EVP_DigestUpdate(context, "abc", 3) == 1
             && EVP_DigestFinalXOF(context, shake, sizeof shake) == 1
             && is(shake, sizeof shake,
                   "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"),
         "SHAKE-256 of \"abc\", 32 bytes");
    EVP_MD_CTX_free(context);
    EVP_MD_free(xof);
}

static void macs_and_derivations(void)
{
    unsigned char out[128];
    size_t length = 0;
    held(EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, "Jefe", 4,
                   (const unsigned char *)"what do ya want for nothing?", 28, out, sizeof out,
                   &length)
             != NULL
             && is(out, length,
                   "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
         "HMAC-SHA-256, RFC 4231 case 2");

    unsigned char ikm[22], salt[13], info[10];
    memset(ikm, 0x0b, sizeof ikm);
    for (int each = 0; each < 13; ++each)
        salt[each] = (unsigned char)each;
    for (int each = 0; each < 10; ++each)
        info[each] = (unsigned char)(0xf0 + each);
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *context = kdf == NULL ? NULL : EVP_KDF_CTX_new(kdf);
    OSSL_PARAM hkdf[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, ikm, sizeof ikm),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, sizeof salt),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, sizeof info),
        OSSL_PARAM_construct_end(),
    };
    held(context != NULL && EVP_KDF_derive(context, out, 42, hkdf) == 1
             && is(out, 42,
                   "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                   "34007208d5b887185865"),
         "HKDF-SHA-256, RFC 5869 case 1");
    EVP_KDF_CTX_free(context);
    EVP_KDF_free(kdf);

    kdf = EVP_KDF_fetch(NULL, "PBKDF2", NULL);
    context = kdf == NULL ? NULL : EVP_KDF_CTX_new(kdf);
    unsigned int iterations = 1;
    OSSL_PARAM pbkdf2[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, "passwd", 6),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, "salt", 4),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iterations),
        OSSL_PARAM_construct_end(),
    };
    held(context != NULL && EVP_KDF_derive(context, out, 64, pbkdf2) == 1
             && is(out, 64,
                   "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
                   "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"),
         "PBKDF2-HMAC-SHA-256, RFC 7914 section 11");
    EVP_KDF_CTX_free(context);
    EVP_KDF_free(kdf);

    unsigned char password[32], argon_salt[16], secret[8], associated[12];
    memset(password, 0x01, sizeof password);
    memset(argon_salt, 0x02, sizeof argon_salt);
    memset(secret, 0x03, sizeof secret);
    memset(associated, 0x04, sizeof associated);
    unsigned int passes = 3, memory = 32, lanes = 4, threads = 1;
    kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
    context = kdf == NULL ? NULL : EVP_KDF_CTX_new(kdf);
    OSSL_PARAM argon[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, password, sizeof password),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, argon_salt, sizeof argon_salt),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SECRET, secret, sizeof secret),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_ARGON2_AD, associated,
                                          sizeof associated),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &passes),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memory),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_THREADS, &threads),
        OSSL_PARAM_construct_end(),
    };
    held(context != NULL && EVP_KDF_derive(context, out, 32, argon) == 1
             && is(out, 32, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"),
         "Argon2id, RFC 9106 section 5.3");
    EVP_KDF_CTX_free(context);
    EVP_KDF_free(kdf);
}

/* `name` with `key` and `iv` over `in`: whether it gave `out` -- and, for
   an AEAD cipher, the tag `tag` over `aad`. */
static int enciphered(const char *name, const char *key, const char *iv, const char *aad,
                      const char *in, const char *out, const char *tag)
{
    unsigned char k[64], v[32], a[64], plain[256], cipher[256], computed[16];
    size_t key_length = bytes_of(key, k, sizeof k);
    size_t iv_length = bytes_of(iv, v, sizeof v);
    size_t aad_length = bytes_of(aad, a, sizeof a);
    size_t in_length = bytes_of(in, plain, sizeof plain);
    EVP_CIPHER *fetched = EVP_CIPHER_fetch(NULL, name, NULL);
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    int length = 0, last = 0;
    /* The key's length set before the key: RC4's is the key's own, its
       default sixteen bytes; for a cipher of one length it is that one.
       The AEAD ciphers' nonce is twelve bytes, each one's default. */
    int done = fetched != NULL && context != NULL
               && EVP_EncryptInit_ex2(context, fetched, NULL, NULL, NULL) == 1
               && EVP_CIPHER_CTX_set_key_length(context, (int)key_length) == 1
               && EVP_EncryptInit_ex2(context, NULL, k, iv_length == 0 ? NULL : v, NULL) == 1
               && EVP_CIPHER_CTX_set_padding(context, 0) == 1;
    if (done && aad_length > 0)
        done = EVP_EncryptUpdate(context, NULL, &length, a, (int)aad_length) == 1;
    done = done && EVP_EncryptUpdate(context, cipher, &length, plain, (int)in_length) == 1
           && EVP_EncryptFinal_ex(context, cipher + length, &last) == 1
           && is(cipher, (size_t)(length + last), out);
    if (done && tag[0] != 0)
        done = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_GET_TAG, 16, computed) == 1
               && is(computed, 16, tag);
    EVP_CIPHER_CTX_free(context);
    EVP_CIPHER_free(fetched);
    return done;
}

/* RFC 8439 section 2.8.2's plaintext, "Ladies and Gentlemen of the class
   of '99: ...", 114 bytes. */
static const char sunscreen[] =
    "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
    "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
    "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
    "637265656e20776f756c642062652069742e";

static const char sunscreen_sealed[] =
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
    "3ff4def08e4b7a9de576d26586cec64b6116";

static void ciphers(void)
{
    const char *key128 = "000102030405060708090a0b0c0d0e0f";
    const char *key256 = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const char *block = "00112233445566778899aabbccddeeff";
    const char *zeros128 = "00000000000000000000000000000000";
    const char *zeros256 = "0000000000000000000000000000000000000000000000000000000000000000";
    held(enciphered("AES-128-ECB", key128, "", "", block, "69c4e0d86a7b0430d8cdb78070b4c55a", ""),
         "AES-128, FIPS 197 C.1");
    held(enciphered("AES-256-ECB", key256, "", "", block, "8ea2b7ca516745bfeafc49904b496089", ""),
         "AES-256, FIPS 197 C.3");
    held(enciphered("AES-128-CFB", "2b7e151628aed2a6abf7158809cf4f3c",
                    "000102030405060708090a0b0c0d0e0f", "", "6bc1bee22e409f96e93d7e117393172a",
                    "3b3fd92eb72dad20333449f8e83cfb4a", ""),
         "AES-128-CFB, SP 800-38A F.3.13, its first block");
    held(enciphered("AES-256-CFB",
                    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                    "000102030405060708090a0b0c0d0e0f", "", "6bc1bee22e409f96e93d7e117393172a",
                    "dc7e84bfda79164b7ecd8486985d3860", ""),
         "AES-256-CFB, SP 800-38A F.3.17, its first block");
    held(enciphered("AES-128-CBC", "2b7e151628aed2a6abf7158809cf4f3c",
                    "000102030405060708090a0b0c0d0e0f", "", "6bc1bee22e409f96e93d7e117393172a",
                    "7649abac8119b246cee98e9b12e9197d", ""),
         "AES-128-CBC, SP 800-38A F.2.1, its first block");
    held(enciphered("AES-256-CBC",
                    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                    "000102030405060708090a0b0c0d0e0f", "", "6bc1bee22e409f96e93d7e117393172a",
                    "f58c4c04d6e5f1ba779eabfb5f7bfbd6", ""),
         "AES-256-CBC, SP 800-38A F.2.5, its first block");
    held(enciphered("AES-128-GCM", zeros128, "000000000000000000000000", "", zeros128,
                    "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"),
         "AES-128-GCM, the GCM specification's case 2");
    held(enciphered("AES-256-GCM", zeros256, "000000000000000000000000", "", zeros128,
                    "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"),
         "AES-256-GCM, the GCM specification's case 14");
    held(enciphered("ChaCha20-Poly1305",
                    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
                    "070000004041424344454647", "50515253c0c1c2c3c4c5c6c7", sunscreen,
                    sunscreen_sealed, "1ae10b594f09e26a7e902ecbd0600691"),
         "ChaCha20-Poly1305, RFC 8439 section 2.8.2");
    held(enciphered("DES-ECB", "133457799bbcdff1", "", "", "0123456789abcdef", "85e813540f0ab405",
                    ""),
         "DES, from the legacy provider");
    held(enciphered("DES-EDE3-ECB", "133457799bbcdff1133457799bbcdff1133457799bbcdff1", "", "",
                    "0123456789abcdef", "85e813540f0ab405", ""),
         "triple DES with one key thrice, as single DES");
    held(enciphered("RC4", "4b6579", "", "", "506c61696e74657874", "bbf316e8d940af0ad3", ""),
         "RC4 of \"Plaintext\" under \"Key\", from the legacy provider");
}

/* A key of `type` from raw bytes, private where `private_key`. */
static EVP_PKEY *raw(const char *type, const char *hex, int private_key)
{
    unsigned char bytes[64];
    size_t length = bytes_of(hex, bytes, sizeof bytes);
    return private_key ? EVP_PKEY_new_raw_private_key_ex(NULL, type, NULL, bytes, length)
                       : EVP_PKEY_new_raw_public_key_ex(NULL, type, NULL, bytes, length);
}

static void agreements_and_signatures(void)
{
    unsigned char out[128];
    size_t length = sizeof out;
    EVP_PKEY *alice =
        raw("X25519", "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", 1);
    EVP_PKEY *bob =
        raw("X25519", "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", 0);
    EVP_PKEY_CTX *context = alice == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(NULL, alice, NULL);
    held(context != NULL && bob != NULL && EVP_PKEY_derive_init(context) == 1
             && EVP_PKEY_derive_set_peer(context, bob) == 1
             && EVP_PKEY_derive(context, out, &length) == 1
             && is(out, length,
                   "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"),
         "X25519, RFC 7748 section 6.1");
    EVP_PKEY_CTX_free(context);
    EVP_PKEY_free(alice);
    EVP_PKEY_free(bob);

    EVP_PKEY *signer =
        raw("ED25519", "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", 1);
    EVP_MD_CTX *signing = EVP_MD_CTX_new();
    length = sizeof out;
    held(signer != NULL && signing != NULL
             && EVP_DigestSignInit_ex(signing, NULL, NULL, NULL, NULL, signer, NULL) == 1
             && EVP_DigestSign(signing, out, &length, (const unsigned char *)"", 0) == 1
             && is(out, length,
                   "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                   "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
         "Ed25519, RFC 8032 section 7.1 test 1");
    EVP_MD_CTX_free(signing);
    EVP_PKEY_free(signer);

    /* RFC 6979 A.2.5: P-256's key U and the signature (r, s) of "sample"
       with SHA-256, as DER. */
    unsigned char point[65];
    point[0] = 0x04;
    bytes_of("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6", point + 1, 32);
    bytes_of("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299", point + 33, 32);
    OSSL_PARAM public_key[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point, sizeof point),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY_CTX *from = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY *verifier = NULL;
    held(from != NULL && EVP_PKEY_fromdata_init(from) == 1
             && EVP_PKEY_fromdata(from, &verifier, EVP_PKEY_PUBLIC_KEY, public_key) == 1,
         "P-256's public key from its point");
    EVP_PKEY_CTX_free(from);
    unsigned char der[80];
    size_t der_length = bytes_of(
        "3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
        "022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
        der, sizeof der);
    EVP_MD_CTX *verifying = EVP_MD_CTX_new();
    held(verifier != NULL && verifying != NULL
             && EVP_DigestVerifyInit_ex(verifying, NULL, "SHA256", NULL, NULL, verifier, NULL) == 1
             && EVP_DigestVerify(verifying, der, der_length, (const unsigned char *)"sample", 6)
                    == 1,
         "ECDSA over P-256 with SHA-256, RFC 6979 A.2.5");
    EVP_MD_CTX_free(verifying);
    EVP_PKEY_free(verifier);

    /* RSA, RFC 8017 section 8.2: the signature of "abc" with SHA-256
       under PKCS #1 v1.5, s = EM^d mod n for the encoding EM of section
       9.2, computed outside OpenSSL; the key's public half, n and e, is
       all this file holds. */
    BIGNUM *n = NULL;
    BIGNUM *e = NULL;
    OSSL_PARAM_BLD *building = OSSL_PARAM_BLD_new();
    OSSL_PARAM *rsa_public = NULL;
    held(BN_hex2bn(&n,
        "96058a8d5c1ef6c052a3cf0b6fbaa3a9027c539a9710363fc95794fe7f096923"
        "90e1f363a299652738f99bfe4adb7e5b200a1b6e62a7927ac856d475e9dbe3e6"
        "a567ec04fcc5510e8d1e8b2d75283e7ba631818b1c0c87365ba470ff96968a5d"
        "3112a86395ed6142f8371c0a60df8ad53edbbe7f9986f11351b16cd7e806d6d0"
        "2cb0e83a3591ccb404b0ad4c55b00583f11198cd3e4bcf39875542bb600956ec"
        "dddd3d5e366bbecdff1a8d3abd2ab1ebb5a82b3e744d7c379be29c3f2c72d1a7"
        "eee81989145980e94706057cda7d5d0099b28cf292d2d0c2dc5d7e84346ec332"
        "24cf8ea481d680a6c305e968a04ac647bb3d243d5983e6c9c48236f8eab9f931")
                 == 512
             && BN_dec2bn(&e, "65537") > 0 && building != NULL
             && OSSL_PARAM_BLD_push_BN(building, OSSL_PKEY_PARAM_RSA_N, n) == 1
             && OSSL_PARAM_BLD_push_BN(building, OSSL_PKEY_PARAM_RSA_E, e) == 1
             && (rsa_public = OSSL_PARAM_BLD_to_param(building)) != NULL,
         "RSA's public key's numbers");
    from = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    verifier = NULL;
    held(from != NULL && rsa_public != NULL && EVP_PKEY_fromdata_init(from) == 1
             && EVP_PKEY_fromdata(from, &verifier, EVP_PKEY_PUBLIC_KEY, rsa_public) == 1,
         "RSA's public key from n and e");
    EVP_PKEY_CTX_free(from);
    unsigned char signature[256];
    size_t signature_length = bytes_of(
        "49882062a912282b281296371552b56252b6406815660440c86376d7d5ce78ec"
        "a59803f3964533bad031235943460ddbfb9cc385de5cf391bede742c2ee035e3"
        "6ebf3a5f702eb9d08b7246569aeba6290bfba1a421c3f1d2ea18a9ac8fc067d3"
        "84b46c64cd9ed481cee54a2b0e5a066bcb1517f757eaf4dbe775b41e4b171190"
        "5d0a6822644f6a0147e165afbd5ba60038f664ae1c1cf0143ee61937e29d8535"
        "2f8fb3230207aa2224beaaac3648f3e64f38ccebdd67ae55cf3d906e5e9c07dc"
        "dd6b0bd069710af58f01654a10128d6d783a61c30f233afd3e8cdbb6bd466bea"
        "95cadb92ecccdb566c23eb74947202991ef52fef222c2d1d20c4869f9e9d1f15",
        signature, sizeof signature);
    verifying = EVP_MD_CTX_new();
    held(verifier != NULL && verifying != NULL
             && EVP_DigestVerifyInit_ex(verifying, NULL, "SHA2-256", NULL, NULL, verifier, NULL)
                    == 1
             && EVP_DigestVerify(verifying, signature, signature_length,
                                 (const unsigned char *)"abc", 3)
                    == 1,
         "RSA, PKCS #1 v1.5 with SHA-256, RFC 8017 section 8.2");
    EVP_MD_CTX_free(verifying);
    EVP_PKEY_free(verifier);
    OSSL_PARAM_free(rsa_public);
    OSSL_PARAM_BLD_free(building);
    BN_free(e);
    BN_free(n);
}

/* Whether the SHA-256 of `bytes` is `hex`. */
static int digested_as(const unsigned char *bytes, size_t length, const char *hex)
{
    unsigned char digest[32];
    unsigned int digest_length = 0;
    return EVP_Digest(bytes, length, digest, &digest_length, EVP_sha256(), NULL) == 1
           && is(digest, digest_length, hex);
}

/* A key of `type` from its seed, given as the parameter `seed_name`
   (FIPS 203's and 204's KeyGen_internal): its public key's bytes into
   `public` and their number into `length`. */
static EVP_PKEY *seeded(const char *type, const char *seed_name, const unsigned char *seed,
                        size_t seed_length, unsigned char *public, size_t room, size_t *length)
{
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(seed_name, (void *)seed, seed_length),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY_CTX *from = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    EVP_PKEY *key = NULL;
    if (from == NULL || EVP_PKEY_fromdata_init(from) != 1
        || EVP_PKEY_fromdata(from, &key, EVP_PKEY_KEYPAIR, params) != 1
        || EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, public, room, length)
               != 1) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(from);
    return key;
}

/* HPKE-PQ's MLKEM1024 vector (draft-ietf-hpke-pq-05, appendix A.3, as
   atomos-cryptography's kem.rs holds it): the recipient's seed, an
   encapsulated key, and the secret it carries. */
static const char hpke_pq_seed[] =
    "73a9ffe155d39edcc023b11171ad6cf541ff85eff68c33b521ba25cbb1b7079b"
    "f848b63f5b8ca53f809255b51f1bef24b342d706a77cb460981e16b2ce737552";
static const char hpke_pq_encapsulated[] =
    "a9a4421ea715fc52329204452922e20220e14c1488bdc5f5b9e33916ff8c4b46"
    "481b8cad2a8b383f06b629908c71f7f7816afdb03c0a3e97fb58bcddad60cadd"
    "46582c182e4c75c69283f5797efae3b0ba5d0957a8ee460828c53b925d836a16"
    "16e564e0c2df7342400fe16a2efd0d441764328be60229f172d3244102345367"
    "ace697c8332e931b32adbd47ed63854336a5eeb3128a4b555568dfe926206f93"
    "c52285fc036e26a5d55e1e40939f8504877e0eaf2744549e4c6fcc4bf8e85458"
    "dc66294699fb146d0be363b03444ee85cdf57cc373d463097b8015121f91c00b"
    "66fd805d32ff0fb09a5c8c5af225f3c7c4d7fb7c4a39cf75878b16d3107edcd8"
    "0ad10a450b1035b4144f3d662486b9e05f46f001ff8bf98688ceb4987bb0cdd7"
    "5f58e184419c80ef55bc4ec0295fb290119af95d95ba24c0e2d0c371af7ad7a6"
    "e4a34b635dbcb2961571eb64e8087b8a2c16b2a2a4f71e94129bbd11bb4a2678"
    "dcafbd23bb6add7a3473880773f9b92812637b672edd418fb2630fe94d481789"
    "657d90afa4ceb7617ce2732eaba2c6a019b03ab7976e886ef9b50affc46676e5"
    "36575b46dd39fa95e1f6d242914fde952e07c789a6c41b0c53fa3423173bbaeb"
    "a6b578c1ef84d5a49a044c69aa6cdba1a7c1b373f31ca39216c8713469b1f37a"
    "c6436f4ec3e202176f767416b45421eee5c9603b26be09ddcceadc052bbc71f5"
    "f32867627523772be84e62878bf6882b5b3c863e0a79c89a2efb0744ce880ebe"
    "3f5c729baec24ca2c6541cc79f6e32a8163386a99c527233cfe88521467c6c2d"
    "d786f4957834b4b24729235853622579ddb427929676b8e338de6e08b512c3b2"
    "6bab191a3d7ea2f97f6b5c56d5d92df4e922fbfbe16c748b30ff1d2816d7d843"
    "1b79ae3432a9f8d09e9e2577c1c3cf987cfaa17d699716892d4cbd8d5cb4fed6"
    "56d58e1b3f5acdc6cac8afd31dc50bdfc8260c379b6479df9770fe752a9c1a34"
    "c5da2671fec505d2da1dcfd3f2231d20a812908e73709d144717ba761ce5e200"
    "b65af01ac5fb13e86ccc72cdebbac15e0f45ffba10120b844b5c4619ef546d5b"
    "493bdbe4c90947bbd3023126c099cc6c5a916a46cef0ba465c4d4734f2d0a450"
    "4ecc33f674d3e2560d2df0f201acad2988e454be3247aade5b5d7a2ca3059e75"
    "f1b09cb3653aed9139281aa66b21ad3ff8d8c4f331b253078c70173d907e4114"
    "0307b495cdd83de81b12ada65c441a50d834c32ed661a1686f2bbc57736b2b85"
    "9302b545fb2c4214b5cc9b5b85e56c65ae02a1b15e561670019d477639773026"
    "e3d233578f6a61e721cbb60c17a0d4035704b6dceb65c3e4e28772fd94df756b"
    "6a50931224e6d70f51993031fa96770b1d9df23b6fe1e0b6707e08a95f403571"
    "40287586b18f2cebc36544b90a82f086474fd1728f7d102e9f448f27fc632ec1"
    "805e0afe41061ac0501e91b5711e0431a856490ef6b2ce206d51d40dfcb2c632"
    "0aabf4904b9a58220b70bcc99b6a990a56398560dd0bb78aa84bf45e43e0ee4b"
    "3e03c5ab31608ead929df2e9fff6a4ff9e9f863592c471ab12d944ed3eb4ea10"
    "d80efc7ca22294b54bccc059f04170bdbd6d0a74f2366c0d26b97f0c508b3bbb"
    "913ce024b1bd3a5c6ec5f0643d2cab3cf78055334bd67e065564830a42c75590"
    "bdb5484fe758902ab79192255c250567b761bec6c6605fccaf50aec508103ea0"
    "28065c34a799b208654a4b5260a4ff2ba8100c39ee128eef57ffbe36e009e530"
    "fcf215176184f956d875eca94390fa1b3b264d4ce4d1dc0bc042596e4da23073"
    "a4a6fa4bcd2d95380ceca4b4411a5d3726f3e41e5c8c0792ca5b378414e3044d"
    "f8fe7074245a610c59c8a741a110a54807d172504ba9a0c078a88c33f610f7ac"
    "28e6ca0399fa8dd0a11c4c3bedf6ac81172dd7f6ee5dc6aeb9aaba4f48e0ffd6"
    "04df818f06c09734a546f69661e9d0d544c7e4477dd644aa6ba9a243e5f6c941"
    "405a83216b2cb76e1e58cfc7566bafb11de4025cc40b7c24e0439c6ed791bc79"
    "4b996e7f0473da9a542ff4aa68c14f224400588b6e4337db6a78558a89ac54f9"
    "3d2cc076fd15547f1f7618d738c63217e7453d861a7141019f75cd7ec5a6c0c8"
    "b690290ea3d2b61d142cd4803a3cd36b3b0d0b4ba545a454e23c14c723e7f21b"
    "c1e9d2b571ecdcd21a463a8a793e3013e211a404d414070a1aa635c35e8c8b87";

/* RFC 10073's vector of id-MLDSA87-ECDSA-P384-SHA512 (appendix E, as
   atomos-cryptography's data/composite holds it): its ML-DSA-87 half --
   the seed, the first 32 bytes of the private key; the SHA-256 of the
   public key's first 2592 bytes; and the first 4627 bytes of the signature
   "s" of "The quick brown fox jumps over the lazy dog." under the empty
   context. */
static const char composite_seed[] =
    "c820546550a403a52225825d612f205ec4501276cf1996efbd541679613d5283";
static const char composite_public_sha256[] =
    "1a134af43e9a24770c9817149a1f9e6f523ebe81e9291803a3db0333935379c3";
static const char composite_signature[] =
    "c7cb5af53216efe01bc23f0e2295ba73624283b69dfe80583038a66aecbfd2fd"
    "10bbd55940c5960bd5c818cad4d90f6b7cd9674d78141f1ac93c1c92cf66134c"
    "1a6b0b51b09f6e675d2c0f503d881e115e2a8fc018e70d8b1504acf7391ac77b"
    "da2960e294f85974736081497cb7930108d8ef78cbc3aed9dad222c49d732780"
    "7a558e26af6e507dff734e08579edb8621c23f1d4889b5830da857c4a1c79e5c"
    "b80b568dd97d6fc92b733fad9bd92f1a622be12112e2d3f6d94cd74278f55dd2"
    "7a41bb907d46e7a4f69393cdec036f79058044e85ee6357d8d39d7a398c10448"
    "6912688df2b2efc295893f77c01db11c424a3f265bf805ab17114c6ac3b2ac8d"
    "ad4f545ccc46b7b328e4bc77aecc5788c8950833a666dbe16cbb2b3a7a086fc4"
    "c2e364621c5b834d8518e6bc7390b3df4c20d094e87593d308e93569b2d44fcd"
    "ed577b17b66fe9b9afac99e57b035c4ba32c79351ba50234668339debc67a6a7"
    "c0f980847797d7a22f47660fdbea0d9771a2bf2579411728d20b1713e9b51d55"
    "bc3dfa1f36122a3b4a755e1ebc83eb0537684ff561e81a2ed06edcf4e8004dbb"
    "0da940af79e1bcde4a0c180030ca28e5fd026d1201b5a6c8a1a0e0213ae53d2f"
    "9d93fbe2bb45e342850ca83649293981e8f02affac0b15fd379352f225361679"
    "43fb180cf05a4b4ddfb08642ae9f678405cc4c1138ddbada07b168bd6c92ed76"
    "e37998bde78026c302f7f073bb8789a4ed36f95c369089cf779e884138bad4c3"
    "3668fc660d0440cdc0dc61eac77bd5657df9d48c810263e713d402c850d68add"
    "af2644db0b3259e80838b7fa8726d9ac9ee3613b81560f847b65d407c232470f"
    "2f5e7ed1f43f9f3f592552caf3e6b4077f656f5efa422903e23f0241976f6264"
    "b4267b341403ce501be74c86df24076ff73db3b7a3f9eaa96fc841041f54d62c"
    "cbccf3619761b93dabc18e60ae6210491ffa07917ad9d4363bf08b1b1f510b43"
    "a94332cf771a960a6fee35fa1f1f747bc266e6bbc10522b2de89c64c039349ed"
    "87da661a57ab114d52710a439143c154c82cf07ee112f601a34f05196d6f64d6"
    "6908c86028fb09b08fc123a1268285f9ffe19ce48948b23e2a050b1296e7902c"
    "b714546a661633111095ba3ad11e27387ea951dc3f6a18fb9fd9b870abec2834"
    "023b84084ae3600a84cc7f0427b00bd1b5d9abf84942a24f8217e58c12debd2c"
    "1bfecaa6fba722146eb92b856908dd7c09e04776cbeab7ba74c7549ccd1b66bb"
    "04fbed8ff8c5375be929cc46b7ce3b3660274f69ae1d474f13de4cbae2c1e461"
    "3335a945751c1a0e23e8055701a057d80fb22501c06f31965ed571bc1c49e5dc"
    "0bffd77f6a422c42452f2263bf25329deb4993fcfa8fa208f867b4625f13e5d4"
    "1ac4aeeac88402d4d00d629613fc7b79f2e4ced0c1071da1167016530fcb8736"
    "e4ef21587b5def26d4619022e18bb4a1c22eb96dad2cef76e4f486b64fdca688"
    "7f0ba0989959e1b30ed0e9e93780e45d05347b9811303b5fd4ae7b7613d75bdd"
    "fffea908e43277ec8eabdf1c126ff81940fd16b074468d4f6922003665610ccd"
    "5e16268d118dd473466a6dcef8ad1674c71279cbcd4bbeeb01ad0974b8cd2b83"
    "f92495b7987be610369a5d312cb246d9c95b7000c4331a4564aa2fe7137369df"
    "dea7bd454be6b1b4cf21464b6e74d4b01ff9d09137f334263b0852e9b833ea2a"
    "62d2a9bf1a8ed246b533444a153884e0e622ae762181c15d06d512f1430dbf5d"
    "5dd57b18a333998956b8517f2ebc38dd1f92ee53bcdbcb6ecef8897c3e23d2dd"
    "cca82a1f3f2aabdd98f5273862e4097be0e82a51f8994ec40e8f58dd1256887d"
    "21d146ba3423c10ba55b2e32974cfadffe09742adb5f3e74ead3fe54e008aa53"
    "a706a53e745314ba4616de8bcc6dc79807a4a47d395812a7f60576a77c3a4e61"
    "e75041303fa181323f4db05213c5059cd98db68c5bf76f51bf5903659991df4f"
    "d1d877666993c3b4866cbe2d037c6d6a87bab96cbd954f8cd7772b6fd01c73aa"
    "7997b577368bcd5c1eefb1ea1c4c031dc80a08134d7ef29cc79c09b934fc2f23"
    "9b050d0d04990f837400c76fc62ed1e928b34f96758d7b00912f030c5aab3536"
    "36bdc258d6ed1290ceb77fed67b07d6ac4e0b02a94dba60040fea5b9972dfd91"
    "11ea4850b0bef808ec602f46ec058e9f33d07eb418c20c18724a04cba4687896"
    "5ebf0fb88ad2578332994cfd162e7d1ad58fdcc4c7b34495e8421ed5fe860fea"
    "d21beedd94da53258a52479c0c06ab29334eccc4897da8d3630057b76e9e3a16"
    "40e0efcc35eb46053ca3c099c1c729f1214ff8f30de3362bc9e218f326fc837e"
    "a5f150bc33d901a0d75cfa384620603348c8d106aad73c04084e3450f7962443"
    "07565e26f170a9fb665f4c409f863b34594aa65830a6010950866c953a28cccc"
    "64c9c27d8dfbfd3e1ae2ffec3872380aa04b50752e6f8ded80c96c75881b4045"
    "482fb8f07367d2edd5f71abd7b9922e8004c62f43dfb77d34e0c9128cd5ae156"
    "1a594651dc704a45ad10ab208cc3cd7acae8f591a5e64ad3e6a88fbec5ebf95c"
    "964ee61243d5291204aac1a9fe6b696cac6938afeffe6355c2c37e95431ebe32"
    "4b070aa8a060175bd5e558d62ea1df7f2d84a4eb1e0d95871f15696a435f90a6"
    "b6402f06e91a7a89640a97ab5a867860e87bd538d4f1f3e2ddc9c9c6d90054c6"
    "0380cd3bc7c361e7109cfe2cb98b55262fc480e0d9b9314731df9169a7545ef5"
    "ec957067e3a96585e843505e798f306efcd7fddec2bc5ac170dead7e25f7b3c2"
    "ca70330c1c461a57455aa1de20c332508dbc8e5a97e5688b275392cf4171ac4b"
    "cd101ee82dae3758dec9ebebfb7211b2d341945986f8c4fc314459201c64c59e"
    "fa230c8a5c0db92297a4b0cc69ed75a1f4fd8e9ec2f6fbf3ec9a7d4716f8f796"
    "b85f45791d99e61fdbb38fc5422cf6c1ad1efe8bd94bb050e102f348282352d4"
    "ab1d57209bcb539a33fcbcf26d7b93dbb40d1f7683a38638001198ee8d62dc00"
    "c78f791a306a93359273d8d7a1746dfbd99d394321232dc3fec584a4a888514c"
    "5c28223409e2c853c6f7492ca7dceca90db051f00f730dee82c486543df2f012"
    "8e8c1869cc82bab2db09c1768875a434bb2ee1f141b320785e93b26f70c9699a"
    "8c68ece9daa0a4900393df6ca2bbeea6e4d3ec94a4e68eaa87717fbc109d2fb9"
    "e402fc21d6d5db41cd8d78590491167d669bff1e272dc4933a3b6dd26025e3b8"
    "5f8290a60599de84b27a4dca1ab749352cf925401e611e9cd1eddde65e71d8ee"
    "bd1ab5bb9d9825703934db02aa39a2546a7e93cba357a0e939421ab5ff48d03e"
    "5f7a901314fda167906512976704483b4773f14910bc41344958c2a78e5fbeb3"
    "2810797fffc3b6fbce8753bfc8a317617f4b3bd783df114d32cb43fe9c6be434"
    "278f16d87871f03dcf4c7f2be141c7d7b397237a97a16dd2eaed6c602ea121a7"
    "9ed92cf1384106e3422a8d208da31e1f95afbc72709d6261a22bb70ad8db84cc"
    "f1df5a5db22ef0e2d1460a7adf02da8300eab102d1423d2782859d36e36648cd"
    "203b2d9bd2cfd11121f91fe0807fb725d715e88eeba96f9b701fabe40e4e0bd2"
    "b2c2168adb795c142acdb8178936663966b505f5dd636c460903befa0e2a58f0"
    "3a2b678e85cd9395e13d0a09d372d326f4d17be4276fa5412ac08a1df8b21c35"
    "fb01fad02c8e6f29510f734a8270e0bb7b733092849d5f4b69ecd0df374b5f94"
    "c2677f8ea3fcfe81104822208734e6bfa8d1c0ee6d7c544bc53daf304c2e5088"
    "22f9f614a2079d14325874c9e4f4d7d199ec27b34fad30c9465f54a458ca1c72"
    "d03bd44788b33fb038bde045b143cc798b6b0fdb5737a2021dd20cc3c00ede83"
    "ecd7746af05d1cafc60e8203f0aa8413207328dd4fe318f1300638b6b76258a5"
    "1dc61a43d01bfcdd67f380d8864984d2111110dc4222b3cd648ac8ce831f87d6"
    "7d05d856f13e3a3a8cc5390ce7f87edd80f6306217c58ce4852f6ca9798bbb57"
    "0d882fc306e094cc4e0edbd5bd7e1e51a33ab62d6924a2f63a9174ac389d081e"
    "51d87b7141820164f34e80c97f128f0a04aae0ca3e8551790d8add622241b936"
    "079137a938d075026efa487abc0fcef34896dd8ea0927f7a61f6ced3a8e4848e"
    "072f641bc9eec9ac97880d63922f6b3a7731a82e27f06fec67ebe225ce175303"
    "63977ff402dcdd23c383d948b3ed8f2ab5831c507f51ff89939fc4712f27ae40"
    "a685a2681a239412a1974e6dded772a26a7fb1013f2e33938f1a390aba5cc8c1"
    "627b9ad077a31adda04fdc9df7eff3510926f4803ee1a556f7e367fc26d04ff6"
    "2799ddf159ee5d0b34b9a3cb65681ce67ae4fdb0e410ffbf2034f1086ccc403e"
    "6152d70b98cec53a37820a2961f4b5516ccadd0b5ac2a69026192c76ecd087fe"
    "3770727166600e97591329046da1b14879103df5d4c71ccce37ea6130ff083cd"
    "f09c5b86935084e375ff77962c851ae97cf035c8844b8e7c7b5bda2d39953d2c"
    "64e52241c7c74ab55a4d51fda17f8e73a13b11fcb1b42933d49e3b615388bd23"
    "631c98b84ca802a4e3fa82898acda12cbc7edf797c6368b7ccfc3b9c7de4f636"
    "ed866ca0bb690e5c09e6b16b3e7aa3f16ddb65a72c788ed5e64b7a4b1bf69be8"
    "13861e9b9354d769f9014b5be64f868bca085b6fde6f82136e9ded0bfe3876f6"
    "fc08c88aeef3e327e9d42faef7666403f46ab637b6a6d1d968ae0ad953f2db5e"
    "6895b04fe331086352aae19f7f26334e8583cd578a44a0e1030b76e19828e93f"
    "aa351afbb2ad2f9d86ce06485c9fb4ffaaf35f792761eff0d42b65cfe559e4d8"
    "d4c6179d40d48714f91ee5c7421a59ba86303b7a06ae8675c0bb8b23f90312e6"
    "54e10c860b8783f50e0c75249a3e957d1d405c76de3c6ca24a25a0b100f8e5ac"
    "ed3c29b81286305150b5775902b2ef7ca45f9382f8b12b354dfe93f9c3a63944"
    "dff780eeafb8e883a16e5767739c4d59d83c5d58f0ee13c4e94d8bffa54cd648"
    "ea0da1bf7ef245899553e3879b03cf067344e177a3b97cd8db8a7b27debdc283"
    "355145a23416f30ddf3b8291f9be78ad5fb36086af2c2c2e24dad3de0721f324"
    "d0245417e0341722538b8be7778beb6fbf528e6c6bc9af853788f1da364f147e"
    "312e0ef6968b69b963e139a6b364287a4b6c6a2b9643c493462a83f132b57039"
    "28aee8da954df1f7cb027b4de1acc0ae7a1fc46ac12e91c7fd3ab0ba9846def8"
    "490ba884cb3e171f00a28e34d4bd71487d1c5bff65cee9c6761bffcb180667c0"
    "68676c75adaeabe6c03ae077653f62f0f5b4488a4b5375bd637104eb20a407d9"
    "98a3c882d5690c0f1ca59c22bdc73c23e44f4b7251db71425e00027831976c60"
    "32a08657782b43ca98f147820c9e0e308cb05ef8c3408224dd3133b73f2178cf"
    "ce16a9251dc4fe202ba6c69c1c0f38830ad3acd7a9d821e1c2d10782d7a1c617"
    "db855922fde34d69d2644d7e09a9872a687ae21c946543ef9020de3911d985b2"
    "11a4492b96d321cb69d2548275170ddb3a2aaf4bf3a7f6c95696570c1f27693e"
    "c153e7c9157df2e69c32255dac6411139000e02506ae0bed9e472a7a48685e54"
    "785ee41f94713047c54508f062f9b81342c6aa8b81ef7c1b21ff8d1d4af5c1fe"
    "950e3a32eb132d0b4c5531649dcaf7ea8fa57ba6fa83a5f2d561bb60f910ac0b"
    "034ad3ffa319a67b8e59be9d0e801ca09c6ac20ac32bf032fca973fdd4c56db7"
    "de13ab6a13ab73d1fe2ed87e9e7665ad0836edec1b4f01c032e66c117e9dc983"
    "340c27c04175b91cc41474df5ae3e016181b7d6b170745c26c34e8c4de9961f5"
    "2afb62e0d102bf0b0b67c8095378c5cec9a74770cff7ad9260a5ddca58053b5b"
    "80b310819dc24826e19ffdbf48b6fec9e740c89efcbeee2b8b5045a8e49b6974"
    "63541782c35070c7b9439b256e1f50fe857bb709a17fd769949362c71eb4cf13"
    "2e7c7b51532cd25cadd5531b659fb095fa55fd3a259bf7a1775d6589acc0d3f8"
    "626f0153b4fd13b21e7f4b869025a8908cddb3eea6e4e35a256d6133186f1069"
    "b40ccabf932fed14828bf9230f114ab825a3f42eb2dd2d845738ecb35f290986"
    "c13dceb26e4823c6b038d0c65ab0eedbcf5fb0ae475f6d34c222b504a373ab53"
    "da64bdf7f98c9f540558c57b274fba094bed588e38cd6f28936ffce145b415c8"
    "e4c47202122c02ad135ffad79cbbdc289154b61151d5af859b6bd5f2d93f837b"
    "641bf17b52c59645f1451ce6c976dfc6b7e9a6618e649671030ec3fad2d4b6ed"
    "7821ef616d17e945edfb3de504a5cd2a3db3232320150cd306107b22b2a37ce4"
    "5dd952d54e2ad62d08bcb67384c75938ef9a0dd2a752f5a3e63b48bfe2586b64"
    "1c574715c6c020e56239eba10f9945c7fefcdbfe7c1b3e98a87eb7cb36576fba"
    "404548a9e61128365d65ceebeef6fc2577c2c57795bcccd7f22084a60a255e95"
    "9b9cc7c9d5db4242484c739096b8e90000000000000000000000000000000000"
    "0000000000000000000000050f13191c26272f";

/* A Diffie-Hellman key of RFC 2409's second Oakley group, generator 2,
   from `private_hex` (none for a peer's) and `public_hex`. */
static EVP_PKEY *oakley(const char *private_hex, const char *public_hex)
{
    static const char prime[] =
        "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
        "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
        "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
        "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece65381ffffffffffffffff";
    BIGNUM *p = NULL, *g = NULL, *x = NULL, *y = NULL;
    BN_hex2bn(&p, prime);
    BN_dec2bn(&g, "2");
    BN_hex2bn(&y, public_hex);
    if (private_hex != NULL)
        BN_hex2bn(&x, private_hex);
    OSSL_PARAM_BLD *build = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *from = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
    if (build != NULL && OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_FFC_P, p) == 1
        && OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_FFC_G, g) == 1
        && OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_PUB_KEY, y) == 1
        && (x == NULL || OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_PRIV_KEY, x) == 1)
        && (params = OSSL_PARAM_BLD_to_param(build)) != NULL && from != NULL
        && EVP_PKEY_fromdata_init(from) == 1)
        EVP_PKEY_fromdata(from, &key, x != NULL ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
                          params);
    EVP_PKEY_CTX_free(from);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(build);
    BN_free(p);
    BN_free(g);
    BN_free(x);
    BN_free(y);
    return key;
}

/* Each algorithm atomos-openssl fetches by its name, held to a known
   answer: what a test of that crate reads from its code and finds here,
   each name as it is fetched (crates/atomos-openssl/tests/proved.rs). */
static void fetched_by_atomos(void)
{
    /* RFC 8452 appendix C.2 (the vectors atomos-cryptography's seal.rs
       holds): nothing sealed, then 8 bytes, under the key 01 00.. and the
       nonce 03 00... */
    const char *siv_key = "0100000000000000000000000000000000000000000000000000000000000000";
    held(enciphered("AES-256-GCM-SIV", siv_key, "030000000000000000000000", "", "", "",
                    "07f5f4169bbf55a8400cd47ea6fd400f"),
         "AES-256-GCM-SIV, RFC 8452 C.2, nothing sealed");
    held(enciphered("AES-256-GCM-SIV", siv_key, "030000000000000000000000", "", "0100000000000000",
                    "c2ef328e5c71c83b", "843122130f7364b761e0b97427e3df28"),
         "AES-256-GCM-SIV, RFC 8452 C.2, 8 bytes sealed");
    /* RFC 5297 A.1, the deterministic example: the tag is the synthetic
       IV. */
    held(enciphered("AES-128-SIV",
                    "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", "",
                    "101112131415161718191a1b1c1d1e1f2021222324252627",
                    "112233445566778899aabbccddee", "40c02b9690c4dc04daef7f6afe5c",
                    "85632d07c6e8f37f950acd320a2ecc93"),
         "AES-128-SIV, RFC 5297 A.1");
    /* C2SP's Wycheproof, aes_siv_cmac_test.json, the 512-bit keys' test
       302 (as atomos-cryptography's nts.rs holds it). */
    held(enciphered("AES-256-SIV",
                    "c25cafc6018b98dfbb79a40ec89c575a4f88c4116489bba27707479800c01302"
                    "35334a45dbe8d8dae3da8dcb45bbe5dce031b0f68ded544fda7eca30d6749442",
                    "", "deeb0ccf3aef47a296ed1ca8f4ae5907", "beec61030fa3d670337196beade6aeaa",
                    "a2626aae22f5c17c9aad4b501f4416e4", "5865208eab9163db85cab9f96d846234"),
         "AES-256-SIV, Wycheproof test 302");

    /* RFC 9001 appendix A.1: the client's initial secret expanded from the
       initial secret, and its packet key from that, by TLS 1.3's
       HKDF-Expand-Label. */
    unsigned char secret[32], out[64];
    bytes_of("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44", secret,
                  sizeof secret);
    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    const char *labels[] = {"client in", "quic key"};
    const size_t lengths[] = {32, 16};
    const char *expected[] = {
        "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea",
        "1f369613dd76d5467730efcbe3b1a22d",
    };
    for (int step = 0; step < 2; ++step) {
        EVP_KDF *kdf = EVP_KDF_fetch(NULL, "TLS13-KDF", NULL);
        EVP_KDF_CTX *context = kdf == NULL ? NULL : EVP_KDF_CTX_new(kdf);
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
            OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secret, sizeof secret),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PREFIX, "tls13 ", 6),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_LABEL, (void *)labels[step],
                                              strlen(labels[step])),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_DATA, "", 0),
            OSSL_PARAM_construct_end(),
        };
        int derived = context != NULL && EVP_KDF_derive(context, out, lengths[step], params) == 1
                      && is(out, lengths[step], expected[step]);
        held(derived, step == 0 ? "TLS13-KDF, RFC 9001 A.1, the client's initial secret"
                                : "TLS13-KDF, RFC 9001 A.1, the client's packet key");
        if (derived)
            memcpy(secret, out, 32);
        EVP_KDF_CTX_free(context);
        EVP_KDF_free(kdf);
    }

    static unsigned char public[4096], wrapped[2048], seed[64];
    unsigned char shared[64];
    size_t public_length = 0, shared_length = sizeof shared;
    size_t seed_length = bytes_of(hpke_pq_seed, seed, sizeof seed);
    EVP_PKEY *kem = seeded("ML-KEM-1024", OSSL_PKEY_PARAM_ML_KEM_SEED, seed, seed_length, public,
                           sizeof public, &public_length);
    held(kem != NULL && public_length == 1568
             && digested_as(public, public_length,
                            "b45440fa44f6a7046ecf45d77fdd4fd9f02982defa787501ba365f0c264d9f73"),
         "ML-KEM-1024's key of a seed, draft-ietf-hpke-pq-05 A.3");
    size_t wrapped_length = bytes_of(hpke_pq_encapsulated, wrapped, sizeof wrapped);
    EVP_PKEY_CTX *opening = kem == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(NULL, kem, NULL);
    held(opening != NULL && wrapped_length == 1568 && EVP_PKEY_decapsulate_init(opening, NULL) == 1
             && EVP_PKEY_decapsulate(opening, shared, &shared_length, wrapped, wrapped_length)
                    == 1
             && is(shared, shared_length,
                   "ef4fb9e654c1f7cfe66da7f2d0ed39429067dfdf3b65723ae941221177f55552"),
         "ML-KEM-1024's secret decapsulated, draft-ietf-hpke-pq-05 A.3");
    EVP_PKEY_CTX_free(opening);
    EVP_PKEY_free(kem);

    seed_length = bytes_of(composite_seed, seed, sizeof seed);
    EVP_PKEY *dsa = seeded("ML-DSA-87", OSSL_PKEY_PARAM_ML_DSA_SEED, seed, seed_length, public,
                           sizeof public, &public_length);
    held(dsa != NULL && public_length == 2592
             && digested_as(public, public_length, composite_public_sha256),
         "ML-DSA-87's key of a seed, RFC 10073 appendix E");
    /* M' (RFC 10073 section 2.2): the prefix, the composite's label, the
       empty context's length byte, and the message's SHA-512; ML-DSA's
       context is the label. */
    static const char label[] = "COMPSIG-MLDSA87-ECDSA-P384-SHA512";
    static const char message[] = "The quick brown fox jumps over the lazy dog.";
    unsigned char represented[32 + 33 + 1 + 64];
    unsigned int digest_length = 0;
    memcpy(represented, "CompositeAlgorithmSignatures2025", 32);
    memcpy(represented + 32, label, 33);
    represented[65] = 0;
    int hashed = EVP_Digest(message, strlen(message), represented + 66, &digest_length,
                            EVP_sha512(), NULL) == 1;
    static unsigned char signature[8192];
    size_t signature_length = bytes_of(composite_signature, signature, sizeof signature);
    OSSL_PARAM context_string[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)label, 33),
        OSSL_PARAM_construct_end(),
    };
    EVP_MD_CTX *verifying = EVP_MD_CTX_new();
    held(dsa != NULL && hashed && verifying != NULL && signature_length == 4627
             && EVP_DigestVerifyInit_ex(verifying, NULL, NULL, NULL, NULL, dsa, context_string)
                    == 1
             && EVP_DigestVerify(verifying, signature, signature_length, represented,
                                 sizeof represented)
                    == 1,
         "ML-DSA-87's signature verified, RFC 10073 appendix E");
    EVP_MD_CTX_free(verifying);
    EVP_PKEY_free(dsa);

    /* RFC 2409's second Oakley group: two private exponents, the SHA-256
       of "atomos proof: alice" and of "atomos proof: bob", their public
       values 2^x mod p and the secret each agrees, worked out by the
       definition in integers of another implementation (Python's), the
       secret padded to the prime's 128 bytes as the Secret Service's
       transfer takes it. */
    EVP_PKEY *alice = oakley(
        "b88ca2c40f20bda8e5757192bc5bff5ac230af06d8571cf0e62a603095b1a89c",
        "03e75f56afff4a7d29c5f1b1e2249aa409a19abefbd62974c864dccc84269a20"
        "6765439d41038e61553bcfa29d61a74dc4ea45608a824b5264934d5d54cafca3"
        "6936f93962c4e49a5cb97c48eb11e2ba1c725049bec99afcfa11eb715df27ec3"
        "67ddd358c9bdfc5524ced11779af40ae11755dde49d69e24af939c2182b7ebe1");
    EVP_PKEY *bob = oakley(NULL,
                           "026a9411f94d586329ab4892d4c1be18d2c8b44009f0147205c8d7a76370c01c"
                           "6331f2434b603ce9dde30f82223cd2d35e9bbff86e4c33f0b139f854b7056f35"
                           "a8a273c3131aefaf4251653f2543d80754f7b19d8adb590a86527063261b0177"
                           "43e0a4609cbf1031f385cd4f7059a5c68f982393e739f96e77cd6e0e00dc2177");
    unsigned char agreed[256];
    size_t agreed_length = sizeof agreed;
    EVP_PKEY_CTX *agreeing = alice == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(NULL, alice, NULL);
    held(agreeing != NULL && bob != NULL && EVP_PKEY_derive_init(agreeing) == 1
             && EVP_PKEY_CTX_set_dh_pad(agreeing, 1) == 1
             && EVP_PKEY_derive_set_peer(agreeing, bob) == 1
             && EVP_PKEY_derive(agreeing, agreed, &agreed_length) == 1 && agreed_length == 128
             && is(agreed, agreed_length,
                    "d8b89ecb66c187ee4182366e044f458372ba9034320c1ef03661aa8a33c2548c"
                    "4da0419077f3e5cc4f7306b8da7915d2431e58a89d2bb72353a3bedb24915e09"
                    "eb31a0171e23ae5ea42b3237a8b64f9596a68b879f00a95d5f11953e0f4aae3e"
                    "9f6f6446807192b98ed2ae9c4ee1434947559298fe7a87834a3026bee57a442b"),
         "DH in RFC 2409's second Oakley group, a known agreement");
    EVP_PKEY_CTX_free(agreeing);
    EVP_PKEY_free(alice);
    EVP_PKEY_free(bob);
}

/* Keys made here, and what each makes held to itself. */
static void round_trips(void)
{
    EVP_PKEY *kem = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-1024");
    EVP_PKEY_CTX *sealing = kem == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(NULL, kem, NULL);
    unsigned char wrapped[2048], secret[64], opened[64];
    size_t wrapped_length = sizeof wrapped, secret_length = sizeof secret;
    size_t opened_length = sizeof opened;
    int sealed = sealing != NULL && EVP_PKEY_encapsulate_init(sealing, NULL) == 1
                 && EVP_PKEY_encapsulate(sealing, wrapped, &wrapped_length, secret,
                                         &secret_length) == 1;
    EVP_PKEY_CTX *opening = kem == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(NULL, kem, NULL);
    held(sealed && opening != NULL && EVP_PKEY_decapsulate_init(opening, NULL) == 1
             && EVP_PKEY_decapsulate(opening, opened, &opened_length, wrapped, wrapped_length)
                    == 1
             && wrapped_length == 1568 && opened_length == 32 && secret_length == 32
             && memcmp(secret, opened, 32) == 0,
         "ML-KEM-1024: a secret decapsulated as it was encapsulated");
    EVP_PKEY_CTX_free(sealing);
    EVP_PKEY_CTX_free(opening);
    EVP_PKEY_free(kem);

    EVP_PKEY *dsa = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-87");
    EVP_MD_CTX *signing = EVP_MD_CTX_new();
    EVP_MD_CTX *verifying = EVP_MD_CTX_new();
    static unsigned char signature[8192];
    size_t signature_length = sizeof signature;
    const unsigned char *message = (const unsigned char *)"the line's own build";
    held(dsa != NULL && signing != NULL && verifying != NULL
             && EVP_DigestSignInit_ex(signing, NULL, NULL, NULL, NULL, dsa, NULL) == 1
             && EVP_DigestSign(signing, signature, &signature_length, message, 20) == 1
             && signature_length == 4627
             && EVP_DigestVerifyInit_ex(verifying, NULL, NULL, NULL, NULL, dsa, NULL) == 1
             && EVP_DigestVerify(verifying, signature, signature_length, message, 20) == 1,
         "ML-DSA-87: a signature of 4627 bytes verified");
    EVP_MD_CTX_free(signing);
    EVP_MD_CTX_free(verifying);
    EVP_PKEY_free(dsa);

    EVP_PKEY *one = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    EVP_PKEY *two = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    unsigned char first[64], second[64];
    size_t first_length = sizeof first, second_length = sizeof second;
    EVP_PKEY_CTX *a = one == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(NULL, one, NULL);
    EVP_PKEY_CTX *b = two == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(NULL, two, NULL);
    held(a != NULL && b != NULL && EVP_PKEY_derive_init(a) == 1
             && EVP_PKEY_derive_set_peer(a, two) == 1
             && EVP_PKEY_derive(a, first, &first_length) == 1 && EVP_PKEY_derive_init(b) == 1
             && EVP_PKEY_derive_set_peer(b, one) == 1
             && EVP_PKEY_derive(b, second, &second_length) == 1 && first_length == 48
             && second_length == 48 && memcmp(first, second, 48) == 0,
         "ECDH over P-384: one secret on both sides");
    EVP_PKEY_CTX_free(a);
    EVP_PKEY_CTX_free(b);
    EVP_PKEY_free(one);
    EVP_PKEY_free(two);
}

int main(void)
{
    OSSL_PROVIDER *standard = OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER *legacy = OSSL_PROVIDER_load(NULL, "legacy");
    held(standard != NULL, "the default provider loaded");
    held(legacy != NULL, "the legacy provider loaded, from where the library looks of itself");
    digests();
    macs_and_derivations();
    ciphers();
    agreements_and_signatures();
    fetched_by_atomos();
    round_trips();
    printf("atomos proof openssl: %s, providers and known answers, %d cases, %d failed\n",
           OpenSSL_version(OPENSSL_VERSION), cases, failed);
    OSSL_PROVIDER_unload(legacy);
    OSSL_PROVIDER_unload(standard);
    return failed == 0 ? 0 : 1;
}

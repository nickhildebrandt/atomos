/* Links against libssl.so.3 and libcrypto.so.3 (versioned OPENSSL_3.0.0 ...). */
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <stdio.h>

int main(void)
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int size = 0;
    const EVP_MD *(*sha256)(void) = EVP_sha256;
    if (!EVP_Digest("abc", 3, digest, &size, sha256(), NULL))
        return 1;
    SSL_CTX *context = SSL_CTX_new(TLS_method());
    if (context == NULL)
        return 2;
    printf("%s %u %02x%02x %lx\n", OpenSSL_version(OPENSSL_VERSION), size, digest[0], digest[1],
           (unsigned long)OpenSSL_version_num());
    SSL_CTX_free(context);
    return 0;
}

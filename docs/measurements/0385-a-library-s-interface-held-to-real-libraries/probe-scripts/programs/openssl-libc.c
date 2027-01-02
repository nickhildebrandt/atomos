/* Calls malloc and calloc, which libcrypto also imports, in an order that
 * differs between its clang -O2 and -O1 builds. */
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>

int main(void)
{
    void *(*volatile allocate)(size_t) = malloc;
    void *(*volatile zeroed)(size_t, size_t) = calloc;
    char *one = allocate(16), *other = zeroed(4, 4);
    printf("%s %d\n", OpenSSL_version(OPENSSL_VERSION), one != NULL && other != NULL);
    free(one);
    free(other);
    return 0;
}

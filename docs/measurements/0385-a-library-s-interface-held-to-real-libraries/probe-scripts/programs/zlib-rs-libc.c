/* Calls memcpy and bcmp, which libz also imports, in an order that differs
 * between its clang opt-level 3 and 2 builds. */
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <zlib.h>

int main(void)
{
    void *(*volatile copy)(void *, const void *, size_t) = memcpy;
    int (*volatile compare)(const void *, const void *, size_t) = bcmp;
    char into[8];
    copy(into, "zlib-rs", 8);
    printf("%s %d\n", zlibVersion(), compare(into, "zlib-rs", 8));
    return 0;
}

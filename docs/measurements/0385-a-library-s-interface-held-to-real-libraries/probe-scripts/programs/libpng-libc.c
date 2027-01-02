/* Calls ferror and remove, which libpng also imports, in an order that
 * differs between its clang -O2 and -O1 builds. */
#include <png.h>
#include <stdio.h>

int main(void)
{
    int (*volatile failed)(FILE *) = ferror;
    int (*volatile unlink_file)(const char *) = remove;
    printf("%lu %d %d\n", (unsigned long)png_access_version_number(), failed(stdout),
           unlink_file("/nonexistent/atomos-probe") != 0);
    return 0;
}

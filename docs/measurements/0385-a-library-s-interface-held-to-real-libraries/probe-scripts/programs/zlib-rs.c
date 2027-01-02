/* Links against libz.so.1: functions only (zlib exports no data object). */
#include <stdio.h>
#include <string.h>
#include <zlib.h>

int main(void)
{
    const char *text = "hello hello hello hello";
    unsigned char packed[128], back[64];
    uLongf packed_size = sizeof packed, back_size = sizeof back;
    if (compress(packed, &packed_size, (const Bytef *)text, strlen(text)) != Z_OK)
        return 1;
    if (uncompress(back, &back_size, packed, packed_size) != Z_OK)
        return 2;
    /* A function's address taken: a canonical PLT entry in a non-PIE program. */
    int (*end)(z_streamp) = deflateEnd;
    printf("%s %lu %lu %d %d\n", zlibVersion(), (unsigned long)packed_size,
           adler32(0, (const Bytef *)text, strlen(text)), (int)back_size, end != NULL);
    return 0;
}

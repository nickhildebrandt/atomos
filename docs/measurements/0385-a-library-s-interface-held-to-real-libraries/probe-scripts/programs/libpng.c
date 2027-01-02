/* Links against libpng16.so.16: functions only (libpng exports no data). */
#include <png.h>
#include <stdio.h>

int main(void)
{
    png_structp read = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (read == NULL)
        return 1;
    png_infop info = png_create_info_struct(read);
    void (*destroy)(png_structpp, png_infopp, png_infopp) = png_destroy_read_struct;
    printf("%s %lu %d\n", png_get_libpng_ver(read), (unsigned long)png_access_version_number(),
           info != NULL);
    destroy(&read, &info, NULL);
    return 0;
}

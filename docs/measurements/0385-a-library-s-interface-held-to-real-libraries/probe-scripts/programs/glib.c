/* Links against libglib-2.0.so.0 and reads its data objects: glib_major_version
 * and friends (const guint), g_utf8_skip (through g_utf8_next_char) and
 * g_ascii_table (through g_ascii_isdigit) -- copy relocations in a non-PIE
 * program and in a GCC PIE one. */
#include <glib.h>
#include <stdio.h>

int main(void)
{
    GHashTable *table = g_hash_table_new(g_str_hash, g_str_equal);
    g_hash_table_insert(table, (gpointer)"key", (gpointer)"value");
    const gchar *text = "\xc3\xa4x7";
    const gchar *next = g_utf8_next_char(text);
    gchar *line = g_strdup_printf("%u.%u.%u %s %d %d", glib_major_version, glib_minor_version,
                                  glib_micro_version, (const char *)g_hash_table_lookup(table, "key"),
                                  (int)(next - text), g_ascii_isdigit(next[1]) ? 1 : 0);
    printf("%s\n", line);
    g_free(line);
    g_hash_table_unref(table);
    return 0;
}

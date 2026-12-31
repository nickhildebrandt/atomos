/* SPDX-License-Identifier: Apache-2.0 */

/* Verifies: REQ-BUILD-792. Technique: partition, differential. Oracle: specification, reference.

   The Public Suffix List the image carries at
   /usr/share/publicsuffix/public_suffix_list.dat -- the file libpsl's
   recipe lays from its release for the time service and the DHCP client
   (D-20261229-0227) -- is the list the library compiles in. libpsl's
   psl-make-dafsa compiles in the SHA-1 of the file it read
   (src/psl-make-dafsa:503-521@0.23.3), which psl_builtin_sha1sum()
   returns as 40 lower-case hexadecimal digits; the SHA-1 of the laid file,
   computed by the line's OpenSSL (FIPS 180-4), is the same. And the
   library reads the file as it reads its own list: psl_load_file() takes
   it, with as many suffixes, exceptions and wildcards as the built-in
   list, and both answer alike for a suffix of the list's ICANN section,
   one of its private section, a wildcard's and an exception's child, and
   a registrable name. The model read is the release's own tests
   (tests/test-is-public-builtin.c), never run (D-20261225-0414-8). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libpsl.h>
#include <openssl/evp.h>

#define LIST "/usr/share/publicsuffix/public_suffix_list.dat"

static int cases;
static int failed;

static void held(int holds, const char *what)
{
    ++cases;
    if (!holds) {
        ++failed;
        printf("atomos proof libpsl: %s does not hold\n", what);
    }
}

/* The whole of the file at `path` in `*bytes`, its length in `*length`;
   0 where it cannot be read. */
static int read_whole(const char *path, unsigned char **bytes, size_t *length)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    size_t room = 1 << 16;
    size_t got = 0;
    unsigned char *buffer = malloc(room);
    while (buffer != NULL) {
        got += fread(buffer + got, 1, room - got, file);
        if (got < room) {
            break;
        }
        room *= 2;
        unsigned char *grown = realloc(buffer, room);
        if (grown == NULL) {
            free(buffer);
        }
        buffer = grown;
    }
    int whole = buffer != NULL && !ferror(file);
    fclose(file);
    if (!whole) {
        free(buffer);
        return 0;
    }
    *bytes = buffer;
    *length = got;
    return 1;
}

int main(void)
{
    const psl_ctx_t *built = psl_builtin();
    held(built != NULL, "a list compiled in");
    unsigned char *bytes = NULL;
    size_t length = 0;
    held(read_whole(LIST, &bytes, &length), "the file " LIST " read");
    char digest[2 * EVP_MAX_MD_SIZE + 1] = "";
    if (bytes != NULL) {
        unsigned char sha1[EVP_MAX_MD_SIZE];
        unsigned int size = 0;
        held(EVP_Digest(bytes, length, sha1, &size, EVP_sha1(), NULL) == 1 && size == 20,
             "the file's SHA-1 computed");
        for (unsigned int at = 0; at < size; ++at) {
            snprintf(digest + 2 * at, 3, "%02x", sha1[at]);
        }
        free(bytes);
    }
    const char *compiled = psl_builtin_sha1sum();
    held(strcmp(digest, compiled) == 0, "the file's SHA-1 equal to the built-in list's");
    if (strcmp(digest, compiled) != 0) {
        printf("atomos proof libpsl: the file's SHA-1 %s, the built-in list's %s\n", digest,
               compiled);
    }
    held(strcmp(psl_builtin_filename(), "public_suffix_list.dat") == 0,
         "the built-in list compiled from public_suffix_list.dat");
    psl_ctx_t *read = psl_load_file(LIST);
    held(read != NULL, "the file read by the library");
    if (read != NULL && built != NULL) {
        held(psl_suffix_count(read) == psl_suffix_count(built), "as many suffixes");
        held(psl_suffix_exception_count(read) == psl_suffix_exception_count(built),
             "as many exceptions");
        held(psl_suffix_wildcard_count(read) == psl_suffix_wildcard_count(built),
             "as many wildcards");
        static const struct {
            const char *name;
            int public;
        } names[] = {
            {"com", 1},    {"co.uk", 1},       {"github.io", 1},
            {"anything.ck", 1}, {"www.ck", 0}, {"example.com", 0},
        };
        for (size_t each = 0; each < sizeof names / sizeof names[0]; ++each) {
            held(psl_is_public_suffix(read, names[each].name) == names[each].public &&
                     psl_is_public_suffix(built, names[each].name) == names[each].public,
                 names[each].name);
        }
        const char *registrable = psl_registrable_domain(read, "www.example.co.uk");
        held(registrable != NULL && strcmp(registrable, "example.co.uk") == 0,
             "www.example.co.uk's registrable domain example.co.uk");
        psl_free(read);
    }
    printf("atomos proof libpsl: the list laid and the list compiled in, %d cases, %d failed\n",
           cases, failed);
    return failed == 0 ? 0 : 1;
}

/* SPDX-License-Identifier: Apache-2.0 */

/* Verifies: REQ-BUILD-751. Technique: exhaustive, boundary. Oracle: specification.

   The C library's string and memory functions, as the line builds it and
   as a program built with the line's profile calls them (its
   -D_FORTIFY_SOURCE=3): memcpy, memmove, memset, memcmp, memchr, memrchr,
   strlen, strnlen, strchr, strrchr, strcmp, strncmp, strcpy, strstr and
   memmem at every alignment of their arguments within 64 bytes and every
   length to 130 and past the sizes the processor's variants change at --
   the variant the loader chose for this processor is what runs -- each
   held to the function's definition (C 7.26) as a byte-by-byte loop of
   its own works it out, nothing written outside what was asked; and the
   fortified calls: in bounds they do what the plain function does, past
   the bounds known only while the program runs they end it, by SIGABRT,
   saying so (glibc's manual, "Source Fortification"), and %n in a format
   the program can write is refused. The model read is the release's own
   string tests (test-memcpy, test-memmove, test-strlen, ...) and its debug
   tests (tst-chk1), never run (D-20261225-0414-8). */

#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(_FORTIFY_SOURCE) || _FORTIFY_SOURCE < 3
#error "a proof's program is compiled with the line's profile, -D_FORTIFY_SOURCE=3 among it"
#endif

static int cases;
static int failed;

static void fails(const char *what, size_t first, size_t second, size_t length)
{
    ++failed;
    if (failed <= 20)
        printf("atomos proof glibc: %s at %zu, %zu, length %zu: not as defined\n", what, first,
               second, length);
}

enum { ROOM = 65536 + 256, GUARD = 0x5a };

static unsigned char source[ROOM];
static unsigned char target[ROOM];
static unsigned char expected[ROOM];

static const size_t lengths[] = {255, 256, 257, 511, 512, 1023, 1024, 4095, 4096, 4097, 65536};

static size_t length_at(size_t index)
{
    return index <= 130 ? index : lengths[index - 131];
}

#define LENGTHS (131 + sizeof lengths / sizeof lengths[0])

static void filled(void)
{
    for (size_t each = 0; each < ROOM; ++each)
        source[each] = (unsigned char)(each * 7 + 3);
}

static void copies(void)
{
    for (size_t from = 0; from < 64; ++from)
        for (size_t to = 0; to < 64; ++to)
            for (size_t index = 0; index < LENGTHS; ++index) {
                size_t length = length_at(index);
                if (length > 4097 && (from % 16 != 0 || to % 16 != 0))
                    continue;
                memset(target, GUARD, to + length + 64);
                memset(expected, GUARD, to + length + 64);
                for (size_t each = 0; each < length; ++each)
                    expected[to + each] = source[from + each];
                ++cases;
                if (memcpy(target + to, source + from, length) != target + to
                    || memcmp(target, expected, to + length + 64) != 0)
                    fails("memcpy", from, to, length);
            }
}

static void moves(void)
{
    static unsigned char moved[8192];
    static unsigned char model[8192];
    for (size_t from = 0; from < 64; ++from)
        for (size_t to = 0; to < 64; ++to)
            for (size_t index = 0; index < LENGTHS; ++index) {
                size_t length = length_at(index);
                if (length > 4097)
                    break;
                for (size_t each = 0; each < sizeof moved; ++each)
                    moved[each] = model[each] = (unsigned char)(each * 13 + 1);
                /* The overlapping copy, by a copy of its own first. */
                for (size_t each = 0; each < length; ++each)
                    target[each] = model[from + each];
                for (size_t each = 0; each < length; ++each)
                    model[to + each] = target[each];
                ++cases;
                if (memmove(moved + to, moved + from, length) != moved + to
                    || memcmp(moved, model, sizeof moved) != 0)
                    fails("memmove", from, to, length);
            }
}

static void sets(void)
{
    static const int values[] = {0, 0xa5, 0xff, 0x100 + 0x11};
    for (size_t at = 0; at < 64; ++at)
        for (size_t index = 0; index < LENGTHS; ++index)
            for (size_t value = 0; value < 4; ++value) {
                size_t length = length_at(index);
                memset(target, GUARD, at + length + 64);
                memset(expected, GUARD, at + length + 64);
                for (size_t each = 0; each < length; ++each)
                    expected[at + each] = (unsigned char)values[value];
                ++cases;
                if (memset(target + at, values[value], length) != target + at
                    || memcmp(target, expected, at + length + 64) != 0)
                    fails("memset", at, (size_t)values[value], length);
            }
}

static int sign(int value)
{
    return (value > 0) - (value < 0);
}

/* A difference at `at` within `length`, its bytes 0x01 and 0xff: a
   comparison is of unsigned chars. */
static void comparisons(void)
{
    static unsigned char left[512];
    static unsigned char right[512];
    for (size_t offset = 0; offset < 64; ++offset)
        for (size_t length = 1; length <= 300; length += (length < 130 ? 1 : 17)) {
            for (size_t at = 0; at < length; at += (length < 40 ? 1 : 7)) {
                for (size_t each = 0; each < length; ++each)
                    left[offset + each] = right[offset + each] = (unsigned char)('a' + each % 26);
                left[offset + length] = right[offset + length] = 0;
                left[offset + at] = 0x01;
                right[offset + at] = 0xff;
                const char *l = (const char *)left + offset;
                const char *r = (const char *)right + offset;
                ++cases;
                if (sign(memcmp(l, r, length)) != -1 || sign(memcmp(r, l, length)) != 1
                    || memcmp(l, r, at) != 0 || sign(strcmp(l, r)) != -1
                    || sign(strcmp(r, l)) != 1 || sign(strncmp(l, r, length)) != -1
                    || strncmp(l, r, at) != 0 || strcmp(l, l) != 0)
                    fails("memcmp, strcmp or strncmp", offset, at, length);
            }
        }
}

static void searches(void)
{
    static char text[512];
    for (size_t offset = 0; offset < 64; ++offset)
        for (size_t length = 0; length <= 300; length += (length < 130 ? 1 : 17)) {
            char *s = text + offset;
            for (size_t each = 0; each < length; ++each)
                s[each] = (char)('a' + each % 25);
            s[length] = 0;
            ++cases;
            if (strlen(s) != length || strnlen(s, length + 5) != length
                || strnlen(s, length / 2) != length / 2 || strchr(s, 'z') != NULL
                || strchr(s, 0) != s + length || memchr(s, 'z', length) != NULL)
                fails("strlen, strnlen, strchr or memchr", offset, 0, length);
            if (length == 0)
                continue;
            for (size_t at = 0; at < length; at += (length < 40 ? 1 : 11)) {
                s[at] = 'z';
                ++cases;
                if (strchr(s, 'z') != s + at || strrchr(s, 'z') != s + at
                    || memchr(s, 'z', length) != s + at || memrchr(s, 'z', length) != s + at
                    || memchr(s, 'z', at) != NULL)
                    fails("strchr, strrchr, memchr or memrchr", offset, at, length);
                s[at] = (char)('a' + at % 25);
            }
        }
    /* strstr and memmem: periodic needles, a match at the end, none. */
    static const struct {
        const char *haystack;
        const char *needle;
        long at;
    } found[] = {
        {"aaaaaaaaab", "aaab", 6},
        {"abababababc", "ababc", 6},
        {"the line's own build", "own", 11},
        {"abcabcabd", "abcabd", 3},
        {"abc", "abcd", -1},
        {"abc", "", 0},
        {"xyxyxyxyxyz", "xyz", 8},
    };
    for (size_t each = 0; each < sizeof found / sizeof found[0]; ++each) {
        const char *in = found[each].haystack;
        const char *at = strstr(in, found[each].needle);
        const void *by = memmem(in, strlen(in), found[each].needle, strlen(found[each].needle));
        long expected_at = found[each].at;
        ++cases;
        if ((expected_at < 0 ? at != NULL : at != in + expected_at)
            || (expected_at < 0 ? by != NULL : by != in + expected_at))
            fails("strstr or memmem", each, 0, strlen(in));
    }
}

/* What the size of the buffers below is to the fortified calls: known only
   while the program runs. */
static volatile size_t runtime_size = 16;
static const char *volatile long_text = "sixteen bytes!!";

/* A child's end: run `call` in a child whose standard error is read back;
   whether it ended by SIGABRT, and what it said. */
static int aborted(void (*call)(void), char *said, size_t room)
{
    int ends[2];
    if (pipe(ends) != 0)
        return -1;
    fflush(stdout);
    pid_t child = fork();
    if (child < 0)
        return -1;
    if (child == 0) {
        close(ends[0]);
        dup2(ends[1], STDERR_FILENO);
        call();
        _exit(0);
    }
    close(ends[1]);
    size_t held_bytes = 0;
    ssize_t got;
    while (held_bytes + 1 < room
           && (got = read(ends[0], said + held_bytes, room - 1 - held_bytes)) > 0)
        held_bytes += (size_t)got;
    said[held_bytes] = 0;
    close(ends[0]);
    int status = 0;
    if (waitpid(child, &status, 0) != child)
        return -1;
    return WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT;
}

/* The size read once, so that the compiler knows the copy's length and
   the allocation's size for the same value: as a program allocates by a
   size and copies by it. */
static volatile char copied_first;

static void copied_past(void)
{
    size_t size = runtime_size;
    char *buffer = malloc(size);
    memcpy(buffer, source, size + 1);
    /* Read back, so that the copy is no store a compiler may drop. */
    copied_first = buffer[0];
    free(buffer);
}

static void string_past(void)
{
    char small[8];
    strcpy(small, long_text);
    puts(small);
}

static void printed_past(void)
{
    char small[8];
    snprintf(small, runtime_size, "%s", long_text);
    puts(small);
}

static void counted_in_writable(void)
{
    char format[] = "%n";
    int count = 0;
    printf(format, &count);
}

static void fortified(void)
{
    char said[512];
    char *buffer = malloc(runtime_size);
    ++cases;
    if (buffer == NULL || memcpy(buffer, "fifteen bytes!!", runtime_size) != buffer
        || memcmp(buffer, "fifteen bytes!!", 16) != 0) {
        ++failed;
        printf("atomos proof glibc: a fortified memcpy in bounds did not copy\n");
    }
    free(buffer);
    static const struct {
        const char *name;
        void (*call)(void);
        const char *message;
    } past[] = {
        {"memcpy past a buffer of a size known while running", copied_past,
         "*** buffer overflow detected ***"},
        {"strcpy past an array", string_past, "*** buffer overflow detected ***"},
        {"snprintf told more room than its array has", printed_past,
         "*** buffer overflow detected ***"},
        {"%n in a format the program can write", counted_in_writable,
         "%n in writable segment"},
    };
    for (size_t each = 0; each < sizeof past / sizeof past[0]; ++each) {
        int ended = aborted(past[each].call, said, sizeof said);
        ++cases;
        if (ended != 1 || strstr(said, past[each].message) == NULL) {
            ++failed;
            printf("atomos proof glibc: %s: expected SIGABRT and \"%s\", got %d and \"%s\"\n",
                   past[each].name, past[each].message, ended, said);
        }
    }
}

int main(void)
{
    filled();
    copies();
    moves();
    sets();
    comparisons();
    searches();
    fortified();
    printf("atomos proof glibc: string and memory functions, %d cases, %d failed\n", cases,
           failed);
    return failed == 0 ? 0 : 1;
}

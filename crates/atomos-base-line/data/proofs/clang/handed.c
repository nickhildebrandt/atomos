/* SPDX-License-Identifier: Apache-2.0 */

/* Verifies: REQ-BUILD-766. Technique: boundary. Oracle: specification.

   The line's Clang, not a library: a program's own variadic function, as
   the line compiles it with its profile, hands its floating-point
   arguments on as they were passed (C 7.16, the psABI's va_list), whatever
   its frame -- here to the C library's vsnprintf alone, so that nothing
   but the compiler stands between the call and its text. The frames are a
   page's (4 KiB), two pages (8 KiB), and 64 KiB and 1 MiB, past which
   -fstack-clash-protection probes the stack in a loop. 64 KiB is the
   buffer of MPFR's tests/tsprintf.c's check_vsprintf (read as the model,
   never run, D-20261225-0414-8), where the line measured
   mpfr_vsprintf(s, "%e", -1.25) saying "0.000000e+00": the fault was
   Clang's code for such a function (19.1.7 and the line's 23.1.8 alike),
   never MPFR's (measurement 0513). Each expected text is the C standard's
   (7.23.6.1) for the value. */

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static int cases;
static int failed;

static void held(const char *name, int frame, const char *expected, const char *got)
{
    ++cases;
    if (strcmp(expected, got) != 0) {
        ++failed;
        printf("atomos proof clang: %s from a frame of %d bytes: expected \"%s\", got \"%s\"\n",
               name, frame, expected, got);
    }
}

/* One function a frame: a buffer of its own on its stack, the arguments
   handed on to vsnprintf. */
#define HANDING(name, size)                                                                    \
    static void name(char *into, size_t room, const char *format, ...)                         \
    {                                                                                          \
        char own[size];                                                                        \
        va_list arguments;                                                                     \
        va_start(arguments, format);                                                           \
        vsnprintf(own, sizeof own, format, arguments);                                         \
        va_end(arguments);                                                                     \
        snprintf(into, room, "%s", own);                                                       \
    }

HANDING(from_a_page, 4096)
HANDING(from_two_pages, 8192)
HANDING(from_64_kib, 65536)
HANDING(from_1_mib, 1048576)

static const struct {
    void (*handing)(char *, size_t, const char *, ...);
    int frame;
} frames[] = {
    {from_a_page, 4096},
    {from_two_pages, 8192},
    {from_64_kib, 65536},
    {from_1_mib, 1048576},
};

int main(void)
{
    char said[256];
    for (size_t each = 0; each < sizeof frames / sizeof frames[0]; ++each) {
        int frame = frames[each].frame;
        frames[each].handing(said, sizeof said, "%e", -1.25);
        held("%e of -1.25", frame, "-1.250000e+00", said);
        frames[each].handing(said, sizeof said, "%d %f %s %.1f", 7, 2.5, "x", 0.3);
        held("doubles among others", frame, "7 2.500000 x 0.3", said);
        frames[each].handing(said, sizeof said, "%g %g %g %g %g %g %g %g %g", 1.0, 2.0, 3.0, 4.0,
                             5.0, 6.0, 7.0, 8.0, 9.0);
        held("nine doubles, past the eight registers", frame, "1 2 3 4 5 6 7 8 9", said);
    }
    printf("atomos proof clang: arguments handed on, %d cases, %d failed\n", cases, failed);
    return failed == 0 ? 0 : 1;
}

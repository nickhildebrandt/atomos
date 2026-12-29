/* SPDX-License-Identifier: Apache-2.0 */

/* Verifies: REQ-BUILD-749. Technique: partition, boundary. Oracle: specification.

   The C library's formatted output and input, as the line builds it: the
   printf family's conversions, flags, widths, precisions and positional
   arguments, snprintf's cut and its length of the whole, and the scanf
   family's conversions, sets, widths, assignments suppressed and its
   count -- each expected text the C standard's (7.23.6.1, 7.23.6.2) and
   POSIX's, worked out from the value, never from a run. The model read is
   the release's own stdio-common tests (tst-printf, tst-sscanf, tstdiomisc),
   never run (D-20261225-0414-8). */

#include <float.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int cases;
static int failed;

static void held(const char *name, const char *expected, const char *got)
{
    ++cases;
    if (strcmp(expected, got) != 0) {
        ++failed;
        printf("atomos proof glibc: %s: expected \"%s\", got \"%s\"\n", name, expected, got);
    }
}

static void counted(const char *name, long long expected, long long got)
{
    ++cases;
    if (expected != got) {
        ++failed;
        printf("atomos proof glibc: %s: expected %lld, got %lld\n", name, expected, got);
    }
}

static void same(const char *name, double expected, double got)
{
    ++cases;
    if (memcmp(&expected, &got, sizeof expected) != 0) {
        ++failed;
        printf("atomos proof glibc: %s: expected %a, got %a\n", name, expected, got);
    }
}

/* DBL_MAX, (2 - 2^-52) * 2^1023, every digit of it. */
static const char largest[] =
    "1797693134862315708145274237317043567980705675258449965989174768031572607800285387605"
    "8955863276687817154045895351438246423432132688946418276846754670353751698604991057655"
    "1282076245490090389328944075868508455133942304583236903222948165808559332123348274797"
    "826204144723168738177180919299881250404026184124858368";

static void printed(void)
{
    char said[512];
    snprintf(said, sizeof said, "%d|%5d|%-5d|%05d|%+d", 42, 42, 42, 42, 42);
    held("integers with widths and flags", "42|   42|42   |00042|+42", said);
    snprintf(said, sizeof said, "%x %X %o %#x %#o", 255u, 255u, 255u, 255u, 255u);
    held("bases", "ff FF 377 0xff 0377", said);
    snprintf(said, sizeof said, "%u %lld %zu %jd", UINT_MAX, LLONG_MIN, SIZE_MAX,
             (intmax_t)INTMAX_MAX);
    held("the ends of the integer types",
         "4294967295 -9223372036854775808 18446744073709551615 9223372036854775807", said);
    snprintf(said, sizeof said, "%*d|%-*d|%.3d", 5, 42, 5, 42, 7);
    held("widths and a precision of an integer", "   42|42   |007", said);

    snprintf(said, sizeof said, "%e|%.0e|%E", 1.5, 12345.0, 1e-10);
    held("%e", "1.500000e+00|1e+04|1.000000E-10", said);
    /* 0.1 as a double is 0.1000000000000000055511151231257827...: its
       twentieth decimal is 5, then 5111. */
    snprintf(said, sizeof said, "%f|%.20f", 0.1, 0.1);
    held("%f of 0.1, exactly", "0.100000|0.10000000000000000555", said);
    snprintf(said, sizeof said, "%.0f|%.0f|%.0f|%.1f", 0.5, 1.5, 2.5, 0.25);
    held("%f's ties, to even", "0|2|2|0.2", said);
    snprintf(said, sizeof said, "%g|%g|%#g|%g", 100000.0, 1000000.0, 1.0, 0.0001);
    held("%g", "100000|1e+06|1.00000|0.0001", said);
    snprintf(said, sizeof said, "%a|%a|%A", 1.0, 0.1, -2.0);
    held("%a", "0x1p+0|0x1.999999999999ap-4|-0X1P+1", said);
    snprintf(said, sizeof said, "%a", 0x1p-1074);
    held("%a of the least subnormal", "0x0.0000000000001p-1022", said);
    /* 2^-1074 = 4.94065645841246544176568792868221372365059802...: its
       fortieth decimal is 5, then 98. */
    snprintf(said, sizeof said, "%.40e", 0x1p-1074);
    held("%.40e of the least subnormal", "4.9406564584124654417656879286822137236506e-324", said);
    snprintf(said, sizeof said, "%.0f", DBL_MAX);
    held("%.0f of the largest double, every digit", largest, said);
    snprintf(said, sizeof said, "%f|%F|%f|%5.1f", INFINITY, -INFINITY, NAN, -0.0);
    held("infinities, NaN and a negative zero", "inf|-INF|nan| -0.0", said);
    snprintf(said, sizeof said, "%Lf|%.2Le", 1.5L, 12345.0L);
    held("long double", "1.500000|1.23e+04", said);

    snprintf(said, sizeof said, "%s|%10s|%-10s|%.2s|%c|%%", "abc", "abc", "abc", "abc", 'A');
    held("strings and characters", "abc|       abc|abc       |ab|A|%", said);
    snprintf(said, sizeof said, "%2$s %1$s %2$s", "a", "b");
    held("positional arguments", "b a b", said);
    snprintf(said, sizeof said, "%ls|%lc", L"wide", (wint_t)L'w');
    held("a wide string and character in the C locale", "wide|w", said);
    snprintf(said, sizeof said, "%'d", 1234567);
    held("%'d in the C locale, no grouping", "1234567", said);

    int written = 0;
    snprintf(said, sizeof said, "abc%ndef", &written);
    counted("%n", 3, written);

    char cut[4];
    int length = snprintf(cut, sizeof cut, "%d", 123456);
    held("snprintf cut to 4 bytes", "123", cut);
    counted("snprintf's length of the whole", 6, length);
    counted("snprintf into nothing", 6, snprintf(NULL, 0, "%d", 123456));

    wchar_t wide[32];
    swprintf(wide, 32, L"%d-%ls", 5, L"x");
    held("swprintf", "5-x", wcscmp(wide, L"5-x") == 0 ? "5-x" : "other");
}

static void scanned(void)
{
    int a = 0, b = 0, c = 0, d = 0, n = 0;
    counted("sscanf's count", 4, sscanf("42 0x1f 017 -7", "%d %x %o %d", &a, &b, &c, &d));
    counted("%d", 42, a);
    counted("%x", 31, b);
    counted("%o", 15, c);
    counted("%d of a negative", -7, d);
    counted("%i's count", 2, sscanf("0x1f 017", "%i %i", &a, &b));
    counted("%i of hexadecimal", 31, a);
    counted("%i of octal", 15, b);

    double x = 0, y = 0, z = 0, w = 0;
    counted("%lf's count", 4, sscanf("1e-3 0x1p-2 inf -nan", "%lf %lf %lf %lf", &x, &y, &z, &w));
    same("%lf of 1e-3", 1e-3, x);
    same("%lf of 0x1p-2", 0.25, y);
    same("%lf of inf", INFINITY, z);
    counted("%lf of -nan is a NaN", 1, isnan(w) != 0);

    char letters[16] = "";
    char rest[16] = "";
    counted("a set's count", 1, sscanf("abc123", "%15[a-z]%n", letters, &n));
    held("a set", "abc", letters);
    counted("%n after a set", 3, n);
    counted("a negated set's count", 2, sscanf("x y,z", "%15[^,],%15s", letters, rest));
    held("a negated set", "x y", letters);
    held("%s after it", "z", rest);

    char five[6] = "#####";
    counted("%5c's count", 1, sscanf("abcdefg", "%5c", five));
    held("%5c, no terminator written", "abcde", five);
    counted("widths' count", 2, sscanf("12345", "%2d%3d", &a, &b));
    counted("%2d", 12, a);
    counted("%3d", 345, b);
    counted("an assignment suppressed", 1, sscanf("1 2", "%*d %d", &a));
    counted("what follows it", 2, a);
    counted("a match that fails", 1, sscanf("12 abc", "%d %d", &a, &b));
    counted("no input", EOF, sscanf("", "%d", &a));
}

int main(void)
{
    printed();
    scanned();
    printf("atomos proof glibc: formatted output and input, %d cases, %d failed\n", cases, failed);
    return failed == 0 ? 0 : 1;
}

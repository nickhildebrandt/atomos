/* SPDX-License-Identifier: Apache-2.0 */

/* Verifies: REQ-BUILD-750. Technique: boundary, property. Oracle: specification, relation.

   Text to a floating-point number and back, as the line builds the C
   library: strtod, strtof and strtold correctly rounded at the boundaries
   of IEEE 754's binary64 -- the halfway points around the least normal
   and the least subnormal, the largest finite number and the first
   beyond it, ties to even above 2^53, a decimal whose nearest double is
   known by hand (1e23), a negative zero, the infinities and NaN, the end
   of what was read -- each expected value worked out from the format
   (C 7.24.1.5, IEEE 754-2019 4.3.1); and a round trip: 200,000 bit
   patterns drawn from a fixed generator over every pattern, each a double
   printed by "%.17g" and by "%a" and its upper half a float printed by
   "%.9g", every one read back to the same bits. The model read is the
   release's own stdlib tests (tst-strtod, tst-strtod-round), never run
   (D-20261225-0414-8). */

#include <errno.h>
#include <float.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int cases;
static int failed;

static void same(const char *name, double expected, double got)
{
    ++cases;
    if (memcmp(&expected, &got, sizeof expected) != 0) {
        ++failed;
        printf("atomos proof glibc: %s: expected %a, got %a\n", name, expected, got);
    }
}

/* `text` read to `expected`, `range` the errno it sets: 0, or ERANGE. */
static void read_as(const char *text, double expected, int range)
{
    errno = 0;
    double got = strtod(text, NULL);
    int said = errno;
    same(text, expected, got);
    ++cases;
    if (said != range) {
        ++failed;
        printf("atomos proof glibc: %s: expected errno %d, got %d\n", text, range, said);
    }
}

static void boundaries(void)
{
    read_as("0.1", 0x1.999999999999ap-4, 0);
    /* 1e23 lies between 0x1.52d02c7e14af6p+76 and its successor, nearer
       the first. */
    read_as("1e23", 0x1.52d02c7e14af6p+76, 0);
    /* The halfway point between the largest subnormal and the least
       normal is 2.22507385850720113605...e-308. A value below the least
       normal that no double holds exactly underflows, and the C library
       says so by ERANGE (C 7.24.1.5p10 leaves that to the library; glibc's
       manual, "Parsing of Floats", sets it) -- even where it rounds up to
       the least normal; a subnormal held exactly does not underflow. */
    read_as("2.2250738585072011e-308", 0x0.fffffffffffffp-1022, ERANGE);
    read_as("2.2250738585072012e-308", 0x1p-1022, ERANGE);
    read_as("4.9406564584124654e-324", 0x1p-1074, ERANGE);
    read_as("0x1p-1074", 0x1p-1074, 0);
    read_as("0x0.fffffffffffffp-1022", 0x0.fffffffffffffp-1022, 0);
    /* Half the least subnormal is 2.47032822920623272088...e-324. */
    read_as("2.4703282292062328e-324", 0x1p-1074, ERANGE);
    read_as("2.4703282292062327e-324", 0.0, ERANGE);
    read_as("1.7976931348623157e308", DBL_MAX, 0);
    /* The largest finite double and half an ulp beyond is
       1.797693134862315807937...e308: past it, infinity. */
    read_as("1.7976931348623159e308", HUGE_VAL, ERANGE);
    read_as("0x1.fffffffffffffp1023", DBL_MAX, 0);
    /* 2^53 + 1 and 2^53 + 3 lie halfway between doubles: to the even. */
    read_as("9007199254740993", 0x1p53, 0);
    read_as("9007199254740995", 0x1p53 + 4.0, 0);
    read_as("-0", -0.0, 0);
    read_as("-Infinity", -INFINITY, 0);
    read_as("inf", INFINITY, 0);

    char *end = NULL;
    same("  +1.5xyz", 1.5, strtod("  +1.5xyz", &end));
    ++cases;
    if (end == NULL || strcmp(end, "xyz") != 0) {
        ++failed;
        printf("atomos proof glibc: strtod's end of what it read: not at \"xyz\"\n");
    }
    ++cases;
    if (!isnan(strtod("nan(0x1)", NULL)) || !isnan(strtod("NAN", NULL))) {
        ++failed;
        printf("atomos proof glibc: strtod of nan(0x1) or NAN: not a NaN\n");
    }

    float single = strtof("0.1", NULL);
    ++cases;
    if (single != 0x1.99999ap-4f) {
        ++failed;
        printf("atomos proof glibc: strtof of 0.1: expected %a, got %a\n", 0x1.99999ap-4,
               (double)single);
    }
    single = strtof("3.4028235e38", NULL);
    ++cases;
    if (single != FLT_MAX) {
        ++failed;
        printf("atomos proof glibc: strtof of 3.4028235e38: not FLT_MAX\n");
    }
    long double extended = strtold("0.1", NULL);
    ++cases;
    if (extended != 0xc.ccccccccccccccdp-7L) {
        ++failed;
        printf("atomos proof glibc: strtold of 0.1: expected %La, got %La\n",
               0xc.ccccccccccccccdp-7L, extended);
    }
}

/* xorshift64*, a fixed seed: the same patterns in every run. */
static uint64_t state = 0x9e3779b97f4a7c15u;

static uint64_t drawn(void)
{
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    return state * 0x2545f4914f6cdd1du;
}

static void round_trips(void)
{
    char text[64];
    long wrong = 0;
    long drawn_count = 0;
    for (long each = 0; each < 200000; ++each) {
        uint64_t bits = drawn();
        double x;
        memcpy(&x, &bits, sizeof x);
        if (isnan(x))
            continue;
        ++drawn_count;
        const char *formats[] = {"%.17g", "%a"};
        for (size_t format = 0; format < 2; ++format) {
            snprintf(text, sizeof text, formats[format], x);
            double back = strtod(text, NULL);
            if (memcmp(&back, &x, sizeof x) != 0) {
                if (++wrong <= 5)
                    printf("atomos proof glibc: %a printed \"%s\" reads back as %a\n", x, text,
                           back);
            }
        }
        uint32_t narrow = (uint32_t)(bits >> 32);
        float f;
        memcpy(&f, &narrow, sizeof f);
        if (isnan(f))
            continue;
        snprintf(text, sizeof text, "%.9g", (double)f);
        float back = strtof(text, NULL);
        if (memcmp(&back, &f, sizeof f) != 0) {
            if (++wrong <= 5)
                printf("atomos proof glibc: the float %a printed \"%s\" reads back as %a\n",
                       (double)f, text, (double)back);
        }
    }
    ++cases;
    if (wrong != 0 || drawn_count < 190000) {
        ++failed;
        printf("atomos proof glibc: round trips: %ld of %ld drawn differ\n", wrong, drawn_count);
    }
}

int main(void)
{
    boundaries();
    round_trips();
    printf("atomos proof glibc: numbers read and printed, %d cases, %d failed\n", cases, failed);
    return failed == 0 ? 0 : 1;
}

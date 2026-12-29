/* SPDX-License-Identifier: Apache-2.0 */

/* Verifies: REQ-BUILD-747. Technique: partition, boundary. Oracle: specification.

   MPFR's formatted output, as the line builds it: mpfr_sprintf,
   mpfr_snprintf and mpfr_vsprintf with the C conversions of a double --
   which MPFR formats itself -- and its own conversions of an MPFR number,
   in each rounding mode. Each expected text is the C standard's (7.23.6.1)
   or MPFR's manual's ("Formatted Output Functions") for the value, worked
   out from the value's decimal expansion, never from a run. The model it
   was read from is the release's own tests/tsprintf.c, never run
   (D-20261225-0414-8). The fault the line measured with that test is
   no case of this program: it is the compiler's, and handed.c holds it. */

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <gmp.h>
#include <mpfr.h>

static int cases;
static int failed;

static void held(const char *name, const char *expected, const char *got)
{
    ++cases;
    if (strcmp(expected, got) != 0) {
        ++failed;
        printf("atomos proof mpfr: %s: expected \"%s\", got \"%s\"\n", name, expected, got);
    }
}

static void counted(const char *name, long expected, long got)
{
    ++cases;
    if (expected != got) {
        ++failed;
        printf("atomos proof mpfr: %s: expected %ld, got %ld\n", name, expected, got);
    }
}

/* mpfr_vsprintf through a function of its own, as a program's own
   printf-like function hands its arguments on. */
static int handed(char *into, const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    int length = mpfr_vsprintf(into, format, arguments);
    va_end(arguments);
    return length;
}

/* A double through each way in. */
static void doubles(void)
{
    char said[256];
    handed(said, "%e", -1.25);
    held("mpfr_vsprintf %e of -1.25", "-1.250000e+00", said);
    mpfr_sprintf(said, "%e", -1.25);
    held("mpfr_sprintf %e of -1.25", "-1.250000e+00", said);
    handed(said, "%f", 1.5);
    held("%f of 1.5", "1.500000", said);
    handed(said, "%g", 0.0001);
    held("%g of 0.0001", "0.0001", said);
    handed(said, "%g", 0.00001);
    held("%g of 0.00001", "1e-05", said);
    handed(said, "%g", 123456789.0);
    held("%g of 123456789", "1.23457e+08", said);
    handed(said, "%a", 1.0);
    held("%a of 1", "0x1p+0", said);
    handed(said, "%.3e", 12345.678);
    held("%.3e of 12345.678", "1.235e+04", said);
    handed(said, "%10.2f|", -3.14159);
    held("%10.2f of -3.14159", "     -3.14|", said);
    handed(said, "%d %s %e %c", 42, "x", 2.5, 'y');
    held("a double among other conversions", "42 x 2.500000e+00 y", said);
}

/* An MPFR number by MPFR's own conversions. */
static void numbers(void)
{
    char said[256];
    mpfr_t x, pi, root, big;
    mpfr_inits2(53, x, big, (mpfr_ptr)0);
    mpfr_inits2(200, pi, root, (mpfr_ptr)0);

    /* With no precision, %Re writes as many digits as mpfr_get_str's
       least for the number's precision (the manual, "Formatted Output
       Functions"): 1 + ceil(53 log10 2) = 17 for 53 bits. */
    mpfr_set_d(x, -1.25, MPFR_RNDN);
    handed(said, "%Re", x);
    held("%Re of -1.25", "-1.2500000000000000e+00", said);
    handed(said, "%Rf", x);
    held("%Rf of -1.25", "-1.250000", said);
    handed(said, "%Rg", x);
    held("%Rg of -1.25", "-1.25", said);
    handed(said, "%.2Re", x);
    held("%.2Re of -1.25", "-1.25e+00", said);
    handed(said, "%Ra", x);
    held("%Ra of -1.25", "-0x1.4p+0", said);
    handed(said, "%Rb", x);
    held("%Rb of -1.25", "-1.01p+0", said);

    mpfr_set_ui(x, 2, MPFR_RNDN);
    handed(said, "%+.2Rf", x);
    held("%+.2Rf of 2", "+2.00", said);
    mpfr_set_d(x, -2.5, MPFR_RNDN);
    handed(said, "%010.3Rf", x);
    held("%010.3Rf of -2.5", "-00002.500", said);

    /* 2^1000 = 1.0715086071862673...e+301. */
    mpfr_set_ui_2exp(big, 1, 1000, MPFR_RNDN);
    handed(said, "%.5Re", big);
    held("%.5Re of 2^1000", "1.07151e+301", said);

    /* pi = 3.14159265358979323846264338327950288419716939937510...: its
       thirtieth decimal is 9, then 50288. */
    mpfr_const_pi(pi, MPFR_RNDN);
    handed(said, "%.30Rf", pi);
    held("%.30Rf of pi", "3.141592653589793238462643383280", said);
    handed(said, "%.30RNf", pi);
    held("%.30RNf of pi", "3.141592653589793238462643383280", said);
    handed(said, "%.30RZf", pi);
    held("%.30RZf of pi", "3.141592653589793238462643383279", said);
    handed(said, "%.30RUf", pi);
    held("%.30RUf of pi", "3.141592653589793238462643383280", said);
    handed(said, "%.30RDf", pi);
    held("%.30RDf of pi", "3.141592653589793238462643383279", said);
    handed(said, "%.30RYf", pi);
    held("%.30RYf of pi", "3.141592653589793238462643383280", said);
    handed(said, "%.20Re", pi);
    held("%.20Re of pi", "3.14159265358979323846e+00", said);
    handed(said, "%.15Rg", pi);
    held("%.15Rg of pi", "3.14159265358979", said);
    mpfr_neg(pi, pi, MPFR_RNDN);
    handed(said, "%.30RZf", pi);
    held("%.30RZf of -pi", "-3.141592653589793238462643383279", said);
    handed(said, "%.30RDf", pi);
    held("%.30RDf of -pi", "-3.141592653589793238462643383280", said);
    handed(said, "%.30RUf", pi);
    held("%.30RUf of -pi", "-3.141592653589793238462643383279", said);

    /* sqrt(2) = 1.41421356237309504880168872420969807856967187537694...:
       its fortieth decimal is 6, then 71875. */
    mpfr_sqrt_ui(root, 2, MPFR_RNDN);
    handed(said, "%.40Rf", root);
    held("%.40Rf of sqrt(2)", "1.4142135623730950488016887242096980785697", said);
    handed(said, "%.40RZf", root);
    held("%.40RZf of sqrt(2)", "1.4142135623730950488016887242096980785696", said);

    mpfr_set_ui(x, 3, MPFR_RNDN);
    handed(said, "%Rb", x);
    held("%Rb of 3", "1.1p+1", said);
    mpfr_set_inf(x, 1);
    handed(said, "%Re", x);
    held("%Re of +infinity", "inf", said);
    mpfr_set_nan(x);
    handed(said, "%Re", x);
    held("%Re of NaN", "nan", said);
    mpfr_set_zero(x, -1);
    handed(said, "%Re", x);
    held("%Re of -0", "-0.0000000000000000e+00", said);
    mpfr_set_zero(x, 1);
    handed(said, "%Rf", x);
    held("%Rf of +0", "0.000000", said);

    /* mpfr_snprintf: what fits, and the length the whole would have. */
    char small[5];
    mpfr_set_d(x, 1.25, MPFR_RNDN);
    int length = mpfr_snprintf(small, sizeof small, "%Rf", x);
    held("mpfr_snprintf cut to 5 bytes", "1.25", small);
    counted("mpfr_snprintf's length of the whole", 8, length);

    mpfr_clears(x, big, pi, root, (mpfr_ptr)0);
}

int main(void)
{
    doubles();
    numbers();
    printf("atomos proof mpfr: formatted output, %d cases, %d failed (MPFR %s)\n", cases,
           failed, mpfr_get_version());
    mpfr_free_cache();
    return failed == 0 ? 0 : 1;
}

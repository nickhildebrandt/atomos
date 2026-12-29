/* SPDX-License-Identifier: Apache-2.0 */

/* Verifies: REQ-BUILD-748. Technique: partition, boundary. Oracle: specification.

   MPFR's arithmetic, as the line builds it, correctly rounded in each
   rounding mode with the right ternary value (MPFR's manual, "Rounding",
   "Rounding Modes"): the operations atomos's consumers call -- the
   Calculator's atomos-multiprecision (decision 0131) binds each function
   below -- with values whose exact result is known by hand: a quotient
   between two neighbours, a tie, an exact result, a constant to as many
   digits as its decimal expansion says. And the build's own answers for
   what decision 0131 requires of it (MP-8): its flags and caches per
   thread, its cache shared by none -- a thread's flag held apart from
   another's. The model read is the release's own tests (tdiv, trint,
   texp, tconst_pi, tsqrt), never run (D-20261225-0414-8). */

#include <pthread.h>
#include <stdio.h>
#include <string.h>

#include <gmp.h>
#include <mpfr.h>

static int cases;
static int failed;

static void said_as(const char *name, const char *expected, const char *got)
{
    ++cases;
    if (strcmp(expected, got) != 0) {
        ++failed;
        printf("atomos proof mpfr: %s: expected \"%s\", got \"%s\"\n", name, expected, got);
    }
}

static void equal(const char *name, double expected, double got)
{
    ++cases;
    if (expected != got) {
        ++failed;
        printf("atomos proof mpfr: %s: expected %a, got %a\n", name, expected, got);
    }
}

/* The ternary value's sign: below (-1), exact (0) or above (1) the exact
   result. */
static void ternary(const char *name, int expected, int got)
{
    int sign = (got > 0) - (got < 0);
    ++cases;
    if (expected != sign) {
        ++failed;
        printf("atomos proof mpfr: %s: expected a ternary value of sign %d, got %d\n", name,
               expected, got);
    }
}

/* 1/3 and -1/3 at a precision of two bits, between 0.25 (0.01b) and 0.375
   (0.011b): 0.375 is nearer. */
static void quotients(void)
{
    static const struct {
        mpfr_rnd_t mode;
        const char *name;
        double positive;
        int above;
        double negative;
        int beyond;
    } modes[] = {
        {MPFR_RNDN, "to nearest", 0.375, 1, -0.375, -1},
        {MPFR_RNDZ, "toward zero", 0.25, -1, -0.25, 1},
        {MPFR_RNDU, "upward", 0.375, 1, -0.25, 1},
        {MPFR_RNDD, "downward", 0.25, -1, -0.375, -1},
        {MPFR_RNDA, "away from zero", 0.375, 1, -0.375, -1},
    };
    char name[96];
    mpfr_t three, quotient;
    mpfr_init2(three, 53);
    mpfr_init2(quotient, 2);
    for (size_t each = 0; each < sizeof modes / sizeof modes[0]; ++each) {
        mpfr_set_ui(three, 3, MPFR_RNDN);
        int t = mpfr_ui_div(quotient, 1, three, modes[each].mode);
        snprintf(name, sizeof name, "1/3 in two bits %s", modes[each].name);
        equal(name, modes[each].positive, mpfr_get_d(quotient, MPFR_RNDN));
        ternary(name, modes[each].above, t);
        mpfr_set_si(three, -3, MPFR_RNDN);
        t = mpfr_ui_div(quotient, 1, three, modes[each].mode);
        snprintf(name, sizeof name, "-1/3 in two bits %s", modes[each].name);
        equal(name, modes[each].negative, mpfr_get_d(quotient, MPFR_RNDN));
        ternary(name, modes[each].beyond, t);
    }
    mpfr_clears(three, quotient, (mpfr_ptr)0);
}

/* Ties: to nearest takes the even neighbour; mpfr_rint_round, half away
   from zero. */
static void ties(void)
{
    mpfr_t x, y, sum, big;
    mpfr_inits2(53, x, y, (mpfr_ptr)0);

    mpfr_set_d(x, 2.5, MPFR_RNDN);
    mpfr_rint(y, x, MPFR_RNDN);
    equal("2.5 to the nearest integer, ties to even", 2.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_d(x, 3.5, MPFR_RNDN);
    mpfr_rint(y, x, MPFR_RNDN);
    equal("3.5 to the nearest integer, ties to even", 4.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_d(x, 2.5, MPFR_RNDN);
    mpfr_rint_round(y, x, MPFR_RNDN);
    equal("mpfr_rint_round of 2.5", 3.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_d(x, -2.5, MPFR_RNDN);
    mpfr_rint_round(y, x, MPFR_RNDN);
    equal("mpfr_rint_round of -2.5", -3.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_d(x, -2.7, MPFR_RNDN);
    mpfr_rint_trunc(y, x, MPFR_RNDN);
    equal("mpfr_rint_trunc of -2.7", -2.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_rint_ceil(y, x, MPFR_RNDN);
    equal("mpfr_rint_ceil of -2.7", -2.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_d(x, -2.2, MPFR_RNDN);
    mpfr_rint_floor(y, x, MPFR_RNDN);
    equal("mpfr_rint_floor of -2.2", -3.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_d(x, -2.75, MPFR_RNDN);
    mpfr_frac(y, x, MPFR_RNDN);
    equal("mpfr_frac of -2.75", -0.75, mpfr_get_d(y, MPFR_RNDN));

    /* 1 + 0.25 in two bits lies between 1.0 (10b) and 1.5 (11b), halfway:
       the even one. */
    mpfr_init2(sum, 2);
    mpfr_set_d(x, 0.25, MPFR_RNDN);
    int t = mpfr_add_ui(sum, x, 1, MPFR_RNDN);
    equal("1 + 0.25 in two bits, a tie", 1.0, mpfr_get_d(sum, MPFR_RNDN));
    ternary("1 + 0.25 in two bits, a tie", -1, t);

    /* 2^200 + 1 in 201 bits is exact; in 200 bits a tie, to 2^200. */
    mpfr_init2(big, 201);
    mpfr_set_ui_2exp(big, 1, 200, MPFR_RNDN);
    t = mpfr_add_ui(big, big, 1, MPFR_RNDN);
    ternary("2^200 + 1 in 201 bits", 0, t);
    mpfr_set_prec(sum, 200);
    t = mpfr_set(sum, big, MPFR_RNDN);
    ternary("2^200 + 1 in 200 bits, a tie", -1, t);
    mpfr_sub(sum, sum, big, MPFR_RNDN);
    equal("2^200 + 1 rounded to 200 bits, less 2^200 + 1", -1.0, mpfr_get_d(sum, MPFR_RNDN));

    mpfr_clears(x, y, sum, big, (mpfr_ptr)0);
}

/* Results known exactly, and the constants and functions to as many
   digits as their expansions say. */
static void functions(void)
{
    char said[128];
    mpfr_t x, y, z;
    mpfr_inits2(53, x, y, (mpfr_ptr)0);
    mpfr_init2(z, 100);

    mpfr_set_ui(x, 2, MPFR_RNDN);
    mpfr_sqrt(y, x, MPFR_RNDN);
    equal("sqrt(2) in a double's precision", 0x1.6a09e667f3bcdp+0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_const_pi(y, MPFR_RNDN);
    equal("pi in a double's precision", 0x1.921fb54442d18p+1, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_si(x, -1, MPFR_RNDN);
    mpfr_acos(y, x, MPFR_RNDN);
    equal("acos(-1)", 0x1.921fb54442d18p+1, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_ui(x, 1, MPFR_RNDN);
    mpfr_acosh(y, x, MPFR_RNDN);
    equal("acosh(1)", 0.0, mpfr_get_d(y, MPFR_RNDN));

    mpfr_set_ui(x, 1000, MPFR_RNDN);
    ternary("log10(1000) is exact", 0, mpfr_log10(y, x, MPFR_RNDN));
    equal("log10(1000)", 3.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_ui(x, 1024, MPFR_RNDN);
    ternary("log2(1024) is exact", 0, mpfr_log2(y, x, MPFR_RNDN));
    equal("log2(1024)", 10.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_ui(x, 27, MPFR_RNDN);
    ternary("the cube root of 27 is exact", 0, mpfr_rootn_ui(y, x, 3, MPFR_RNDN));
    equal("the cube root of 27", 3.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_ui(x, 5, MPFR_RNDN);
    ternary("gamma(5) is exact", 0, mpfr_gamma(y, x, MPFR_RNDN));
    equal("gamma(5)", 24.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_ui(x, 3, MPFR_RNDN);
    mpfr_pow_si(y, x, -2, MPFR_RNDN);
    equal("3^-2", 1.0 / 9.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_ui_2exp(x, 3, 10, MPFR_RNDN);
    mpfr_div_2ui(y, x, 12, MPFR_RNDN);
    equal("3 * 2^10 / 2^12", 0.75, mpfr_get_d(y, MPFR_RNDN));

    /* e = 2.71828182845904523536028747135...; its 24th decimal is 7, then 4713. */
    mpfr_set_ui(z, 1, MPFR_RNDN);
    mpfr_exp(z, z, MPFR_RNDN);
    mpfr_sprintf(said, "%.24Rf", z);
    said_as("exp(1) in 100 bits", "2.718281828459045235360287", said);
    /* ln 2 = 0.69314718055994530941723212145817...: its 25th decimal is 1, then 2145. */
    mpfr_set_ui(z, 2, MPFR_RNDN);
    mpfr_log(z, z, MPFR_RNDN);
    mpfr_sprintf(said, "%.25Rf", z);
    said_as("log(2) in 100 bits", "0.6931471805599453094172321", said);
    /* gamma(1/2) = sqrt(pi) = 1.77245385090551602729816748334...: its 20th
       decimal is 9, then 8167. */
    mpfr_set_d(z, 0.5, MPFR_RNDN);
    mpfr_gamma(z, z, MPFR_RNDN);
    mpfr_sprintf(said, "%.20Rf", z);
    said_as("gamma(1/2) in 100 bits", "1.77245385090551602730", said);

    /* mpfr_get_str: pi's first ten digits rounded, 3141592653|59. */
    mpfr_const_pi(z, MPFR_RNDN);
    mpfr_exp_t exponent = 0;
    char *digits = mpfr_get_str(NULL, &exponent, 10, 10, z, MPFR_RNDN);
    said_as("mpfr_get_str of pi, ten digits", "3141592654", digits == NULL ? "" : digits);
    ++cases;
    if (exponent != 1) {
        ++failed;
        printf("atomos proof mpfr: mpfr_get_str of pi: expected the exponent 1, got %ld\n",
               (long)exponent);
    }
    mpfr_free_str(digits);

    /* Text read back, in base 10 and base 16. */
    mpfr_strtofr(y, "1.5e3", NULL, 10, MPFR_RNDN);
    equal("mpfr_strtofr of 1.5e3", 1500.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_strtofr(y, "ff", NULL, 16, MPFR_RNDN);
    equal("mpfr_strtofr of ff in base 16", 255.0, mpfr_get_d(y, MPFR_RNDN));
    mpfr_strtofr(y, "0.1", NULL, 10, MPFR_RNDN);
    equal("mpfr_strtofr of 0.1", 0.1, mpfr_get_d(y, MPFR_RNDN));

    /* GMP's integers in and out. */
    mpz_t power;
    mpz_init(power);
    mpz_ui_pow_ui(power, 2, 100);
    mpfr_set_z(y, power, MPFR_RNDN);
    equal("mpfr_set_z of 2^100", 0x1p100, mpfr_get_d(y, MPFR_RNDN));
    mpfr_set_d(y, 0x1p70, MPFR_RNDN);
    mpfr_get_z(power, y, MPFR_RNDN);
    ++cases;
    if (mpz_sizeinbase(power, 2) != 71 || mpz_scan1(power, 0) != 70) {
        ++failed;
        printf("atomos proof mpfr: mpfr_get_z of 2^70: not 2^70\n");
    }
    mpz_clear(power);

    mpfr_clears(x, y, z, (mpfr_ptr)0);
}

/* A thread's inexact flag, raised in it alone. */
static void *raised(void *unused)
{
    (void)unused;
    mpfr_clear_flags();
    mpfr_set_inexflag();
    return (void *)(long)mpfr_inexflag_p();
}

/* Decision 0131 (MP-8): flags and caches per thread, the cache shared by
   none -- the build's own answers, and a flag held apart. */
static void threads(void)
{
    ++cases;
    if (!mpfr_buildopt_tls_p()) {
        ++failed;
        printf("atomos proof mpfr: built without its flags and caches per thread\n");
    }
    ++cases;
    if (mpfr_buildopt_sharedcache_p()) {
        ++failed;
        printf("atomos proof mpfr: built with its cache shared among threads\n");
    }
    mpfr_clear_flags();
    pthread_t thread;
    void *there = NULL;
    ++cases;
    if (pthread_create(&thread, NULL, raised, NULL) != 0 || pthread_join(thread, &there) != 0
        || there == NULL || mpfr_inexflag_p()) {
        ++failed;
        printf("atomos proof mpfr: a flag raised in one thread is seen in another\n");
    }
    mpfr_free_cache2(MPFR_FREE_LOCAL_CACHE);
}

int main(void)
{
    quotients();
    ties();
    functions();
    threads();
    printf("atomos proof mpfr: arithmetic, %d cases, %d failed\n", cases, failed);
    mpfr_free_cache();
    return failed == 0 ? 0 : 1;
}

/* SPDX-License-Identifier: Apache-2.0 */
/* MPC alone, held to the rounding property of atomos-multiprecision's
   tests/rounding.rs: of operands drawn as the property draws them, each
   function's value y at p + 20 bits and z at p bits; where y decides the
   rounding to p bits (mpfr_can_round, error 2 ulp, nearest both ways), y
   rounded to p bits must be z, part by part.  argv: worker seed, cases,
   seconds.  Prints every failure with its seed and case index. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <mpc.h>
#include <signal.h>
#include <unistd.h>

static volatile int cur_f = -1; static volatile long cur_c = -1; static uint64_t cur_seed;
static void slow(int sig) { (void) sig; char b[160]; int n = snprintf(b, sizeof b, "SLOW function %d seed %lu case %ld: no answer within 20 s\n", cur_f, (unsigned long) cur_seed, cur_c); if (n > 0) { ssize_t r = write(1, b, (size_t) n); (void) r; } _exit(3); }

static uint64_t s;
static uint64_t next(void) { uint64_t z = (s += 0x9e3779b97f4a7c15ULL); z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL; z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL; return z ^ (z >> 31); }
static uint64_t below(uint64_t n) { return next() % n; }

/* a float as the property draws it: n/d at prec bits, scaled to an exponent
   in [lo, hi], a sign drawn */
static void drawn(mpfr_t x, mpfr_prec_t prec, long lo, long hi) {
  uint64_t n = 1 + (next() >> (next() % 63)), d = 1 + (next() >> (next() % 63));
  mpfr_set_prec(x, prec);
  mpfr_t q; mpfr_init2(q, 128); mpfr_set_ui(q, 0, MPFR_RNDN);
  mpz_t a, b; mpz_init(a); mpz_init(b); mpz_set_ui(a, 0); mpz_set_ui(b, 0);
  mpz_import(a, 1, 1, 8, 0, 0, &n); mpz_import(b, 1, 1, 8, 0, 0, &d);
  mpq_t f; mpq_init(f); mpq_set_num(f, a); mpq_set_den(f, b); mpq_canonicalize(f);
  mpfr_set_q(x, f, MPFR_RNDN);
  long e = lo + (long) below((uint64_t) (hi - lo + 1));
  mpfr_set_exp(x, e);
  if (next() & 1) mpfr_neg(x, x, MPFR_RNDN);
  mpq_clear(f); mpz_clear(a); mpz_clear(b); mpfr_clear(q);
}

enum { LOG, EXP, SIN, COS, TAN, ASIN, ACOS, ATAN, SINH, COSH, TANH, ASINH, ACOSH, ATANH, SQRT, ABS, ARG, DIV, POW, POWFR, POWSI, MULFR, NF };
static const char *name[NF] = {"log","exp","sin","cos","tan","asin","acos","atan","sinh","cosh","tanh","asinh","acosh","atanh","sqrt","abs","arg","div","pow","pow_fr","pow_si","mul_fr"};

/* x^2 - y^2 == 1 exactly, or y^2 - x^2 == 1 where turned */
static int hyperbola(mpc_srcptr z, int turned) {
  mpfr_t a, b; mpfr_init2(a, 2 * mpfr_get_prec(mpc_realref(z)) + 2); mpfr_init2(b, 2 * mpfr_get_prec(mpc_imagref(z)) + 2);
  mpfr_sqr(a, mpc_realref(z), MPFR_RNDN); mpfr_sqr(b, mpc_imagref(z), MPFR_RNDN);
  mpfr_t d; mpfr_init2(d, 2000); if (turned) mpfr_sub(d, b, a, MPFR_RNDN); else mpfr_sub(d, a, b, MPFR_RNDN);
  int on = mpfr_cmp_ui(d, 1) == 0; mpfr_clears(a, b, d, (mpfr_ptr) 0); return on;
}

static void apply(int f, mpc_ptr r, mpfr_ptr m, mpc_srcptr z, mpc_srcptr w, mpfr_srcptr t, long k) {
  switch (f) {
  case LOG: mpc_log(r, z, MPC_RNDNN); break; case EXP: mpc_exp(r, z, MPC_RNDNN); break;
  case SIN: mpc_sin(r, z, MPC_RNDNN); break; case COS: mpc_cos(r, z, MPC_RNDNN); break;
  case TAN: mpc_tan(r, z, MPC_RNDNN); break; case ASIN: mpc_asin(r, z, MPC_RNDNN); break;
  case ACOS: mpc_acos(r, z, MPC_RNDNN); break; case ATAN: mpc_atan(r, z, MPC_RNDNN); break;
  case SINH: mpc_sinh(r, z, MPC_RNDNN); break; case COSH: mpc_cosh(r, z, MPC_RNDNN); break;
  case TANH: mpc_tanh(r, z, MPC_RNDNN); break; case ASINH: mpc_asinh(r, z, MPC_RNDNN); break;
  case ACOSH: mpc_acosh(r, z, MPC_RNDNN); break; case ATANH: mpc_atanh(r, z, MPC_RNDNN); break;
  case SQRT: mpc_sqrt(r, z, MPC_RNDNN); break;
  case ABS: mpc_abs(m, z, MPFR_RNDN); break; case ARG: mpc_arg(m, z, MPFR_RNDN); break;
  case DIV: mpc_div(r, z, w, MPC_RNDNN); break; case POW: mpc_pow(r, z, w, MPC_RNDNN); break;
  case POWFR: mpc_pow_fr(r, z, t, MPC_RNDNN); break; case POWSI: mpc_pow_si(r, z, k, MPC_RNDNN); break;
  case MULFR: mpc_mul_fr(r, z, t, MPC_RNDNN); break;
  }
}

static int check(const char *what, mpfr_srcptr y, mpfr_srcptr zp, mpfr_prec_t p) {
  if (!mpfr_number_p(y) || mpfr_zero_p(y)) return 0;
  if (!mpfr_can_round(y, p + 19, MPFR_RNDN, MPFR_RNDN, p)) return 0;
  mpfr_t r; mpfr_init2(r, p); mpfr_set(r, y, MPFR_RNDN);
  int bad = !mpfr_equal_p(r, zp) || mpfr_signbit(r) != mpfr_signbit(zp);
  if (bad) mpfr_printf("  %s: wide rounded %Ra, at p %Ra\n", what, r, zp);
  mpfr_clear(r); return bad;
}

int main(int argc, char **argv) {
  uint64_t seed = strtoull(argv[1], 0, 10); long cases = atol(argv[2]); long seconds = atol(argv[3]);
  time_t start = time(0);
  setvbuf(stdout, NULL, _IOLBF, 0); signal(SIGALRM, slow); cur_seed = seed;
  long decided[NF] = {0}, drawn_n[NF] = {0}, failed[NF] = {0}, ran = 0;
  mpfr_t x0, y0, x1, y1, t; mpfr_inits2(2, x0, y0, x1, y1, t, (mpfr_ptr) 0);
  for (long c = 0; c < cases && time(0) - start < seconds; c++, ran++) {
    s = seed * 0x100000001b3ULL + (uint64_t) c; cur_c = c; alarm(20);
    mpfr_prec_t p = 1 + below(300), q = 1 + below(300);
    long lo = -8, hi = 8;
    drawn(x0, q, lo, hi); drawn(y0, q, lo, hi); drawn(x1, q, lo, hi); drawn(y1, q, lo, hi); drawn(t, q, lo, hi);
    long k = (long) below(25) - 12; if (k == 0) k = 1;
    mpc_t z, w; mpc_init2(z, q); mpc_init2(w, q); mpc_set_fr_fr(z, x0, y0, MPC_RNDNN); mpc_set_fr_fr(w, x1, y1, MPC_RNDNN);
    for (int f = 0; f < NF; f++) {
      if ((f == ASIN || f == ACOS || f == ACOSH) && hyperbola(z, 0)) continue;
      if (f == ASINH && hyperbola(z, 1)) continue;
      cur_f = f;
      mpc_t a, b; mpc_init2(a, p + 20); mpc_init2(b, p);
      mpfr_t ma, mb; mpfr_init2(ma, p + 20); mpfr_init2(mb, p);
      apply(f, a, ma, z, w, t, k); apply(f, b, mb, z, w, t, k);
      int bad = 0, dec = 1;
      char buf[64];
      if (f == ABS || f == ARG) {
        snprintf(buf, sizeof buf, "%s", name[f]);
        bad |= check(buf, ma, mb, p);
      } else {
        snprintf(buf, sizeof buf, "%s re", name[f]); bad |= check(buf, mpc_realref(a), mpc_realref(b), p);
        snprintf(buf, sizeof buf, "%s im", name[f]); bad |= check(buf, mpc_imagref(a), mpc_imagref(b), p);
      }
      (void) dec;
      drawn_n[f]++;
      if (bad) {
        failed[f]++;
        mpfr_printf("FAIL %s seed %lu case %ld p %ld q %ld z = (%Ra, %Ra) w = (%Ra, %Ra) t = %Ra k = %ld\n", name[f], (unsigned long) seed, c, (long) p, (long) q,
                    x0, y0, x1, y1, t, k);
        fflush(stdout);
      }
      mpc_clear(a); mpc_clear(b); mpfr_clear(ma); mpfr_clear(mb);
    }
    mpc_clear(z); mpc_clear(w);
  }
  printf("worker %lu ran %ld cases in %ld s;", (unsigned long) seed, ran, (long) (time(0) - start));
  for (int f = 0; f < NF; f++) if (failed[f]) printf(" %s:%ld", name[f], failed[f]);
  printf("\n");
  return 0;
}

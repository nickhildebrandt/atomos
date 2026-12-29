# Specification: the numbers

The requirements of the numbers the Calculator counts with -- the adopted
crate `atomos-multiprecision` over Debian's GMP, MPFR and MPC (decision
0131), and the numerical operations of `atomos-calculator-model`'s
`Number` that call it (decision 0106) -- each once, with a stable
identifier that is never reused (decision 0259: the test strategy's
specification, a page per area). A test names the requirement it verifies
in the first line of its doc comment, as `Verifies: REQ-NUM-<n>`.

A wrong number the Calculator shows is a function a person relies on
failing, silently rather than visibly, so the arithmetic's requirements
are major; the preconditions of the foreign calls, whose breach is
undefined behaviour in the program, are critical (decision 0259, section
6).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-NUM-1 | Every operation of `Float` and `Complex` shall return the exact result of its operands rounded once to the precision it names, to the nearest and ties to even -- each part of a complex number on its own, as MPC rounds -- and the precision of its result shall be the one asked. | [0131](../decisions/0131-multiprecision-adopted-from-rug.md) (item 3), amended by the accuracy statement (CONTRIBUTING §7 "The accuracy statement", 2026-12-23) | in force | functional.correctness | major | test: partition, boundary, property, differential, metamorphic |
| REQ-NUM-2 | `Integer` and `Rational` shall be exact and shall have the operators of the primitive integers with their meaning: `/` truncates, `%` takes the dividend's sign, and a zero divisor, a zero denominator and the reciprocal of zero panic before any call reaches GMP. | [0131](../decisions/0131-multiprecision-adopted-from-rug.md) (items 2, 3) | in force | functional.correctness | major | test: partition, boundary, property, differential |
| REQ-NUM-3 | A number's text shall be read only in the alphabet decision 0131 gives each kind and in the form its library reads; a text that names a finite number other than zero which the exponent range cannot hold shall be refused, never read as an infinity or as zero. | [0131](../decisions/0131-multiprecision-adopted-from-rug.md) (item 5); CONTRIBUTING §6a (no silent behaviour) | in force | functional.correctness | major | test: syntax, boundary, property |
| REQ-NUM-4 | A float's hexadecimal text shall read back to the same float, its sign of zero included, at the precision it was written at. | [0131](../decisions/0131-multiprecision-adopted-from-rug.md) (item 6) | in force | functional.correctness | major | test: partition, syntax, property |
| REQ-NUM-5 | Every operation whose work grows with a size its caller names -- an integer power, a factorial, a binomial coefficient, a float's precision -- shall bound the size of its result -- the operands' bits times the exponent, `n` times the bits of `n` for `n!`, `k` times the bits of the sum of `k` and the magnitude of `n` for a binomial coefficient -- before any call reaches GMP, and answer no value (`None`) beyond `Integer::MOST_BITS`, so that no call can reach GMP's end on a size it cannot count -- the SIGFPE it raises where an integer outgrows its count of limbs (`__gmp_overflow_in_mpz`), or its abort where memory runs out (a bound on the exponent's type alone would not bound the result); a float's precision is a `u32` that cannot reach it, though at its top one float takes 512 MiB, whose allocation the caller bounds (`number::MAXIMUM_PRECISION`, 2^16 bits). | [0131](../decisions/0131-multiprecision-adopted-from-rug.md) (item 2), amended 2026-12-23 and 2026-12-25 | in force | reliability.faultlessness | major | test: boundary |
| REQ-NUM-6 | `atomos-multiprecision` shall make every call into GMP, MPFR and MPC under the preconditions MP-1 to MP-10 of its `raw` module, each held by a test that names it. | [0131](../decisions/0131-multiprecision-adopted-from-rug.md) (item 2), amended 2026-12-27 (MP-10, the exponent range); CONTRIBUTING §3 | in force | security.integrity | critical | test: partition, boundary, decision-table, state-transition, scenario, property, metamorphic |
| REQ-NUM-7 | When the Calculator takes the logarithm of a real number to a positive real base, it shall answer the exact rational where the logarithm is one, and otherwise the value correctly rounded to the precision, its imaginary part `π / ln b` for a negative argument correctly rounded too. | [0106](../decisions/0106-the-calculator-counts-with-mpfr.md) and [0131](../decisions/0131-multiprecision-adopted-from-rug.md) (item 3); [the porting specification](../desktop/ports/calculator.md), section 13.1; M12.92 | in force | functional.correctness | major | test: partition, boundary, exhaustive |
| REQ-NUM-8 | The Calculator shall make no single call into GMP, MPFR or MPC within `Limits::interactive` that runs beyond the budget's moment: an operand of the complex tangent or hyperbolic tangent beyond its measured bound, and a complex quotient whose operands' parts spread beyond its measured bound, shall be refused as a resource limit, and the logarithm of a factorial shall be taken as the logarithm of the exact factorial where MPFR's log-gamma is slow. | [0106](../decisions/0106-the-calculator-counts-with-mpfr.md) (item 4), amended 2026-12-23 and 2026-12-25; [0233](../measurements/0233-the-calculator-s-uncancellable-calls.md); `crates/atomos-calculator-model/src/budget.rs`; M12.92 | in force; not met until M12.92 | performance.time-behaviour | major | test: partition, boundary |
| REQ-NUM-9 | Every loop of an evaluation over its arguments shall charge the budget once per round, so that a cancel request ends it within one round. | [0106](../decisions/0106-the-calculator-counts-with-mpfr.md) (item 4) | in force | interaction.operability | major | test: boundary |
| REQ-NUM-10 | If a worksheet's exact fraction is longer than the writer writes one (`EXACT_BITS`), then the reader shall refuse its line. | [0106](../decisions/0106-the-calculator-counts-with-mpfr.md) (item 4); CONTRIBUTING §6a | in force | reliability.fault-tolerance | major | test: boundary |
| REQ-NUM-11 | A number literal's digits shall be read whole or refused as malformed, never taken as zero. | CONTRIBUTING §6a (no silent behaviour) | in force | functional.correctness | major | test: partition, boundary |
| REQ-NUM-12 | The Calculator shall ask MPC's complex functions -- the square root, the logarithm, a complex power, the inverse circular and hyperbolic functions, the exponential, sine and cosine -- of no argument whose parts lie further apart than one measured bound, so that no such call within `Limits::interactive` runs beyond the budget's moment; an argument beyond it shall be refused as a resource limit before MPC is asked. | [0106](../decisions/0106-the-calculator-counts-with-mpfr.md) (item 4), amended 2026-12-25; [0233](../measurements/0233-the-calculator-s-uncancellable-calls.md), its amendment of 2026-12-25 | in force; not met until M12.108 | performance.time-behaviour | major | test: boundary |
| REQ-NUM-13 | Every function of `Float` and `Complex` shall end for every operand: where a library's loop raises its working precision without end on some operands -- MPC's inverse sine, and the inverse cosine and both inverse hyperbolic functions that call it, on the unit hyperbola `x^2 - y^2 = 1`; MPC's inverse cosine, and the inverse hyperbolic cosine that calls it, of `-inf +- inf i` at one bit; MPC's three powers where the modulus lies below MPFR's greatest exponent range, `(1 + i)^-(2^63 - 1)` among them -- the crate shall take those operands by a way of its own, correctly rounded, before the library is called. | [0131](../decisions/0131-multiprecision-adopted-from-rug.md), amendments of 2026-12-27 and 2026-12-29; REQ-NUM-1 | in force | reliability.faultlessness | major | test: partition, boundary, property |
| REQ-NUM-14 | The Calculator shall read as a decimal digit exactly the characters of the General Category `Nd` of atomos's one Unicode version, `atomos_matching::UNICODE_VERSION`, each as its place in its run of ten, zero to nine. | [0205](../decisions/0205-the-central-search-s-names-index.md) (one Unicode version) | in force | functional.correctness | major | test: exhaustive |

REQ-NUM-8 is not met for two calls (measurement 0233; decision 0106's
amendment of 2026-12-23): the gamma function of a real number that is no
integer, seconds from 2^14 bits on, and MPFR's log-gamma of a factorial
beyond 2^20 at 2^16 bits, up to 9.6 s a call, a cancel request acting
between a combination's calls. Bounding their inexact path's precision at
2^13 bits is proposed to the owner; roadmap M12.92 carries it, and the
measurement's two ignored tests show the two calls. Nor is it met for
MPC's complex functions of an argument whose parts lie far apart -- the
square root, the logarithm, a complex power, the inverse circular and
hyperbolic functions, and the exponential, sine and cosine of a number
with a tiny imaginary part, a second and more in one call from
spreads of 2^14 to 2^23 binades on (measurement 0233's amendment of
2026-12-25, its ignored test of the other complex functions; the
inverse sine family's `asin(-1 + 2^-N i)` at 64 bits 0.8 s at
`N = 10^5` and 39 s at `N = 10^6`, decision 0131's amendment of
2026-12-27), which REQ-NUM-12 states on its own and roadmap M12.108
carries. The complex
quotient, of the same cause, is bounded (`budget::QUOTIENT_SPREAD`).

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The table of correctly rounded and of exact values tests/rounding.rs holds
the crate to.

Run from anywhere: `python3 -I make-fixtures.py [<path>]` writes the table to
the path, or to the standard output; `values.tsv` beside this file is what it
writes. It needs Python 3 and mpmath 1.3.0 (Debian's python3-mpmath), and
nothing of MPFR's or MPC's: the oracle is independent of the libraries the
crate links.

Every row is one call of a function of `Float` or `Complex` and the value it
must return, each part rounded once to the precision asked, to the nearest,
ties to even -- the crate's promise (REQ-NUM-1). The values come from three
sources, and each row from exactly one of them:

- Exact arithmetic, Python's `fractions.Fraction`: the four operations and the
  reciprocal, `rounded`, `with_rational`, `power_of_two`, `absolute`,
  `power_by_integer`, `scaled_by_power_of_two`, the integer functions (floor,
  ceiling, nearest_integer, truncation, fractional_part), the complex
  operations whose value is rational, and every case whose value a function
  proves exact (a square or other root that is one, a logarithm of a power of
  its base, the gamma function of a positive integer, an integer power) --
  where the rounding has no error to decide.
- mpmath, at p + g bits and again at p + 2g bits, g = 64: where both values
  lie more than four times their difference, and more than 2^-g of a unit in
  the last place, from the midpoint between two floats of p bits, and round
  alike, the rounding is decided (Ziv's rule); otherwise g is raised to 256
  and to 1024, and a case still undecided is left out, drawn again and
  counted in the header. A result or part of zero is never decided by mpmath
  either: its sign is the special rows' to say.
- The special values, written by hand below from the standards MPFR and MPC
  follow, each with its clause: IEEE 754-2019, ISO C99 Annex F for the real
  functions and Annex G for the complex ones, and MPFR's manual where it
  says more (the exponent range, rootn, frac, rint_round).

The random rows are drawn from one seed, `SEED`, by `random.Random`'s
`getrandbits` alone, whose sequence every Python 3 keeps.

The inputs of GNU MPC 1.3.1's own tests follow (`mpc-inputs.tsv` beside
this file, written by `python3 -I make-fixtures.py --mpc-inputs <tests>
<path>` from the release archive's `tests` directory), MPC's expected
values never read: an input whose operands' parts are all finite and other
than zero, of one result precision, is a row answered as the random ones
are; the others -- nearly all of a part infinite, NaN or zero, whose value
Annex G and the zero's sign decide, which mpmath does not know -- are left
out and counted in the header.

The exact rows follow, after a header of their own: every function of
`Integer` and `Rational` and the value it must return, exactly (REQ-NUM-2),
the texts it reads and refuses (REQ-NUM-3), and the sized operations' `None`
beyond their bound (REQ-NUM-5). Their oracle is Python's own `int` and
`fractions.Fraction`, which share no code with GMP:

- A value is Python's: `+`, `-`, `*`, `math.gcd`, `math.lcm`, `math.comb`,
  `math.factorial`, `<<` and three-argument `pow`, whose negative exponent
  is a power of the inverse and which refuses where there is none. The
  crate's meaning of each is restated here from its documentation: a
  quotient truncated toward zero and a remainder of the dividend's sign; a
  binomial coefficient of a negative n, as GMP extends it, (-1)^k times
  that of -n + k - 1 over k; a residue in [0, |modulus|), and none for a
  zero modulus; a factor divided out of a value other than zero, the
  factor of a magnitude of at least two.
- A text is read by the grammar the crate's documentation gives, written
  here character by character, never by Python's `int()`, which takes white
  space, underscores and prefixes: for `Integer::read` an optional `+` or
  `-` and one or more digits of the radix in either case, and nothing else;
  for `Rational::read` such an integer in decimal, then optionally `/` and
  a decimal integer other than zero with no sign. Anything else is refused.
- A sized operation's `None` is decided by its bound alone, as REQ-NUM-5 and
  the crate's documentation state it, and such a value is never computed:
  `None` where `bits(base) * exponent` exceeds `Integer::MOST_BITS`, 2^32,
  for `power`, `natural_power` and each part of `Rational::power`; where
  `bits(n) * n` does for `factorial(n)`; and for `binomial(n, k)`, zero for
  0 <= n < k however large k, where `bits(|n| + k) * k` does. A result
  just within a bound would take up to half a gibibyte, so the rows hold
  the first value beyond it and values well within it; every value the
  generator computes is asserted to take at most `LARGEST_EXACT` bits.

An exact row writes `-` in both precision columns, as nothing is rounded;
an integer, a natural (a `u32`: an exponent, a count chosen, bits, a radix)
and a count in decimal; a fraction operand as `<numerator>/<denominator>`,
a fraction result as `Rational`'s `Display` writes it, the numerator alone
where the denominator is one; a text as it is, white space included (never
a tab, a line's end or other than ASCII); `none` where the crate answers
`None`, and `refused` where it refuses a text with its kind's error. Each
function's rows come in blocks, each after a comment line naming the test
program of GMP 6.3.0's `tests/mpz` or `tests/mpq` whose function they
check, which the test skips as it skips every `#` line. The exact rows'
random ones are drawn from `EXACT_SEED` as the others are from `SEED`.
"""

import math
import os
import sys
from fractions import Fraction
import random

# mpmath's own Python integers, never gmpy's, whichever is installed: the
# table is the same on every machine.
os.environ["MPMATH_NOGMPY"] = "1"
import mpmath  # noqa: E402

sys.set_int_max_str_digits(0)

SEED = 20261223
"""The seed of every random row."""

PRECISIONS = (1, 2, 24, 53, 64, 113, 200, 2000)
"""The precisions of the random rows, bits."""

WIDE = 65536
"""The precision of the few rows of the cheapest functions at the widest."""

ROWS = 4
"""Random rows per function and precision."""

GUARDS = (64, 256, 1024)
"""Ziv's guard bits, in the order they are tried."""

EMIN = 1 - 2**30
"""MPFR's least exponent by default: the least positive float is 2^(EMIN - 1)."""

EMAX = 2**30 - 1
"""MPFR's greatest exponent by default: every float is below 2^EMAX."""

I64_MIN = -(2**63)
I64_MAX = 2**63 - 1

NAN = "nan"
PLUS_INFINITY = "+inf"
MINUS_INFINITY = "-inf"
PLUS_ZERO = "+0"
MINUS_ZERO = "-0"
UNANSWERED = "none"
"""A part the crate leaves unanswered: a power MPC misrounds, of which
Complex::power and Complex::power_by_real return none (src/power.rs,
misrounded_by_mpc)."""
SPECIALS = (NAN, PLUS_INFINITY, MINUS_INFINITY, PLUS_ZERO, MINUS_ZERO, UNANSWERED)

PI_53 = Fraction(0x1921FB54442D18, 2**51)
"""pi at 53 bits, nearest: 0x1.921fb54442d18p+1, IEEE 754's double pi, which
Python's math.pi is. pi is 3.243f6a8885a308d3... in hexadecimal, and the
bits past the 53rd (d3 after ...308) are below a half: rounded down."""

assert Fraction(math.pi) == PI_53


class Undecided(Exception):
    """mpmath's values do not decide the rounding."""


# ---------------------------------------------------------------------------
# Floats: exact values, rounding, and the crate's text.
# ---------------------------------------------------------------------------


class Dyadic:
    """man * 2^exp, exactly, man an odd integer: a float of any exponent,
    the exponent range's ends among them, without an integer of 2^30 bits."""

    def __init__(self, man, exp):
        assert man != 0
        while man % 2 == 0:
            man //= 2
            exp += 1
        self.man, self.exp = man, exp

    def __eq__(self, other):
        return isinstance(other, Dyadic) and (self.man, self.exp) == (other.man, other.exp)

    def negative(self):
        return self.man < 0


def dyadic(value):
    """A nonzero Fraction whose denominator is a power of two, or a Dyadic, as
    a Dyadic."""
    if isinstance(value, Dyadic):
        return value
    value = Fraction(value)
    denominator = value.denominator
    assert denominator & (denominator - 1) == 0, f"{value} is no dyadic number"
    return Dyadic(value.numerator, 1 - denominator.bit_length())


def binary_exponent(magnitude):
    """k with 2^k <= magnitude < 2^(k + 1), for a positive Fraction."""
    k = magnitude.numerator.bit_length() - magnitude.denominator.bit_length()
    return k - 1 if magnitude < Fraction(2) ** k else k


def round_dyadic(man, exp, precision):
    """man * 2^exp rounded to the nearest of `precision` bits, ties to even,
    in MPFR's exponent range: an overflow is an infinity, and below the least
    positive float a value above its half is that float and one at or below
    it zero -- MPFR's manual, 4.5 Exceptions: in rounding to the nearest the
    halfway case of an underflow is rounded toward zero."""
    negative = man < 0
    magnitude = abs(man)
    length = magnitude.bit_length()
    # MPFR's exponent: magnitude * 2^exp lies in [2^(e - 1), 2^e).
    e = length + exp
    if e < EMIN:
        # Below the least positive float, 2^(EMIN - 1): compared with its half.
        half_exponent = EMIN - 2
        above_half = e - 1 > half_exponent or (
            e - 1 == half_exponent and magnitude != 1 << (length - 1)
        )
        if above_half:
            return Dyadic(-1 if negative else 1, EMIN - 1)
        return MINUS_ZERO if negative else PLUS_ZERO
    if length > precision:
        cut = length - precision
        kept = magnitude >> cut
        rest = magnitude & ((1 << cut) - 1)
        half = 1 << (cut - 1)
        if rest > half or (rest == half and kept % 2 == 1):
            kept += 1
        magnitude, exp = kept, exp + cut
        e = magnitude.bit_length() + exp
    if e > EMAX:
        return MINUS_INFINITY if negative else PLUS_INFINITY
    return Dyadic(-magnitude if negative else magnitude, exp)


def round_exact(value, precision):
    """A nonzero Fraction or Dyadic rounded to the nearest of `precision`
    bits, ties to even."""
    if isinstance(value, Dyadic):
        return round_dyadic(value.man, value.exp, precision)
    assert value != 0
    magnitude = abs(value)
    shift = precision + 64 - binary_exponent(magnitude)
    scaled = magnitude * Fraction(2) ** shift
    whole, rest = divmod(scaled.numerator, scaled.denominator)
    # The bits past the 64 extra ones that are not zero make the value
    # sticky: one more bit, never a tie.
    man = whole * 2 + (1 if rest else 0)
    man = -man if value < 0 else man
    return round_dyadic(man, -shift - 1, precision)


def representable(value, precision):
    """Whether a value is a float of `precision` bits."""
    if value in SPECIALS:
        return True
    value = dyadic(value)
    return abs(value.man).bit_length() <= precision and (
        EMIN <= abs(value.man).bit_length() + value.exp <= EMAX
    )


def digits_of(value, precision):
    """The sign and the hexadecimal digits mpfr_get_str writes of a finite
    nonzero float of `precision` bits -- mpfr_get_str_ndigits(16, p) of them,
    1 + (p + 2) / 4 rounded down, trailing zeros too -- and the exponent the
    crate writes after `@`, the point after the first digit."""
    assert representable(value, precision), (value, precision)
    value = dyadic(value)
    magnitude = abs(value.man)
    count = 1 + (precision + 2) // 4
    binary = magnitude.bit_length() - 1 + value.exp
    sixteen = binary // 4
    shift = value.exp + 4 * (count - 1 - sixteen)
    assert shift >= 0, (value.man, value.exp, precision)
    digits = format(magnitude << shift, "x")
    assert len(digits) == count, (digits, count)
    return ("-" if value.negative() else ""), digits, sixteen


def hexadecimal(value, precision):
    """The text Float::to_hexadecimal writes of a float of `precision` bits."""
    if value == NAN:
        return "@NaN@"
    if value == UNANSWERED:
        return UNANSWERED
    if value in (PLUS_INFINITY, MINUS_INFINITY):
        return value[0].replace("+", "") + "@Inf@"
    if value in (PLUS_ZERO, MINUS_ZERO):
        return "-0" if value == MINUS_ZERO else "0"
    sign, digits, sixteen = digits_of(value, precision)
    point = "." if len(digits) > 1 else ""
    return f"{sign}{digits[0]}{point}{digits[1:]}@{sixteen}"


def operand(value, precision):
    """An operand's text: as Float::to_hexadecimal writes it at its
    precision, its trailing zeros left out, which Float::read reads to the
    same value."""
    if value in SPECIALS:
        return hexadecimal(value, precision)
    sign, digits, sixteen = digits_of(value, precision)
    digits = digits.rstrip("0")
    point = "." if len(digits) > 1 else ""
    return f"{sign}{digits[0]}{point}{digits[1:]}@{sixteen}"


# ---------------------------------------------------------------------------
# mpmath with Ziv's rule.
# ---------------------------------------------------------------------------


def to_mpf(value):
    """A float operand as an mpf, exactly, whatever the working precision."""
    value = dyadic(value)
    return mpmath.mp.make_mpf(mpmath.libmp.from_man_exp(value.man, value.exp))


def to_mpc(parts):
    real, imaginary = (to_mpf(part)._mpf_ for part in parts)
    return mpmath.mp.make_mpc((real, imaginary))


def fraction_of(value):
    """An mpf's value, exactly; None for zero, an infinity or NaN."""
    if not mpmath.isfinite(value) or value == 0:
        return None
    sign, man, exp, _ = value._mpf_
    return Fraction(-man if sign else man) * Fraction(2) ** exp


def parts_of(value):
    if isinstance(value, mpmath.mpc):
        return [value.real, value.imag]
    return [mpmath.mpf(value)]


def decided(low, high, precision, guard):
    """The value of one part rounded, where mpmath's values at two precisions
    decide it; Undecided where they do not."""
    low, high = fraction_of(low), fraction_of(high)
    if low is None or high is None:
        raise Undecided
    unit = Fraction(2) ** (binary_exponent(abs(high)) + 1 - precision)
    scaled = abs(high) / unit
    from_midpoint = abs(scaled - math.floor(scaled) - Fraction(1, 2))
    margin = max(4 * abs(high - low) / unit, Fraction(1, 2**guard))
    if from_midpoint <= margin:
        raise Undecided
    rounded, other = round_exact(high, precision), round_exact(low, precision)
    if rounded != other:
        raise Undecided
    return rounded


def analytic_value(function, arguments, precision):
    """The parts of a function's value, each rounded, by Ziv's rule."""
    for guard in GUARDS:
        values = []
        for extra in (guard, 2 * guard):
            with mpmath.workprec(precision + extra):
                values.append(parts_of(function(*arguments)))
        try:
            return [
                decided(low, high, precision, guard)
                for low, high in zip(values[0], values[1])
            ]
        except Undecided:
            continue
    raise Undecided


# ---------------------------------------------------------------------------
# Exact values a function proves.
# ---------------------------------------------------------------------------


def floor_root(n, degree):
    """The greatest integer whose `degree`-th power is at most n >= 1: Newton's
    iteration from above, in integers."""
    root = 1 << -(-n.bit_length() // degree)
    while True:
        better = ((degree - 1) * root + n // root ** (degree - 1)) // degree
        if better >= root:
            return root
        root = better


def integer_root(value, degree):
    """The rational `degree`-th root of a positive Fraction, or None."""
    roots = []
    for part in (value.numerator, value.denominator):
        root = floor_root(part, degree)
        if root**degree != part:
            return None
        roots.append(root)
    return Fraction(roots[0], roots[1])


def exact_root(x, degree):
    if x < 0:
        if degree % 2 == 0:
            return None
        root = integer_root(-x, degree)
        return None if root is None else -root
    return integer_root(x, degree)


def exact_logarithm(x, base):
    """The logarithm of a positive x to the base 2 or 10 where it is an
    integer, or None: a dyadic x is a power of ten only at or above one."""
    if x.numerator == 1 and base == 2:
        x, sign = 1 / x, -1
    else:
        sign = 1
    if x.denominator != 1:
        return None
    n, exponent = x.numerator, 0
    while n % base == 0:
        n //= base
        exponent += 1
    return Fraction(sign * exponent) if n == 1 else None


def exact_gamma(x):
    if x.denominator == 1 and 0 < x <= 200:
        return Fraction(math.factorial(int(x) - 1))
    return None


def exact_power(x, y):
    """x^y where it is rational and found so, or None."""
    if y.denominator == 1:
        return None if x == 0 else x ** int(y)
    if x > 0 and y.denominator <= 64 and abs(y.numerator) <= 64:
        root = integer_root(x, y.denominator)
        if root is not None:
            return root ** y.numerator
    return None


# ---------------------------------------------------------------------------
# Complex arithmetic on pairs of Fractions.
# ---------------------------------------------------------------------------


def complex_product(z, w):
    (a, b), (c, d) = z, w
    return (a * c - b * d, a * d + b * c)


def complex_quotient(z, w):
    (a, b), (c, d) = z, w
    norm = c * c + d * d
    return ((a * c + b * d) / norm, (b * c - a * d) / norm)


def complex_power(z, n):
    result = (Fraction(1), Fraction(0))
    for _ in range(abs(n)):
        result = complex_product(result, z)
    if n < 0:
        result = complex_quotient((Fraction(1), Fraction(0)), result)
    return result


# ---------------------------------------------------------------------------
# Drawing operands.
# ---------------------------------------------------------------------------


class Draw:
    """The seeded draws, by getrandbits alone."""

    def __init__(self, seed):
        self.random = random.Random(seed)

    def below(self, bound):
        """An integer in [0, bound)."""
        bits = max(bound - 1, 1).bit_length()
        while True:
            value = self.random.getrandbits(bits)
            if value < bound:
                return value

    def between(self, low, high):
        """An integer in [low, high]."""
        return low + self.below(high - low + 1)

    def coin(self):
        return self.random.getrandbits(1) == 1

    def float(self, bits, low, high, signed=True):
        """A float of exactly `bits` significant bits, its first and last one
        set where it has two, in [2^(e - 1), 2^e) for e in [low, high]."""
        if bits == 1:
            significand = 1
        else:
            significand = (1 << (bits - 1)) | (self.random.getrandbits(bits - 1) | 1)
        exponent = self.between(low, high)
        value = Fraction(significand) * Fraction(2) ** (exponent - bits)
        return -value if signed and self.coin() else value

    def complex(self, bits, low, high):
        return (self.float(bits, low, high), self.float(bits, low, high))


# ---------------------------------------------------------------------------
# The functions.
# ---------------------------------------------------------------------------

REAL, COMPLEX, INTEGER, FRACTION = "float", "complex", "integer", "fraction"


class Function:
    """A function of the crate: its operands' kinds, its result's parts, how
    its operands are drawn, and its value -- exact, or mpmath's."""

    def __init__(self, name, kinds, parts, draw, exact=None, analytic=None):
        self.name, self.kinds, self.parts = name, kinds, parts
        self.draw, self.exact, self.analytic = draw, exact, analytic


def width(draw, precision, index):
    """The significant bits of a random operand: the full precision, but at
    2000 bits only in the first row of four, so that the table stays small."""
    if precision >= 2000 and index > 0:
        return 48
    return precision


def input_precision(draw, precision, index, wider=True):
    """The precision the operands are read at: the result's, or in every
    second row a wider one, so that the operation rounds its operands' bits
    away."""
    if wider and index % 2 == 1:
        return precision + draw.between(1, 64)
    return precision


def unary(low, high, signed=True, wider=True):
    def draw(d, p, i):
        q = input_precision(d, p, i, wider)
        return q, [d.float(min(q, width(d, p, i)), low, high, signed)]

    return draw


def binary(low, high):
    def draw(d, p, i):
        q = input_precision(d, p, i)
        bits = min(q, width(d, p, i))
        return q, [d.float(bits, low, high), d.float(bits, low, high)]

    return draw


def complex_unary(low, high, wider=True):
    def draw(d, p, i):
        q = input_precision(d, p, i, wider)
        return q, [d.complex(min(q, width(d, p, i)), low, high)]

    return draw


def complex_binary(low, high, wider=True):
    def draw(d, p, i):
        q = input_precision(d, p, i, wider)
        bits = min(q, width(d, p, i))
        return q, [d.complex(bits, low, high), d.complex(bits, low, high)]

    return draw


def draw_rational(d, p, i):
    numerator = d.random.getrandbits(min(p, 2000) + 32) | 1
    denominator = d.random.getrandbits(40) | 1
    value = Fraction(numerator, denominator)
    return None, [-value if d.coin() else value]


def draw_whole(d, p, i):
    value = Fraction(d.random.getrandbits(min(p, 2000) + 32) | 1)
    return None, [-value if d.coin() else value]


def draw_root(d, p, i):
    degree = d.between(2, 12)
    q = input_precision(d, p, i, wider=False)
    x = d.float(min(q, width(d, p, i)), -60, 60, signed=degree % 2 == 1)
    return q, [x, degree]


def draw_gamma(d, p, i):
    q = input_precision(d, p, i, wider=False)
    bits = min(q, width(d, p, i))
    if d.below(4) == 0:
        while True:
            x = d.float(bits, -3, 4, signed=False)
            if x.denominator != 1:
                return q, [-x]
    return q, [d.float(bits, -3, 5, signed=False)]


def draw_logarithm_of_gamma(d, p, i):
    q = input_precision(d, p, i, wider=False)
    bits = min(q, width(d, p, i))
    while True:
        if d.below(4) == 0:
            x = -d.float(bits, -3, 4, signed=False)
            if x.denominator == 1:
                continue
        else:
            x = d.float(bits, -3, 10, signed=False)
        if x not in (1, 2):
            return q, [x]


def positive_not_one(low, high):
    def draw(d, p, i):
        q = input_precision(d, p, i, wider=False)
        while True:
            x = d.float(min(q, width(d, p, i)), low, high, signed=False)
            if x != 1:
                return q, [x]

    return draw


def draw_power(d, p, i):
    q = input_precision(d, p, i, wider=False)
    bits = min(q, width(d, p, i))
    if d.below(4) == 0:
        # An integer exponent, which the base may be negative for: exact.
        small = min(q, 3)
        return q, [d.float(bits, -4, 4), d.float(small, small, 5)]
    return q, [d.float(bits, -4, 6, signed=False), d.float(bits, -4, 5)]


def draw_power_by_integer(d, p, i):
    q = input_precision(d, p, i)
    exponent = d.between(1, 40) * (-1 if d.coin() else 1)
    return q, [d.float(min(q, width(d, p, i)), -8, 8), exponent]


def draw_scaled(d, p, i):
    q = input_precision(d, p, i)
    return q, [d.float(min(q, width(d, p, i)), -20, 20), d.between(-300, 300)]


def draw_fractional(d, p, i):
    q = input_precision(d, p, i)
    while True:
        x = d.float(min(q, width(d, p, i)), -4, 12)
        if x.denominator != 1:
            return q, [x]


def draw_power_of_two(d, p, i):
    return None, [d.between(-5000, 5000)]


def draw_none(d, p, i):
    return None, []


def draw_complex_by_integer(d, p, i):
    q = input_precision(d, p, i)
    factor = d.between(1, 2**40) * (-1 if d.coin() else 1)
    return q, [d.complex(min(q, width(d, p, i)), -10, 10), factor]


def draw_complex_by_real(d, p, i):
    q = input_precision(d, p, i)
    bits = min(q, width(d, p, i))
    return q, [d.complex(bits, -10, 10), d.float(bits, -10, 10)]


def draw_complex_by_natural(d, p, i):
    q = input_precision(d, p, i)
    return q, [d.complex(min(q, width(d, p, i)), -10, 10), d.between(1, 2**32 - 1)]


def draw_complex_power_by_integer(d, p, i):
    q = input_precision(d, p, i)
    exponent = d.between(1, 12) * (-1 if d.coin() else 1)
    return q, [d.complex(min(q, width(d, p, i)), -3, 3), exponent]


def draw_complex_power_by_real(d, p, i):
    q = input_precision(d, p, i, wider=False)
    bits = min(q, width(d, p, i))
    if d.coin():
        small = min(q, 2)
        exponent = d.float(small, small, 4)
    else:
        exponent = d.float(bits, -3, 3)
    return q, [d.complex(bits, -3, 3), exponent]


def round_half_away(x):
    whole = math.floor(abs(x) + Fraction(1, 2))
    return Fraction(-whole if x < 0 else whole)


def trunc(x):
    return Fraction(int(x))


def root_value(x, degree):
    magnitude = mpmath.root(abs(x), degree)
    return -magnitude if x < 0 else magnitude


def logarithm_of_absolute_gamma(x):
    if x > 0:
        return mpmath.loggamma(x)
    return mpmath.log(abs(mpmath.gamma(x)))


def one(value):
    return [value]


FUNCTIONS = [
    # Float: values of no float operand.
    Function("Float::with_rational", [FRACTION], 1, draw_rational, exact=one),
    Function("Float::with_integer", [FRACTION], 1, draw_whole, exact=one),
    Function("Float::pi", [], 1, draw_none, analytic=lambda: +mpmath.pi),
    Function("Float::power_of_two", [INTEGER], 1, draw_power_of_two,
             exact=lambda n: [Fraction(2) ** n]),
    # Float: one operand.
    Function("Float::rounded", [REAL], 1, unary(-40, 40), exact=one),
    Function("Float::absolute", [REAL], 1, unary(-40, 40), exact=lambda x: [abs(x)]),
    Function("Float::square_root", [REAL], 1, unary(-60, 60, signed=False, wider=False),
             exact=lambda x: None if exact_root(x, 2) is None else [exact_root(x, 2)],
             analytic=mpmath.sqrt),
    Function("Float::root", [REAL, INTEGER], 1, draw_root,
             exact=lambda x, n: None if exact_root(x, n) is None else [exact_root(x, n)],
             analytic=root_value),
    Function("Float::exponential", [REAL], 1, unary(-6, 6, wider=False), analytic=mpmath.exp),
    Function("Float::natural_logarithm", [REAL], 1, positive_not_one(-30, 30),
             analytic=mpmath.log),
    Function("Float::binary_logarithm", [REAL], 1, positive_not_one(-30, 30),
             exact=lambda x: None if exact_logarithm(x, 2) is None else [exact_logarithm(x, 2)],
             analytic=lambda x: mpmath.log(x, 2)),
    Function("Float::decimal_logarithm", [REAL], 1, positive_not_one(-30, 30),
             exact=lambda x: None if exact_logarithm(x, 10) is None else [exact_logarithm(x, 10)],
             analytic=mpmath.log10),
    Function("Float::logarithm_of_one_plus", [REAL], 1, unary(-30, 30, signed=False),
             analytic=mpmath.log1p),
    Function("Float::gamma", [REAL], 1, draw_gamma,
             exact=lambda x: None if exact_gamma(x) is None else [exact_gamma(x)],
             analytic=mpmath.gamma),
    Function("Float::logarithm_of_absolute_gamma", [REAL], 1, draw_logarithm_of_gamma,
             analytic=logarithm_of_absolute_gamma),
    Function("Float::floor", [REAL], 1, unary(-2, 24), exact=lambda x: [Fraction(math.floor(x))]),
    Function("Float::ceiling", [REAL], 1, unary(-2, 24), exact=lambda x: [Fraction(math.ceil(x))]),
    Function("Float::nearest_integer", [REAL], 1, unary(-2, 24),
             exact=lambda x: [round_half_away(x)]),
    Function("Float::truncation", [REAL], 1, unary(-2, 24), exact=lambda x: [trunc(x)]),
    Function("Float::fractional_part", [REAL], 1, draw_fractional,
             exact=lambda x: [x - trunc(x)]),
    Function("Float::reciprocal", [REAL], 1, unary(-40, 40), exact=lambda x: [1 / x]),
    # Float: two operands.
    Function("Float::sum", [REAL, REAL], 1, binary(-20, 20), exact=lambda x, y: [x + y]),
    Function("Float::difference", [REAL, REAL], 1, binary(-20, 20), exact=lambda x, y: [x - y]),
    Function("Float::product", [REAL, REAL], 1, binary(-40, 40), exact=lambda x, y: [x * y]),
    Function("Float::quotient", [REAL, REAL], 1, binary(-40, 40), exact=lambda x, y: [x / y]),
    Function("Float::power", [REAL, REAL], 1, draw_power,
             exact=lambda x, y: None if exact_power(x, y) is None else [exact_power(x, y)],
             analytic=mpmath.power),
    Function("Float::power_by_integer", [REAL, INTEGER], 1, draw_power_by_integer,
             exact=lambda x, n: [x**n]),
    Function("Float::scaled_by_power_of_two", [REAL, INTEGER], 1, draw_scaled,
             exact=lambda x, n: [x * Fraction(2) ** n]),
    # Complex: made of two parts.
    Function("Complex::with_rounded_parts", [REAL, REAL], 2, binary(-40, 40),
             exact=lambda x, y: [x, y]),
    # Complex: one operand.
    Function("Complex::negation", [COMPLEX], 2, complex_unary(-20, 20),
             exact=lambda z: [-z[0], -z[1]]),
    Function("Complex::conjugate", [COMPLEX], 2, complex_unary(-20, 20),
             exact=lambda z: [z[0], -z[1]]),
    Function("Complex::natural_logarithm", [COMPLEX], 2, complex_unary(-4, 3, False),
             analytic=mpmath.log),
    Function("Complex::exponential", [COMPLEX], 2, complex_unary(-4, 3, False),
             analytic=mpmath.exp),
    Function("Complex::sine", [COMPLEX], 2, complex_unary(-4, 3, False), analytic=mpmath.sin),
    Function("Complex::cosine", [COMPLEX], 2, complex_unary(-4, 3, False), analytic=mpmath.cos),
    Function("Complex::tangent", [COMPLEX], 2, complex_unary(-4, 3, False), analytic=mpmath.tan),
    Function("Complex::inverse_sine", [COMPLEX], 2, complex_unary(-4, 3, False),
             analytic=mpmath.asin),
    Function("Complex::inverse_cosine", [COMPLEX], 2, complex_unary(-4, 3, False),
             analytic=mpmath.acos),
    Function("Complex::inverse_tangent", [COMPLEX], 2, complex_unary(-4, 3, False),
             analytic=mpmath.atan),
    Function("Complex::hyperbolic_sine", [COMPLEX], 2, complex_unary(-4, 3, False),
             analytic=mpmath.sinh),
    Function("Complex::hyperbolic_cosine", [COMPLEX], 2, complex_unary(-4, 3, False),
             analytic=mpmath.cosh),
    Function("Complex::hyperbolic_tangent", [COMPLEX], 2, complex_unary(-4, 3, False),
             analytic=mpmath.tanh),
    Function("Complex::inverse_hyperbolic_sine", [COMPLEX], 2, complex_unary(-4, 3, False),
             analytic=mpmath.asinh),
    Function("Complex::inverse_hyperbolic_cosine", [COMPLEX], 2, complex_unary(-4, 3, False),
             analytic=mpmath.acosh),
    Function("Complex::inverse_hyperbolic_tangent", [COMPLEX], 2, complex_unary(-4, 3, False),
             analytic=mpmath.atanh),
    Function("Complex::absolute", [COMPLEX], 1, complex_unary(-20, 20, False),
             exact=lambda z: None if exact_root(z[0] ** 2 + z[1] ** 2, 2) is None
             else [exact_root(z[0] ** 2 + z[1] ** 2, 2)],
             analytic=abs),
    Function("Complex::argument", [COMPLEX], 1, complex_unary(-20, 20, False),
             analytic=mpmath.arg),
    Function("Complex::reciprocal", [COMPLEX], 2, complex_unary(-20, 20),
             exact=lambda z: list(complex_quotient((Fraction(1), Fraction(0)), z))),
    # Complex: two operands.
    Function("Complex::sum", [COMPLEX, COMPLEX], 2, complex_binary(-20, 20),
             exact=lambda z, w: [z[0] + w[0], z[1] + w[1]]),
    Function("Complex::difference", [COMPLEX, COMPLEX], 2, complex_binary(-20, 20),
             exact=lambda z, w: [z[0] - w[0], z[1] - w[1]]),
    Function("Complex::product", [COMPLEX, COMPLEX], 2, complex_binary(-20, 20),
             exact=lambda z, w: list(complex_product(z, w))),
    Function("Complex::quotient", [COMPLEX, COMPLEX], 2, complex_binary(-20, 20),
             exact=lambda z, w: list(complex_quotient(z, w))),
    Function("Complex::power", [COMPLEX, COMPLEX], 2, complex_binary(-3, 2, False),
             analytic=mpmath.power),
    Function("Complex::product_by_integer", [COMPLEX, INTEGER], 2, draw_complex_by_integer,
             exact=lambda z, n: [z[0] * n, z[1] * n]),
    Function("Complex::product_by_real", [COMPLEX, REAL], 2, draw_complex_by_real,
             exact=lambda z, x: [z[0] * x, z[1] * x]),
    Function("Complex::quotient_by_natural", [COMPLEX, INTEGER], 2, draw_complex_by_natural,
             exact=lambda z, n: [z[0] / n, z[1] / n]),
    Function("Complex::power_by_integer", [COMPLEX, INTEGER], 2, draw_complex_power_by_integer,
             exact=lambda z, n: list(complex_power(z, n))),
    Function("Complex::power_by_real", [COMPLEX, REAL], 2, draw_complex_power_by_real,
             exact=lambda z, x: None if x.denominator != 1 else list(complex_power(z, int(x))),
             analytic=mpmath.power),
]

BY_NAME = {function.name: function for function in FUNCTIONS}


def mp_argument(kind, value):
    if kind == REAL:
        return to_mpf(value)
    if kind == COMPLEX:
        return to_mpc(value)
    return value


def value_of(function, arguments, precision, counts):
    """The parts of a function's value at `precision`, rounded: exact where
    its exact value is known, else mpmath's by Ziv's rule; Undecided where
    neither decides, or a part is zero."""
    exact = function.exact(*arguments) if function.exact else None
    if exact is not None:
        if any(part == 0 for part in exact):
            raise Undecided
        counts["exact"] += 1
        return [round_exact(part, precision) for part in exact]
    mp_arguments = [mp_argument(kind, value) for kind, value in zip(function.kinds, arguments)]
    parts = analytic_value(function.analytic, mp_arguments, precision)
    counts["mpmath"] += 1
    return parts


# ---------------------------------------------------------------------------
# The rows.
# ---------------------------------------------------------------------------


def columns_of(function, precision, operand_precision, arguments, expected):
    """A row's columns."""
    shown_precision = "-" if operand_precision is None else str(operand_precision)
    columns = [function.name, str(precision), shown_precision]
    for kind, value in zip(function.kinds, arguments):
        if kind == REAL:
            columns.append(operand(value, operand_precision))
        elif kind == COMPLEX:
            columns.extend(operand(part, operand_precision) for part in value)
        elif kind == INTEGER:
            columns.append(str(value))
        else:
            value = Fraction(value)
            columns.append(f"{value.numerator}/{value.denominator}")
    assert len(expected) == function.parts
    columns.extend(hexadecimal(part, precision) for part in expected)
    return "\t".join(columns)


def random_rows(counts):
    draw = Draw(SEED)
    rows = []
    for function in FUNCTIONS:
        for precision in PRECISIONS:
            wanted = 1 if function.name == "Float::pi" else ROWS
            for index in range(wanted):
                for _ in range(200):
                    operand_precision, arguments = function.draw(draw, precision, index)
                    try:
                        expected = value_of(function, arguments, precision, counts)
                    except Undecided:
                        counts["undecided"] += 1
                        continue
                    rows.append(
                        columns_of(function, precision, operand_precision, arguments, expected)
                    )
                    break
                else:
                    raise SystemExit(f"{function.name} at {precision} bits: nothing decided")
    return rows


def wide_rows(counts):
    """The few rows at 65,536 bits, of the cheapest functions: operands short
    to write but far apart, or one operand of the full width."""
    draw = Draw(SEED + 1)
    p = WIDE
    long_operand = draw.float(p, -2, 2)
    ulp = Fraction(2) ** (1 - p)
    calls = [
        # 1 + 2^-65536 is the midpoint between 1 and its successor: even, 1.
        ("Float::sum", p, [Fraction(1), ulp / 2]),
        # 1 + 2^-65535 is odd: the midpoint above it rounds up.
        ("Float::sum", p, [1 + ulp, ulp / 2]),
        ("Float::product", p, [long_operand, Fraction(3)]),
        ("Float::quotient", p, [Fraction(1), Fraction(3)]),
        ("Float::square_root", p, [Fraction(2)]),
        ("Float::exponential", p, [Fraction(0x5556, 2**16)]),
        ("Float::natural_logarithm", p, [Fraction(10)]),
        ("Float::rounded", p + 1, [1 + ulp / 2]),
        ("Float::rounded", p + 2, [1 + ulp + ulp / 2]),
    ]
    rows = []
    for name, operand_precision, arguments in calls:
        function = BY_NAME[name]
        expected = value_of(function, arguments, p, counts)
        rows.append(columns_of(function, p, operand_precision, arguments, expected))
    return rows


# The special values and the edges, by hand. Each: the function, the
# precision, the operands' precision, the operands, the result's parts.
# A value is a Fraction (or an int), a Dyadic for the exponent range's ends,
# or one of NAN, PLUS_INFINITY, MINUS_INFINITY, PLUS_ZERO, MINUS_ZERO.
H = Fraction(1, 2)
LEAST = Dyadic(1, EMIN - 1)
"""The least positive float, 2^(EMIN - 1) = 2^-2^30."""


def three_quarters_of_pi(precision):
    """3 pi / 4 rounded to the nearest of `precision` bits, by mpmath and
    Ziv's rule, and its negation."""
    (value,) = analytic_value(lambda: 3 * mpmath.pi / 4, [], precision)
    return value, Dyadic(-value.man, value.exp)


# ISO C99 G.6.1.1 cacos(-inf + i inf) = 3 pi/4 - i inf, G.6.2.1
# cacosh(-inf + i inf) = +inf + i 3 pi/4, each conjugated with the operand:
# MPC 1.3.1's loop for 3 pi/4 never ends at one bit, as its precision grows
# by ceil(log2 p), zero at p = 1 (src/acos.c), so the crate answers these.
CORNERS = []
for corner_precision in (1, 2, 3, 53):
    angle, negated = three_quarters_of_pi(corner_precision)
    CORNERS += [
        ("Complex::inverse_cosine", corner_precision, 8,
         [(MINUS_INFINITY, PLUS_INFINITY)], [angle, MINUS_INFINITY]),
        ("Complex::inverse_cosine", corner_precision, 8,
         [(MINUS_INFINITY, MINUS_INFINITY)], [angle, PLUS_INFINITY]),
        ("Complex::inverse_hyperbolic_cosine", corner_precision, 8,
         [(MINUS_INFINITY, PLUS_INFINITY)], [PLUS_INFINITY, angle]),
        ("Complex::inverse_hyperbolic_cosine", corner_precision, 8,
         [(MINUS_INFINITY, MINUS_INFINITY)], [PLUS_INFINITY, negated]),
    ]

BEYOND = mpmath.mpf(2) ** 59
"""The |Re(w ln z)| from which the crate answers a power by its own loop
(src/power.rs)."""

OUTSIDE = (EMAX + 2**12) * mpmath.log(2)
"""A |Re(w ln z)| that puts the modulus e^Re(w ln z) beyond MPFR's default
exponent range or below it by 2^12 binades and more."""


def exponent_parts(w):
    """The parts a and b of an exponent w = a + bi: a complex one's two, a
    real or an integer one with b zero."""
    return w if isinstance(w, tuple) else (w, 0)


def exact_mpf(value):
    """A dyadic operand or zero as an mpf, exactly."""
    return mpmath.mpf(0) if value == 0 else to_mpf(value)


def range_power(z, w, least=BEYOND):
    """The parts of z^w where |Re(w ln z)| exceeds `least`, which puts its
    modulus beyond e^least or below its inverse, by mpmath at 4,000 bits:
    e^A (cos B + i sin B) of w ln z = A + Bi, each part an infinity of
    overflow or a zero of underflow of its factor's sign, as MPFR rounds
    beyond the range's ends; a factor below 2^-3000, a multiple of pi/2 the
    crate takes as exact, a positive zero (src/power.rs)."""
    with mpmath.workprec(4000):
        a, b = (exact_mpf(part) for part in exponent_parts(w))
        u = (a + b * 1j) * mpmath.log(to_mpc(z))
        assert abs(u.real) > least, (z, w)
        parts = []
        for factor in (mpmath.cos(u.imag), mpmath.sin(u.imag)):
            if abs(factor) < mpmath.mpf(2) ** -3000:
                parts.append(PLUS_ZERO)
            elif u.real > 0:
                parts.append(PLUS_INFINITY if factor > 0 else MINUS_INFINITY)
            else:
                parts.append(PLUS_ZERO if factor > 0 else MINUS_ZERO)
    return parts


def exact_value(value):
    """A dyadic operand as a Fraction, exactly."""
    if isinstance(value, Dyadic):
        return Fraction(value.man) * Fraction(2) ** value.exp
    return Fraction(value)


def within_range_power(z, w, precision):
    """The parts of z^w whose modulus lies within MPFR's default exponent
    range, each rounded by Ziv's rule: e^A (cos B + i sin B) of A = aL - bt
    and B = at + bL, L = log1p(x^2 + y^2 - 1) / 2 of the exact norm and t =
    atan2(y, x), at the working precision and 256 bits more, which |B| up
    to 2^66 and L near zero allow."""
    x, y = z
    norm_less_one = exact_value(x) ** 2 + exact_value(y) ** 2 - 1
    real, imaginary = exponent_parts(w)

    def power():
        with mpmath.extraprec(256):
            a, b = exact_mpf(real), exact_mpf(imaginary)
            logarithm = mpmath.log1p(exact_mpf(norm_less_one)) / 2
            angle = mpmath.atan2(to_mpf(y), to_mpf(x))
            scale = mpmath.exp(a * logarithm - b * angle)
            turn = a * angle + b * logarithm
            assert abs(a * logarithm - b * angle) < OUTSIDE - 2**13 * mpmath.log(2), (z, w)
            value = mpmath.mpc(scale * mpmath.cos(turn), scale * mpmath.sin(turn))
        return +value

    return analytic_value(power, [], precision)


# Powers whose modulus lies beyond e^(2^59) or below its inverse, which the
# crate answers by its own loop (src/power.rs), as MPC's never ends at the
# bottom of its greatest exponent range, about 2^-(2^62) (archreview-r105
# R105-15, the combine target's ComplexPower hangs of r86): (1 + i)^n at
# the ends of i64, of the four diagonals, and (-1 - i)^w of the fuzz
# target's inputs, w = -2^63 + 2^353 i, whose check z^(c + 0i) of
# c = -2^63 never ended, and w = -2^63 - 1.24 * 2^-146 i.
EDGE_POWERS = []
for edge_precision, z, n in [
    (1, (1, 1), -(2**63)),
    (53, (1, 1), -(2**63 - 1)),
    (53, (-1, -1), -(2**63 - 2)),
    (2, (1, -1), 2**63 - 1),
    (53, (-1, 1), 2**63 - 2),
]:
    EDGE_POWERS.append(("Complex::power_by_integer", edge_precision, 1, [z, n],
                        range_power(z, n)))
for edge_precision, z, x in [
    (53, (1, 1), Dyadic(-1, 63)),
    (3, (-1, 1), Dyadic(3, 61)),
    (53, (Fraction(3, 4), Fraction(-1, 2)), Dyadic(-5, 63)),
]:
    EDGE_POWERS.append(("Complex::power_by_real", edge_precision, 3, [z, x],
                        range_power(z, x)))
for edge_precision, z, w in [
    (1, (-1, -1), (Dyadic(-1, 63), Dyadic(0x2280000000001, 304))),
    (488, (-1, -1), (Dyadic(-1, 63), Dyadic(-0x4F30EDFFFFFFC1F6, -208))),
    (53, (Fraction(1, 2), 3), (Dyadic(1, 62), Dyadic(-1, 62))),
]:
    EDGE_POWERS.append(("Complex::power", edge_precision, 64, [z, w],
                        range_power(z, w)))

def left_unanswered(z, w):
    """Whether the crate leaves z^w unanswered where |Re(w ln z)| lies below
    2^59, which its own loop does not take: MPC misrounds such a power of a
    base with both parts other than zero by an exponent that is no integer
    with a part of 2^18 or more (decision 0131's amendment of 2027-01-01),
    and Complex::power and Complex::power_by_real return none of it until
    the crate takes it (src/power.rs, misrounded_by_mpc; roadmap M12.128)."""
    x, y = z
    real, imaginary = exponent_parts(w)
    integer = imaginary == 0 and exact_value(real).denominator == 1
    large = any(abs(exact_value(part)) >= 2**18 for part in (real, imaginary))
    return x != 0 and y != 0 and not integer and large


def unless_unanswered(z, w, parts):
    """The parts of z^w, `parts()`, or none of either part where the crate
    leaves it unanswered (left_unanswered)."""
    return [UNANSWERED, UNANSWERED] if left_unanswered(z, w) else parts()


# Powers by exponents of up to 63 bits whose |Re(w ln z)| lies below 2^59,
# of an integer from 2^12 on the crate's own loop's, where MPC misrounds
# (decision 0131's amendment of 2026-12-29), else MPC's but where it
# misrounds an exponent that is no integer, of 2^18 and more, which the
# crate leaves unanswered (its amendment of 2027-01-01): a finite modulus of
# a base near the unit circle -- (1 + 2^-40 i)^(2^62), whose angle turns
# 2^22 radians -- and moduli beyond the default exponent range or below it,
# an infinity or a zero of each factor's sign.
LARGE_POWERS = []
for name, large_precision, operand_precision, z, w in [
    ("Complex::power_by_integer", 53, 41, (1, Dyadic(1, -40)), 2**62),
    ("Complex::power_by_integer", 24, 51, (1 + Fraction(1, 2**50), Dyadic(1, -30)), 2**63 - 1),
    ("Complex::power_by_integer", 64, 41, (1, Dyadic(-1, -40)), -(2**63)),
    ("Complex::power_by_real", 53, 41, (1, Dyadic(1, -40)), Dyadic(-1, 62)),
    ("Complex::power_by_real", 24, 46, (1 + Fraction(1, 2**45), Dyadic(1, -25)), Dyadic(3, 60)),
    ("Complex::power", 53, 41, (1, Dyadic(1, -40)), (Dyadic(1, 62), Dyadic(1, -20))),
    ("Complex::power", 53, 41, (1, Dyadic(1, -40)), (Dyadic(1, -10), Dyadic(1, 62))),
]:
    LARGE_POWERS.append((name, large_precision, operand_precision, [z, w],
                         unless_unanswered(z, w, lambda z=z, w=w, p=large_precision:
                                           within_range_power(z, w, p))))
for name, large_precision, operand_precision, z, w in [
    ("Complex::power_by_integer", 53, 32, (1 + Fraction(1, 2**31), Dyadic(1, -31)), 2**61 + 1),
    ("Complex::power_by_integer", 53, 32, (1 + Fraction(1, 2**31), Dyadic(1, -31)), -(2**61 + 1)),
    ("Complex::power_by_integer", 2, 2, (2, 1), 2**40),
    ("Complex::power_by_integer", 53, 2, (Fraction(1, 2), Fraction(1, 4)), 2**40),
    ("Complex::power_by_real", 53, 49, (Fraction(3, 4), Fraction(1, 2)), Dyadic(2**48 + 1, -3)),
    ("Complex::power", 24, 2, (3, -2), (Dyadic(1, 40), Dyadic(1, 40))),
]:
    LARGE_POWERS.append((name, large_precision, operand_precision, [z, w],
                         unless_unanswered(z, w, lambda z=z, w=w: range_power(z, w, OUTSIDE))))

SPECIAL_ROWS = [
    # IEEE 754-2019 5.4.2: a conversion to another format keeps a zero's sign,
    # an infinity and NaN.
    ("Float::rounded", 53, 8, [NAN], [NAN]),
    ("Float::rounded", 53, 8, [PLUS_INFINITY], [PLUS_INFINITY]),
    ("Float::rounded", 53, 8, [MINUS_INFINITY], [MINUS_INFINITY]),
    ("Float::rounded", 53, 8, [PLUS_ZERO], [PLUS_ZERO]),
    ("Float::rounded", 53, 8, [MINUS_ZERO], [MINUS_ZERO]),
    # Ties to even (IEEE 754-2019 4.3.1, roundTiesToEven): 2^53 + 1 is the
    # midpoint of 2^53 and 2^53 + 2, 2^53 + 3 of 2^53 + 2 and 2^53 + 4.
    ("Float::rounded", 53, 54, [2**53 + 1], [2**53]),
    ("Float::rounded", 53, 54, [2**53 + 3], [2**53 + 4]),
    ("Float::rounded", 53, 54, [-(2**53) - 3], [-(2**53) - 4]),
    # At one bit every significand is odd: 3 = 0b11 rounds to 0b100.
    ("Float::rounded", 1, 2, [3], [4]),
    ("Float::rounded", 1, 2, [-3], [-4]),
    ("Float::rounded", 1, 2, [Fraction(3, 4)], [1]),
    ("Float::rounded", 2, 3, [Fraction(5, 2)], [2]),
    ("Float::rounded", 2, 3, [Fraction(7, 2)], [4]),
    ("Float::with_rational", 53, None, [Fraction(2**53 + 1)], [2**53]),
    ("Float::with_integer", 53, None, [Fraction(2**53 + 1)], [2**53]),
    ("Float::with_integer", 53, None, [Fraction(2**53 + 3)], [2**53 + 4]),
    ("Float::with_integer", 1, None, [Fraction(3)], [4]),
    ("Float::with_integer", 2, None, [Fraction(-7)], [-8]),
    ("Float::with_integer", 53, None, [Fraction(0)], [PLUS_ZERO]),
    ("Complex::with_rounded_parts", 2, 8, [7, Fraction(-5, 2)], [8, -2]),
    ("Complex::with_rounded_parts", 53, 8, [NAN, MINUS_ZERO], [NAN, MINUS_ZERO]),
    ("Complex::with_rounded_parts", 53, 8, [PLUS_INFINITY, MINUS_INFINITY],
     [PLUS_INFINITY, MINUS_INFINITY]),
    ("Float::with_rational", 53, None, [Fraction(2**53 + 3)], [2**53 + 4]),
    ("Float::with_rational", 1, None, [Fraction(3)], [4]),
    ("Float::with_rational", 2, None, [Fraction(5, 2)], [2]),
    ("Float::with_rational", 2, None, [Fraction(-5, 2)], [-2]),
    ("Float::with_rational", 2, None, [Fraction(7, 2)], [4]),
    ("Float::with_rational", 1, None, [Fraction(1, 3)], [Fraction(1, 4)]),
    # The exponent range (MPFR's manual, 5.13 and 4.5): every float lies in
    # [2^(EMIN - 1), 2^EMAX) in magnitude, EMIN = 1 - 2^30 and EMAX = 2^30 - 1
    # by default; beyond it the nearest is an infinity, or zero where the
    # value is at most half the least positive float.
    ("Float::power_of_two", 53, None, [2**30 - 2], [Dyadic(1, 2**30 - 2)]),
    ("Float::power_of_two", 53, None, [2**30 - 1], [PLUS_INFINITY]),
    ("Float::power_of_two", 53, None, [-(2**30)], [LEAST]),
    ("Float::power_of_two", 53, None, [-(2**30) - 1], [PLUS_ZERO]),
    ("Float::power_of_two", 53, None, [I64_MAX], [PLUS_INFINITY]),
    ("Float::power_of_two", 53, None, [I64_MIN], [PLUS_ZERO]),
    ("Float::power_of_two", 1, None, [0], [1]),
    ("Float::scaled_by_power_of_two", 53, 53, [1 - Fraction(1, 2**53), 2**30 - 1],
     [Dyadic(2**53 - 1, 2**30 - 1 - 53)]),
    ("Float::scaled_by_power_of_two", 53, 54, [1 - Fraction(1, 2**54), 2**30 - 1],
     [PLUS_INFINITY]),
    ("Float::scaled_by_power_of_two", 53, 1, [1, 2**30 - 1], [PLUS_INFINITY]),
    ("Float::scaled_by_power_of_two", 53, 1, [-1, -(2**30)], [Dyadic(-1, EMIN - 1)]),
    ("Float::scaled_by_power_of_two", 53, 1, [1, -(2**30) - 1], [PLUS_ZERO]),
    ("Float::scaled_by_power_of_two", 2, 2, [Fraction(3, 2), -(2**30) - 1], [LEAST]),
    ("Float::scaled_by_power_of_two", 2, 2, [Fraction(-3, 2), -(2**30) - 1],
     [Dyadic(-1, EMIN - 1)]),
    ("Float::scaled_by_power_of_two", 53, 8, [2, I64_MAX], [PLUS_INFINITY]),
    ("Float::scaled_by_power_of_two", 53, 8, [-2, I64_MAX], [MINUS_INFINITY]),
    ("Float::scaled_by_power_of_two", 53, 8, [2, I64_MIN], [PLUS_ZERO]),
    ("Float::scaled_by_power_of_two", 53, 8, [-2, I64_MIN], [MINUS_ZERO]),
    ("Float::scaled_by_power_of_two", 53, 8, [MINUS_ZERO, 5], [MINUS_ZERO]),
    ("Float::scaled_by_power_of_two", 53, 8, [MINUS_INFINITY, -5], [MINUS_INFINITY]),
    ("Float::scaled_by_power_of_two", 53, 8, [NAN, 5], [NAN]),
    ("Float::scaled_by_power_of_two", 1, 2, [3, 1], [8]),
    # ISO C99 F.9.4.2 fabs.
    ("Float::absolute", 53, 8, [MINUS_ZERO], [PLUS_ZERO]),
    ("Float::absolute", 53, 8, [MINUS_INFINITY], [PLUS_INFINITY]),
    ("Float::absolute", 53, 8, [NAN], [NAN]),
    # ISO C99 F.9.4.5 sqrt, IEEE 754-2019 5.4.1: sqrt(-0) is -0, of a value
    # below zero NaN.
    ("Float::square_root", 53, 8, [PLUS_ZERO], [PLUS_ZERO]),
    ("Float::square_root", 53, 8, [MINUS_ZERO], [MINUS_ZERO]),
    ("Float::square_root", 53, 8, [PLUS_INFINITY], [PLUS_INFINITY]),
    ("Float::square_root", 53, 8, [MINUS_INFINITY], [NAN]),
    ("Float::square_root", 53, 8, [-1], [NAN]),
    ("Float::square_root", 53, 8, [NAN], [NAN]),
    ("Float::square_root", 1, 4, [9], [4]),
    # IEEE 754-2019 9.2.1 rootn, MPFR's manual of mpfr_rootn_ui: the zero of
    # an odd degree keeps its sign, of an even one is +0; a negative radicand
    # of an even degree, and degree zero, are NaN.
    ("Float::root", 53, 8, [MINUS_ZERO, 2], [PLUS_ZERO]),
    ("Float::root", 53, 8, [MINUS_ZERO, 3], [MINUS_ZERO]),
    ("Float::root", 53, 8, [PLUS_ZERO, 3], [PLUS_ZERO]),
    ("Float::root", 53, 8, [PLUS_INFINITY, 3], [PLUS_INFINITY]),
    ("Float::root", 53, 8, [MINUS_INFINITY, 3], [MINUS_INFINITY]),
    ("Float::root", 53, 8, [MINUS_INFINITY, 2], [NAN]),
    ("Float::root", 53, 8, [-4, 2], [NAN]),
    ("Float::root", 53, 8, [4, 0], [NAN]),
    ("Float::root", 53, 8, [NAN, 3], [NAN]),
    ("Float::root", 53, 8, [-8, 3], [-2]),
    ("Float::root", 1, 5, [27, 3], [4]),
    ("Float::root", 1, 5, [-27, 3], [-4]),
    # ISO C99 F.9.3.1 exp.
    ("Float::exponential", 53, 8, [PLUS_ZERO], [1]),
    ("Float::exponential", 53, 8, [MINUS_ZERO], [1]),
    ("Float::exponential", 53, 8, [MINUS_INFINITY], [PLUS_ZERO]),
    ("Float::exponential", 53, 8, [PLUS_INFINITY], [PLUS_INFINITY]),
    ("Float::exponential", 53, 8, [NAN], [NAN]),
    # ISO C99 F.9.3.7 log, F.9.3.10 log2, F.9.3.8 log10: -inf at either zero,
    # +0 at one, NaN below zero.
    ("Float::natural_logarithm", 53, 8, [PLUS_ZERO], [MINUS_INFINITY]),
    ("Float::natural_logarithm", 53, 8, [MINUS_ZERO], [MINUS_INFINITY]),
    ("Float::natural_logarithm", 53, 8, [1], [PLUS_ZERO]),
    ("Float::natural_logarithm", 53, 8, [-1], [NAN]),
    ("Float::natural_logarithm", 53, 8, [MINUS_INFINITY], [NAN]),
    ("Float::natural_logarithm", 53, 8, [PLUS_INFINITY], [PLUS_INFINITY]),
    ("Float::natural_logarithm", 53, 8, [NAN], [NAN]),
    ("Float::binary_logarithm", 53, 8, [PLUS_ZERO], [MINUS_INFINITY]),
    ("Float::binary_logarithm", 53, 8, [MINUS_ZERO], [MINUS_INFINITY]),
    ("Float::binary_logarithm", 53, 8, [1], [PLUS_ZERO]),
    ("Float::binary_logarithm", 53, 8, [-1], [NAN]),
    ("Float::binary_logarithm", 53, 8, [PLUS_INFINITY], [PLUS_INFINITY]),
    ("Float::binary_logarithm", 1, 1, [8], [4]),
    ("Float::binary_logarithm", 1, 1, [Fraction(1, 8)], [-4]),
    ("Float::decimal_logarithm", 53, 8, [PLUS_ZERO], [MINUS_INFINITY]),
    ("Float::decimal_logarithm", 53, 8, [MINUS_ZERO], [MINUS_INFINITY]),
    ("Float::decimal_logarithm", 53, 8, [1], [PLUS_ZERO]),
    ("Float::decimal_logarithm", 53, 8, [-1], [NAN]),
    ("Float::decimal_logarithm", 53, 8, [PLUS_INFINITY], [PLUS_INFINITY]),
    ("Float::decimal_logarithm", 1, 10, [1000], [4]),
    ("Float::decimal_logarithm", 2, 10, [1000], [3]),
    # ISO C99 F.9.3.9 log1p: the zero itself, -inf at -1, NaN below it.
    ("Float::logarithm_of_one_plus", 53, 8, [PLUS_ZERO], [PLUS_ZERO]),
    ("Float::logarithm_of_one_plus", 53, 8, [MINUS_ZERO], [MINUS_ZERO]),
    ("Float::logarithm_of_one_plus", 53, 8, [-1], [MINUS_INFINITY]),
    ("Float::logarithm_of_one_plus", 53, 8, [-2], [NAN]),
    ("Float::logarithm_of_one_plus", 53, 8, [MINUS_INFINITY], [NAN]),
    ("Float::logarithm_of_one_plus", 53, 8, [PLUS_INFINITY], [PLUS_INFINITY]),
    ("Float::logarithm_of_one_plus", 53, 8, [NAN], [NAN]),
    # ISO C99 F.9.5.4 tgamma: the sign of zero's infinity, NaN at a negative
    # integer and at -inf.
    ("Float::gamma", 53, 8, [PLUS_ZERO], [PLUS_INFINITY]),
    ("Float::gamma", 53, 8, [MINUS_ZERO], [MINUS_INFINITY]),
    ("Float::gamma", 53, 8, [-1], [NAN]),
    ("Float::gamma", 53, 8, [MINUS_INFINITY], [NAN]),
    ("Float::gamma", 53, 8, [PLUS_INFINITY], [PLUS_INFINITY]),
    ("Float::gamma", 53, 8, [NAN], [NAN]),
    ("Float::gamma", 1, 3, [4], [8]),
    ("Float::gamma", 2, 3, [5], [24]),
    # ISO C99 F.9.5.3 lgamma: +0 at one and two, +inf at a pole and an
    # infinity of either sign.
    ("Float::logarithm_of_absolute_gamma", 53, 8, [1], [PLUS_ZERO]),
    ("Float::logarithm_of_absolute_gamma", 53, 8, [2], [PLUS_ZERO]),
    ("Float::logarithm_of_absolute_gamma", 53, 8, [PLUS_ZERO], [PLUS_INFINITY]),
    ("Float::logarithm_of_absolute_gamma", 53, 8, [MINUS_ZERO], [PLUS_INFINITY]),
    ("Float::logarithm_of_absolute_gamma", 53, 8, [-3], [PLUS_INFINITY]),
    ("Float::logarithm_of_absolute_gamma", 53, 8, [MINUS_INFINITY], [PLUS_INFINITY]),
    ("Float::logarithm_of_absolute_gamma", 53, 8, [PLUS_INFINITY], [PLUS_INFINITY]),
    ("Float::logarithm_of_absolute_gamma", 53, 8, [NAN], [NAN]),
    # ISO C99 F.9.6.2 floor, F.9.6.1 ceil, F.9.6.6 round, F.9.6.8 trunc, and
    # IEEE 754-2019 5.9: a zero, an infinity and NaN are their own integer,
    # and an integer result of zero has the operand's sign.
    ("Float::floor", 53, 8, [MINUS_ZERO], [MINUS_ZERO]),
    ("Float::floor", 53, 8, [MINUS_INFINITY], [MINUS_INFINITY]),
    ("Float::floor", 53, 8, [NAN], [NAN]),
    ("Float::floor", 53, 8, [H], [PLUS_ZERO]),
    ("Float::floor", 53, 8, [-H], [-1]),
    ("Float::floor", 1, 3, [Fraction(7, 2)], [4]),
    ("Float::ceiling", 53, 8, [MINUS_ZERO], [MINUS_ZERO]),
    ("Float::ceiling", 53, 8, [PLUS_INFINITY], [PLUS_INFINITY]),
    ("Float::ceiling", 53, 8, [-H], [MINUS_ZERO]),
    ("Float::ceiling", 53, 8, [H], [1]),
    ("Float::ceiling", 1, 3, [Fraction(5, 2)], [4]),
    ("Float::nearest_integer", 53, 8, [MINUS_ZERO], [MINUS_ZERO]),
    ("Float::nearest_integer", 53, 8, [MINUS_INFINITY], [MINUS_INFINITY]),
    ("Float::nearest_integer", 53, 8, [H], [1]),
    ("Float::nearest_integer", 53, 8, [-H], [-1]),
    ("Float::nearest_integer", 53, 8, [Fraction(-1, 4)], [MINUS_ZERO]),
    ("Float::nearest_integer", 53, 8, [Fraction(5, 2)], [3]),
    # MPFR's manual of mpfr_rint_round: 6.5 at two bits is 7, rounded to 8.
    ("Float::nearest_integer", 2, 4, [Fraction(13, 2)], [8]),
    ("Float::truncation", 53, 8, [MINUS_ZERO], [MINUS_ZERO]),
    ("Float::truncation", 53, 8, [PLUS_INFINITY], [PLUS_INFINITY]),
    ("Float::truncation", 53, 8, [-H], [MINUS_ZERO]),
    ("Float::truncation", 53, 8, [Fraction(-3, 2)], [-1]),
    ("Float::truncation", 1, 3, [Fraction(-7, 2)], [-4]),
    # MPFR's manual of mpfr_frac, ISO C99 F.9.3.12 modf: the fractional part
    # has the operand's sign; of an integer and an infinity it is zero.
    ("Float::fractional_part", 53, 8, [MINUS_ZERO], [MINUS_ZERO]),
    ("Float::fractional_part", 53, 8, [PLUS_INFINITY], [PLUS_ZERO]),
    ("Float::fractional_part", 53, 8, [MINUS_INFINITY], [MINUS_ZERO]),
    ("Float::fractional_part", 53, 8, [-3], [MINUS_ZERO]),
    ("Float::fractional_part", 53, 8, [Fraction(-5, 2)], [-H]),
    ("Float::fractional_part", 53, 8, [NAN], [NAN]),
    ("Float::fractional_part", 1, 3, [Fraction(7, 4)], [1]),
    # IEEE 754-2019 6.3: an exact zero sum of two operands of opposite sign is
    # +0, of two zeros of one sign that zero; 7.2: inf - inf is NaN.
    ("Float::sum", 53, 8, [PLUS_ZERO, MINUS_ZERO], [PLUS_ZERO]),
    ("Float::sum", 53, 8, [MINUS_ZERO, MINUS_ZERO], [MINUS_ZERO]),
    ("Float::sum", 53, 8, [PLUS_ZERO, PLUS_ZERO], [PLUS_ZERO]),
    ("Float::sum", 53, 8, [1, -1], [PLUS_ZERO]),
    ("Float::sum", 53, 8, [PLUS_INFINITY, MINUS_INFINITY], [NAN]),
    ("Float::sum", 53, 8, [MINUS_INFINITY, 1], [MINUS_INFINITY]),
    ("Float::sum", 53, 8, [NAN, 1], [NAN]),
    ("Float::sum", 1, 2, [1, 2], [4]),
    ("Float::difference", 53, 8, [PLUS_ZERO, PLUS_ZERO], [PLUS_ZERO]),
    ("Float::difference", 53, 8, [MINUS_ZERO, PLUS_ZERO], [MINUS_ZERO]),
    ("Float::difference", 53, 8, [PLUS_ZERO, MINUS_ZERO], [PLUS_ZERO]),
    ("Float::difference", 53, 8, [MINUS_ZERO, MINUS_ZERO], [PLUS_ZERO]),
    ("Float::difference", 53, 8, [1, 1], [PLUS_ZERO]),
    ("Float::difference", 53, 8, [PLUS_INFINITY, PLUS_INFINITY], [NAN]),
    ("Float::difference", 53, 8, [MINUS_INFINITY, PLUS_INFINITY], [MINUS_INFINITY]),
    ("Float::difference", 1, 3, [4, 1], [4]),
    # IEEE 754-2019 6.3: a product's or a quotient's sign is the exclusive or
    # of its operands'; 7.2: 0 * inf, 0 / 0 and inf / inf are NaN; 7.3: a
    # finite number other than zero divided by zero is an infinity.
    ("Float::product", 53, 8, [MINUS_ZERO, 3], [MINUS_ZERO]),
    ("Float::product", 53, 8, [MINUS_ZERO, MINUS_ZERO], [PLUS_ZERO]),
    ("Float::product", 53, 8, [-2, PLUS_ZERO], [MINUS_ZERO]),
    ("Float::product", 53, 8, [PLUS_ZERO, PLUS_INFINITY], [NAN]),
    ("Float::product", 53, 8, [MINUS_INFINITY, -2], [PLUS_INFINITY]),
    ("Float::product", 1, 2, [Fraction(3, 2), 2], [4]),
    ("Float::quotient", 53, 8, [1, MINUS_ZERO], [MINUS_INFINITY]),
    ("Float::quotient", 53, 8, [1, PLUS_ZERO], [PLUS_INFINITY]),
    ("Float::quotient", 53, 8, [-1, PLUS_ZERO], [MINUS_INFINITY]),
    ("Float::quotient", 53, 8, [PLUS_ZERO, PLUS_ZERO], [NAN]),
    ("Float::quotient", 53, 8, [PLUS_INFINITY, MINUS_INFINITY], [NAN]),
    ("Float::quotient", 53, 8, [-1, PLUS_INFINITY], [MINUS_ZERO]),
    ("Float::quotient", 53, 8, [MINUS_ZERO, 3], [MINUS_ZERO]),
    ("Float::quotient", 53, 8, [PLUS_ZERO, -3], [MINUS_ZERO]),
    ("Float::quotient", 53, 8, [PLUS_INFINITY, MINUS_ZERO], [MINUS_INFINITY]),
    ("Float::quotient", 1, 3, [6, 2], [4]),
    ("Float::reciprocal", 53, 8, [MINUS_ZERO], [MINUS_INFINITY]),
    ("Float::reciprocal", 53, 8, [PLUS_ZERO], [PLUS_INFINITY]),
    ("Float::reciprocal", 53, 8, [MINUS_INFINITY], [MINUS_ZERO]),
    ("Float::reciprocal", 53, 8, [PLUS_INFINITY], [PLUS_ZERO]),
    ("Float::reciprocal", 53, 8, [NAN], [NAN]),
    # ISO C99 F.9.4.4 pow, which MPFR's manual of mpfr_pow restates for
    # every power function of it.
    ("Float::power", 53, 8, [NAN, PLUS_ZERO], [1]),
    ("Float::power", 53, 8, [NAN, MINUS_ZERO], [1]),
    ("Float::power", 53, 8, [PLUS_INFINITY, MINUS_ZERO], [1]),
    ("Float::power", 53, 8, [1, NAN], [1]),
    ("Float::power", 53, 8, [1, PLUS_INFINITY], [1]),
    ("Float::power", 53, 8, [PLUS_ZERO, -3], [PLUS_INFINITY]),
    ("Float::power", 53, 8, [MINUS_ZERO, -3], [MINUS_INFINITY]),
    ("Float::power", 53, 8, [MINUS_ZERO, -2], [PLUS_INFINITY]),
    ("Float::power", 53, 8, [MINUS_ZERO, -H], [PLUS_INFINITY]),
    ("Float::power", 53, 8, [MINUS_ZERO, MINUS_INFINITY], [PLUS_INFINITY]),
    ("Float::power", 53, 8, [MINUS_ZERO, 3], [MINUS_ZERO]),
    ("Float::power", 53, 8, [PLUS_ZERO, 3], [PLUS_ZERO]),
    ("Float::power", 53, 8, [MINUS_ZERO, 2], [PLUS_ZERO]),
    ("Float::power", 53, 8, [MINUS_ZERO, H], [PLUS_ZERO]),
    ("Float::power", 53, 8, [-1, PLUS_INFINITY], [1]),
    ("Float::power", 53, 8, [-1, MINUS_INFINITY], [1]),
    ("Float::power", 53, 8, [-2, H], [NAN]),
    ("Float::power", 53, 8, [H, MINUS_INFINITY], [PLUS_INFINITY]),
    ("Float::power", 53, 8, [-2, MINUS_INFINITY], [PLUS_ZERO]),
    ("Float::power", 53, 8, [-H, PLUS_INFINITY], [PLUS_ZERO]),
    ("Float::power", 53, 8, [2, PLUS_INFINITY], [PLUS_INFINITY]),
    ("Float::power", 53, 8, [MINUS_INFINITY, -3], [MINUS_ZERO]),
    ("Float::power", 53, 8, [MINUS_INFINITY, -2], [PLUS_ZERO]),
    ("Float::power", 53, 8, [MINUS_INFINITY, 3], [MINUS_INFINITY]),
    ("Float::power", 53, 8, [MINUS_INFINITY, 2], [PLUS_INFINITY]),
    ("Float::power", 53, 8, [MINUS_INFINITY, H], [PLUS_INFINITY]),
    ("Float::power", 53, 8, [PLUS_INFINITY, -1], [PLUS_ZERO]),
    ("Float::power", 53, 8, [PLUS_INFINITY, 1], [PLUS_INFINITY]),
    ("Float::power", 53, 8, [NAN, 1], [NAN]),
    ("Float::power", 1, 4, [9, H], [4]),
    ("Float::power", 53, 8, [-2, 3], [-8]),
    ("Float::power_by_integer", 53, 8, [NAN, 0], [1]),
    ("Float::power_by_integer", 53, 8, [PLUS_ZERO, -3], [PLUS_INFINITY]),
    ("Float::power_by_integer", 53, 8, [MINUS_ZERO, -3], [MINUS_INFINITY]),
    ("Float::power_by_integer", 53, 8, [MINUS_ZERO, -2], [PLUS_INFINITY]),
    ("Float::power_by_integer", 53, 8, [MINUS_ZERO, 3], [MINUS_ZERO]),
    ("Float::power_by_integer", 53, 8, [MINUS_ZERO, 2], [PLUS_ZERO]),
    ("Float::power_by_integer", 53, 8, [MINUS_INFINITY, -3], [MINUS_ZERO]),
    ("Float::power_by_integer", 53, 8, [MINUS_INFINITY, 3], [MINUS_INFINITY]),
    ("Float::power_by_integer", 53, 8, [MINUS_INFINITY, 2], [PLUS_INFINITY]),
    ("Float::power_by_integer", 53, 8, [PLUS_INFINITY, -1], [PLUS_ZERO]),
    ("Float::power_by_integer", 53, 8, [NAN, 1], [NAN]),
    # The exponent range's ends again: the nearest of a power beyond it.
    ("Float::power_by_integer", 53, 8, [H, I64_MAX], [PLUS_ZERO]),
    ("Float::power_by_integer", 53, 8, [-2, I64_MAX], [MINUS_INFINITY]),
    ("Float::power_by_integer", 53, 8, [-2, I64_MAX - 1], [PLUS_INFINITY]),
    ("Float::power_by_integer", 53, 8, [2, I64_MAX], [PLUS_INFINITY]),
    ("Float::power_by_integer", 53, 8, [2, I64_MIN], [PLUS_ZERO]),
    ("Float::power_by_integer", 53, 8, [-2, I64_MIN], [PLUS_ZERO]),
    ("Float::power_by_integer", 53, 8, [-H, I64_MIN], [PLUS_INFINITY]),
    ("Float::power_by_integer", 53, 8, [-H, I64_MIN + 1], [MINUS_INFINITY]),
    ("Float::power_by_integer", 53, 8, [1, I64_MIN], [1]),
    ("Float::power_by_integer", 1, 2, [3, 1], [4]),
    ("Float::power_by_integer", 1, 2, [-3, 3], [-32]),
    # IEEE 754-2019 5.5.1: negation and the conjugate change a sign bit, of a
    # zero too, part by part.
    ("Complex::negation", 53, 8, [(PLUS_ZERO, MINUS_ZERO)], [MINUS_ZERO, PLUS_ZERO]),
    ("Complex::negation", 1, 2, [(3, -3)], [-4, 4]),
    ("Complex::conjugate", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [PLUS_ZERO, MINUS_ZERO]),
    ("Complex::conjugate", 53, 8, [(NAN, PLUS_INFINITY)], [NAN, MINUS_INFINITY]),
    ("Complex::conjugate", 1, 2, [(3, 3)], [4, -4]),
    # ISO C99 G.6.3.1 cexp, and G.6's cexp(conj(z)) = conj(cexp(z)).
    ("Complex::exponential", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [1, PLUS_ZERO]),
    ("Complex::exponential", 53, 8, [(MINUS_ZERO, PLUS_ZERO)], [1, PLUS_ZERO]),
    ("Complex::exponential", 53, 8, [(PLUS_ZERO, MINUS_ZERO)], [1, MINUS_ZERO]),
    ("Complex::exponential", 53, 8, [(MINUS_INFINITY, PLUS_ZERO)], [PLUS_ZERO, PLUS_ZERO]),
    ("Complex::exponential", 53, 8, [(PLUS_INFINITY, PLUS_ZERO)], [PLUS_INFINITY, PLUS_ZERO]),
    # ISO C99 G.6.3.2 clog: the argument of a zero by its parts' signs.
    ("Complex::natural_logarithm", 53, 8, [(MINUS_ZERO, PLUS_ZERO)], [MINUS_INFINITY, PI_53]),
    ("Complex::natural_logarithm", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [MINUS_INFINITY, PLUS_ZERO]),
    ("Complex::natural_logarithm", 53, 8, [(PLUS_ZERO, MINUS_ZERO)],
     [MINUS_INFINITY, MINUS_ZERO]),
    ("Complex::natural_logarithm", 53, 8, [(MINUS_INFINITY, 1)], [PLUS_INFINITY, PI_53]),
    ("Complex::natural_logarithm", 53, 8, [(PLUS_INFINITY, 1)], [PLUS_INFINITY, PLUS_ZERO]),
    ("Complex::natural_logarithm", 53, 8, [(1, PLUS_INFINITY)], [PLUS_INFINITY, PI_53 / 2]),
    ("Complex::natural_logarithm", 53, 8, [(PLUS_INFINITY, PLUS_INFINITY)],
     [PLUS_INFINITY, PI_53 / 4]),
    ("Complex::natural_logarithm", 53, 8, [(NAN, PLUS_INFINITY)], [PLUS_INFINITY, NAN]),
    ("Complex::natural_logarithm", 53, 8, [(NAN, NAN)], [NAN, NAN]),
    # ISO C99 G.6.2.5 csinh, G.6.2.4 ccosh, G.6.2.6 ctanh, and through G.6's
    # csin(z) = -i csinh(iz), ccos(z) = ccosh(iz), ctan(z) = -i ctanh(iz).
    ("Complex::hyperbolic_sine", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [PLUS_ZERO, PLUS_ZERO]),
    ("Complex::hyperbolic_cosine", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [1, PLUS_ZERO]),
    ("Complex::hyperbolic_tangent", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [PLUS_ZERO, PLUS_ZERO]),
    ("Complex::hyperbolic_tangent", 53, 8, [(PLUS_INFINITY, 1)], [1, PLUS_ZERO]),
    ("Complex::sine", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [PLUS_ZERO, PLUS_ZERO]),
    ("Complex::cosine", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [1, MINUS_ZERO]),
    ("Complex::tangent", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [PLUS_ZERO, PLUS_ZERO]),
    # ISO C99 G.6.2.2 casinh, G.6.2.1 cacosh, G.6.2.3 catanh, G.6.1.1 cacos,
    # and casin(z) = -i casinh(iz), catan(z) = -i catanh(iz).
    ("Complex::inverse_hyperbolic_sine", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [PLUS_ZERO, PLUS_ZERO]),
    ("Complex::inverse_hyperbolic_cosine", 53, 8, [(PLUS_ZERO, PLUS_ZERO)],
     [PLUS_ZERO, PI_53 / 2]),
    ("Complex::inverse_hyperbolic_cosine", 53, 8, [(MINUS_ZERO, PLUS_ZERO)],
     [PLUS_ZERO, PI_53 / 2]),
    ("Complex::inverse_hyperbolic_tangent", 53, 8, [(PLUS_ZERO, PLUS_ZERO)],
     [PLUS_ZERO, PLUS_ZERO]),
    ("Complex::inverse_hyperbolic_tangent", 53, 8, [(1, PLUS_ZERO)], [PLUS_INFINITY, PLUS_ZERO]),
    ("Complex::inverse_cosine", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [PI_53 / 2, MINUS_ZERO]),
    ("Complex::inverse_cosine", 53, 8, [(MINUS_ZERO, PLUS_ZERO)], [PI_53 / 2, MINUS_ZERO]),
    ("Complex::inverse_sine", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [PLUS_ZERO, PLUS_ZERO]),
    ("Complex::inverse_tangent", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [PLUS_ZERO, PLUS_ZERO]),
    # catanh(+inf + iy) = +0 + i pi/2 for a finite positive y, and so
    # catan(x + i inf) = pi/2 + 0i for a finite positive x.
    ("Complex::inverse_hyperbolic_tangent", 53, 8, [(PLUS_INFINITY, 1)], [PLUS_ZERO, PI_53 / 2]),
    ("Complex::inverse_tangent", 53, 8, [(1, PLUS_INFINITY)], [PI_53 / 2, PLUS_ZERO]),
    # ISO C99 G.6 cabs and carg are hypot and atan2 of the parts: F.9.4.3
    # hypot(inf, NaN) is +inf; F.9.1.4 atan2(+-0, -0) is +-pi, atan2(+-0, +0)
    # +-0, atan2(+-0, x) for x below zero +-pi, atan2(+inf, +inf) pi/4.
    ("Complex::absolute", 53, 8, [(PLUS_INFINITY, NAN)], [PLUS_INFINITY]),
    ("Complex::absolute", 53, 8, [(NAN, MINUS_INFINITY)], [PLUS_INFINITY]),
    ("Complex::absolute", 53, 8, [(MINUS_ZERO, MINUS_ZERO)], [PLUS_ZERO]),
    ("Complex::absolute", 2, 3, [(3, 4)], [4]),
    ("Complex::absolute", 1, 3, [(3, 4)], [4]),
    ("Complex::argument", 53, 8, [(MINUS_ZERO, PLUS_ZERO)], [PI_53]),
    ("Complex::argument", 53, 8, [(MINUS_ZERO, MINUS_ZERO)], [-PI_53]),
    ("Complex::argument", 53, 8, [(PLUS_ZERO, MINUS_ZERO)], [MINUS_ZERO]),
    ("Complex::argument", 53, 8, [(PLUS_ZERO, PLUS_ZERO)], [PLUS_ZERO]),
    ("Complex::argument", 53, 8, [(-1, PLUS_ZERO)], [PI_53]),
    ("Complex::argument", 53, 8, [(-1, MINUS_ZERO)], [-PI_53]),
    ("Complex::argument", 53, 8, [(PLUS_INFINITY, PLUS_INFINITY)], [PI_53 / 4]),
    # IEEE 754-2019 6.3 and 7.3, part by part, as MPC's functions of an
    # integer and a real operand compute each part on its own.
    ("Complex::sum", 53, 8, [(PLUS_ZERO, MINUS_ZERO), (MINUS_ZERO, MINUS_ZERO)],
     [PLUS_ZERO, MINUS_ZERO]),
    ("Complex::sum", 1, 2, [(1, 1), (2, 2)], [4, 4]),
    ("Complex::product_by_integer", 53, 8, [(PLUS_ZERO, 1), -1], [MINUS_ZERO, -1]),
    ("Complex::product_by_integer", 1, 2, [(Fraction(3, 2), Fraction(3, 2)), 2], [4, 4]),
    ("Complex::product_by_real", 53, 8, [(PLUS_ZERO, -1), -2], [MINUS_ZERO, 2]),
    ("Complex::quotient_by_natural", 53, 8, [(1, -1), 0], [PLUS_INFINITY, MINUS_INFINITY]),
    ("Complex::quotient_by_natural", 53, 8, [(PLUS_ZERO, 2), 0], [NAN, PLUS_INFINITY]),
    ("Complex::quotient_by_natural", 1, 3, [(6, -6), 2], [4, -4]),
    # ln|z| at the exponent range's bottom (MPFR's manual, 4.5; the crate's
    # src/logarithm.rs): ln|1 + s i| = ln(1 + s^2) / 2, just below s^2 / 2
    # for a tiny s, by less than s^4 / 4, and the argument atan(s) just
    # below s. With s = 2^-2^29 the value is just below 2^-(2^30 + 1), half
    # the least float, and rounds to zero; with s = 5/4 2^-2^29 it is
    # 25/32 2^-2^30, above that half, and rounds to the least float; with
    # s = 2^(1 - 2^29) it is just below 2^-(2^30 - 1) = 2^EMIN, a float,
    # and rounds to it. At x = -1, y = -s the argument is -(pi - atan(s)),
    # which rounds to -pi; at x = s, y = 1 it is pi/2 - atan(s), which
    # rounds to pi/2.
    ("Complex::natural_logarithm", 53, 8, [(1, Dyadic(1, -(2**29)))],
     [PLUS_ZERO, Dyadic(1, -(2**29))]),
    ("Complex::natural_logarithm", 53, 8, [(1, Dyadic(5, -(2**29) - 2))],
     [LEAST, Dyadic(5, -(2**29) - 2)]),
    ("Complex::natural_logarithm", 53, 8, [(1, Dyadic(1, 1 - 2**29))],
     [Dyadic(1, EMIN), Dyadic(1, 1 - 2**29)]),
    ("Complex::natural_logarithm", 53, 8, [(-1, Dyadic(-1, -(2**29)))],
     [PLUS_ZERO, -PI_53]),
    ("Complex::natural_logarithm", 53, 8, [(Dyadic(1, -(2**29)), 1)],
     [PLUS_ZERO, PI_53 / 2]),
] + CORNERS + EDGE_POWERS + LARGE_POWERS


def special_rows():
    rows = []
    for name, precision, operand_precision, arguments, expected in SPECIAL_ROWS:
        function = BY_NAME[name]
        for part in expected:
            assert representable(part, precision), (name, part, precision)
        expected = [part if part in SPECIALS else dyadic(part) for part in expected]
        values = []
        for kind, value in zip(function.kinds, arguments):
            if kind == COMPLEX:
                value = tuple(
                    part if part in SPECIALS or isinstance(part, Dyadic) else Fraction(part)
                    for part in value
                )
                assert all(representable(part, operand_precision) for part in value)
            elif kind == REAL:
                value = value if value in SPECIALS or isinstance(value, Dyadic) else Fraction(value)
                assert representable(value, operand_precision), (name, value)
            values.append(value)
        rows.append(columns_of(function, precision, operand_precision, values, expected))
    return rows


def hyperbola_point(k, real_sign, imaginary_sign):
    """The point of the unit hyperbola x^2 - y^2 = 1 with |x| + |y| = 2^k,
    of the signs given: |x| = 2^(k-1) + 2^(-k-1), |y| = 2^(k-1) - 2^(-k-1)."""
    half, gap = Fraction(2) ** (k - 1), Fraction(2) ** (-k - 1)
    return (real_sign * (half + gap), imaginary_sign * (half - gap))


def digits_with_point(digits, radix):
    """The integer of digits of `radix` with a point, the point left out, and
    how many digits follow the point: "1.8", 16 is 24 and 1."""
    whole, _, fraction = digits.partition(".")
    return int(whole + fraction or "0", radix), len(fraction)


def hexadecimal_fraction(digits, exponent):
    """The value of hexadecimal digits with a point, times 2^exponent, as C's
    %a writes a float: "1.8", 4 is 24."""
    integer, places = digits_with_point(digits, 16)
    return Fraction(integer, 16 ** places) * Fraction(2) ** exponent


# The inputs found to run away, each named, and the points of their class:
# the unit hyperbola x^2 - y^2 = 1, where MPC's inverse sine -- and through
# it the inverse cosine and both inverse hyperbolic functions -- raises its
# working precision without end (the crate's src/hyperbola.rs). Each: the
# function, the precision, the operands' precision, the operands. The values
# are mpmath's by Ziv's rule, as the random rows'.
FOUND = [
    # The property test's case of 2026-12-27 (mprunaway): asinh(3/4 - 5/4 i),
    # whose i z is 5/4 + 3/4 i, at 228 + 20 bits; 4 GiB in four seconds.
    ("Complex::inverse_hyperbolic_sine", 248, 3, [(Fraction(3, 4), Fraction(-5, 4))]),
    # The sweep's first of each function, at 2 bits.
    ("Complex::inverse_sine", 2, 7, [hyperbola_point(1, -1, -1)]),
    ("Complex::inverse_cosine", 2, 7, [hyperbola_point(1, -1, -1)]),
    ("Complex::inverse_hyperbolic_cosine", 2, 7, [hyperbola_point(1, -1, -1)]),
    ("Complex::inverse_hyperbolic_sine", 2, 7, [(Fraction(-3, 4), Fraction(-5, 4))]),
]
for k, precision in ((1, 53), (2, 113), (10, 200), (40, 64)):
    for real_sign in (1, -1):
        for imaginary_sign in (1, -1):
            point = hyperbola_point(k, real_sign, imaginary_sign)
            for name in ("Complex::inverse_sine", "Complex::inverse_cosine",
                         "Complex::inverse_hyperbolic_cosine"):
                FOUND.append((name, precision, 2 * k + 1, [point]))
            # asinh(w) = -i asin(iw): iw on the hyperbola, w = y - x i.
            FOUND.append(("Complex::inverse_hyperbolic_sine", precision, 2 * k + 1,
                          [(point[1], -point[0])]))
# Beside the hyperbola, one unit of 2^-10 off it in either part: MPC's loop,
# which ends there.
FOUND.append(("Complex::inverse_sine", 53, 12, [(Fraction(5, 4) + Fraction(1, 1024), Fraction(3, 4))]))
FOUND.append(("Complex::inverse_cosine", 53, 12, [(Fraction(-5, 4), Fraction(3, 4) - Fraction(1, 1024))]))
# MPC's logarithm, found by the same hunt to misround its real part
# (mprunaway, 2026-12-27; MPC 1.3.1 and 1.4.1): ln|z| of 1/32 + 2035/2048 i
# at 2 bits is -0x1.8p-8, MPC says -0x2p-8 -- its second way rounds the
# larger part to its working precision, here 2035/2048 to 127/128 at 7 bits,
# and counts the step exact. The crate takes ln|z| its own way (roadmap
# M12.113, src/logarithm.rs).
FOUND.append(("Complex::natural_logarithm", 2, 11, [(Fraction(1, 32), Fraction(2035, 2048))]))
# The inputs a hunt found to be misrounded, each named, and the mirror of
# each through the function's symmetry: the inverse tangent's angle beyond
# the unit strip (the crate's src/inverse_tangent.rs).
FOUND.extend([
    # The property test's case of 2026-12-27 (foldtrainf's affected run,
    # roundingatanh): atanh(49663/256 + 37541/2048 i) at 7 bits, whose
    # imaginary part 1.5703135... lies a millionth above the midpoint
    # 1.5703125 and is 0x1.94p+0, where MPC 1.3.1's -i atan(iz) gives
    # 0x1.9p+0 (src/atan.c's bound misses the rounding of an atan2 near pi).
    ("Complex::inverse_hyperbolic_tangent", 7, 17,
     [(Fraction(49663, 256), Fraction(37541, 2048))]),
    # atanh(-z) = -atanh(z): the other atan2, of 1 + y below zero.
    ("Complex::inverse_hyperbolic_tangent", 7, 17,
     [(Fraction(-49663, 256), Fraction(-37541, 2048))]),
    # The same angle as the real part of atan(iz), iz = -y + x i.
    ("Complex::inverse_tangent", 7, 17,
     [(Fraction(-37541, 2048), Fraction(49663, 256))]),
    # A hunt of MPC alone over the property's operands, 20 million cases on
    # 2026-12-27 (roundingatanh; its seed and case after each): no other
    # function but the logarithm misrounded, and these three, each where
    # |Re z| > 1 for atanh and |Im z| > 1 for atan.
    ("Complex::inverse_hyperbolic_tangent", 4, 25,  # seed 1, case 361146
     [(hexadecimal_fraction("1.1663bd", 4), -hexadecimal_fraction("2.9d705c", 0))]),
    ("Complex::inverse_hyperbolic_tangent", 18, 278,  # seed 11, case 229649
     [(hexadecimal_fraction("9.1cc555ba40115002c6e623c0d30c529d3ea7a886ae99c607fbd5a6ca5ec36"
                            "d841422", 0),
       hexadecimal_fraction("1.1750066ed4353c48c84090aeda08b5c28f3d83948b9bf6c7137f87bb595d9"
                            "41dd4b9e", 0))]),
    ("Complex::inverse_tangent", 108, 249,  # seed 47, case 329946
     [(-hexadecimal_fraction("e.8a63f7d48334c44cc83d135b9bcd5f7b7dd500ab3e16c70dfc7367fc493d6"
                             "8", -4),
       -hexadecimal_fraction("a.9f497e7b369c2b7415b6342465f67a99392efc72c5c438e5415217ee0a73"
                             "4", 0))]),
])
# Three of the 5,659 MPC 1.3.1 misrounds in a sweep of two million operands
# near the unit circle and of more bits than the result (mplogarithm,
# 2026-12-29), at 3, 5 and 20 bits: the first of the wrong sign, MPC
# 0x3p-12 where -0xap-32 is the value's rounding; the other two by a unit
# of the last place -- the second defect of its second way, which counts
# the error of ln(1 + (y/x)^2) / 2 in units of its own last place where
# the sum's are smaller. They stand for mprunaway's shrunk cases at 5 and 20
# bits, whose operands its report did not keep: the same class, found again.
FOUND.append(("Complex::natural_logarithm", 3, 26,
              [(Fraction(-38989555, 2**29), Fraction(66931657, 2**26))]))
FOUND.append(("Complex::natural_logarithm", 5, 11,
              [(Fraction(961, 2048), Fraction(1809, 2048))]))
FOUND.append(("Complex::natural_logarithm", 20, 38,
              [(Fraction(100318458875, 2**40), Fraction(136865697539, 2**37))]))
# ln|z| far from one at the exponent range's ends, where the norm x^2 + y^2
# lies beyond the default range, and an operand whose parts lie far apart.
FOUND.append(("Complex::natural_logarithm", 53, 8,
              [(Dyadic(-3, 2**30 - 4), Dyadic(1, 2**30 - 3))]))
FOUND.append(("Complex::natural_logarithm", 53, 8,
              [(Dyadic(1, EMIN - 1), Dyadic(-5, EMIN - 3))]))
FOUND.append(("Complex::natural_logarithm", 64, 8,
              [(Dyadic(3, 2**20), Dyadic(-1, -(2**20)))]))


# ---------------------------------------------------------------------------
# The inputs of MPC's own tests.
# ---------------------------------------------------------------------------

MPC_INPUTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mpc-inputs.tsv")
"""The inputs of GNU MPC 1.3.1's `tests/*.dat` (LGPL-3.0-or-later), each a
row of the crate's function of the same meaning, its expected values left
out: written by `python3 -I make-fixtures.py --mpc-inputs <tests> <path>`
from the release archive's `tests` directory (mpc-1.3.1.tar.gz, SHA-256
ab642492f5cf882b74aa0cb730cd410a81edcdbec895183ce930e706c1c759b8)."""

MPC_FUNCTIONS = {
    "log": "Complex::natural_logarithm", "exp": "Complex::exponential",
    "sin": "Complex::sine", "cos": "Complex::cosine", "tan": "Complex::tangent",
    "asin": "Complex::inverse_sine", "acos": "Complex::inverse_cosine",
    "atan": "Complex::inverse_tangent", "sinh": "Complex::hyperbolic_sine",
    "cosh": "Complex::hyperbolic_cosine", "tanh": "Complex::hyperbolic_tangent",
    "asinh": "Complex::inverse_hyperbolic_sine",
    "acosh": "Complex::inverse_hyperbolic_cosine",
    "atanh": "Complex::inverse_hyperbolic_tangent",
    "neg": "Complex::negation", "conj": "Complex::conjugate",
    "add": "Complex::sum", "sub": "Complex::difference", "mul": "Complex::product",
    "div": "Complex::quotient", "pow": "Complex::power",
    "abs": "Complex::absolute", "arg": "Complex::argument",
    "pow_si": "Complex::power_by_integer", "pow_ui": "Complex::power_by_integer",
    "pow_z": "Complex::power_by_integer", "pow_fr": "Complex::power_by_real",
    "mul_fr": "Complex::product_by_real",
}
"""Each MPC function whose test file is read, and the crate's function of
the same meaning; the files of the others -- functions the crate has not
(sqrt, sqr, norm, proj, log10, fma, agm, rootofunity, cmp_abs, the reading
of text, and the forms with a real first or second operand but mul_fr's
and pow_fr's) -- are left alone."""


def extract_mpc_inputs(directory, path):
    """The inputs of the test files in `directory`, a line each: the file and
    line, the crate's function, the result's precision of each part, and the
    operands' tokens as the file writes them -- a float as its precision and
    its text, an integer as its text. A line's expected values (the inexact
    flags and the results) and its rounding modes are left out, and only
    lines rounding every part to the nearest are taken."""
    lines = []
    for name in sorted(MPC_FUNCTIONS):
        function = BY_NAME[MPC_FUNCTIONS[name]]
        complex_result = function.parts == 2
        flags, results = (2, 4) if complex_result else (1, 2)
        with open(os.path.join(directory, f"{name}.dat"), encoding="ascii") as source:
            for number, line in enumerate(source, 1):
                tokens = line.split("#")[0].split()
                if not tokens:
                    continue
                result = tokens[flags:flags + results]
                operands = tokens[flags + results:len(tokens) - (2 if complex_result else 1)]
                modes = tokens[len(tokens) - (2 if complex_result else 1):]
                if any(mode != "N" for mode in modes):
                    continue
                precisions = result[0::2] if complex_result else [result[0], "-"]
                lines.append("\t".join([f"{name}.dat:{number}", function.name,
                                        *precisions, *operands]))
    with open(path, "w", encoding="ascii") as output:
        output.write("\n".join(lines) + "\n")


def mpfr_text(text, precision):
    """A float of MPFR's text at `precision` bits, as MPFR reads it to the
    nearest: hexadecimal or binary with a binary exponent `p` or one of the
    radix `@` (or `e` in binary), or decimal, or an infinity, NaN or a signed zero; read
    exactly where the text is exact at that precision, a Dyadic, so that an
    exponent near the range's ends makes no integer of 2^30 bits."""
    lower = text.lower().strip("@")
    negative = lower.startswith("-")
    magnitude = lower.lstrip("+-").strip("@")
    if magnitude == "nan":
        return NAN
    if magnitude == "inf":
        return MINUS_INFINITY if negative else PLUS_INFINITY
    if magnitude.startswith(("0x", "0b")):
        radix, bits = (16, 4) if magnitude.startswith("0x") else (2, 1)
        markers = ("p", "@") if radix == 16 else ("p", "@", "e")
        marker = next((mark for mark in markers if mark in magnitude), "@")
        digits, _, exponent = magnitude[2:].partition(marker)
        man, places = digits_with_point(digits, radix)
        exp = int(exponent or "0") * (1 if marker == "p" else bits) - bits * places
        if man == 0:
            return MINUS_ZERO if negative else PLUS_ZERO
        return round_dyadic(-man if negative else man, exp, precision)
    digits, _, exponent = magnitude.partition("e")
    if abs(int(exponent or "0")) > 2 * MPC_EXPONENT:
        # Beyond 10^8192 or below its inverse, far beyond MPC_EXPONENT: a
        # power of two of about that exponent stands for it, its value never
        # asked, as mpc_rows leaves the row out.
        return Dyadic(-1 if negative else 1, int(exponent) * 3)
    value = Fraction(magnitude)
    if value == 0:
        return MINUS_ZERO if negative else PLUS_ZERO
    return round_exact(-value if negative else value, precision)


def mpc_rows(counts):
    """The rows of MPC's test inputs whose operands' parts are all finite and
    other than zero, and whose value mpmath decides or exact arithmetic
    gives -- a value of a part zero, an integer power above `MPC_POWER`, an
    operand of a binary exponent beyond `MPC_EXPONENT` either way, a value
    beyond `within_reach`, and a result
    of two precisions left out and counted -- each block after a line
    naming its file."""
    rows, last = [], None
    with open(MPC_INPUTS, encoding="ascii") as source:
        for line in source:
            place, name, precision, other, *tokens = line.rstrip("\n").split("\t")
            function = BY_NAME[name]
            values, precisions = [], []
            for kind in function.kinds:
                if kind == INTEGER:
                    values.append(int(tokens.pop(0), 0))
                    continue
                parts = []
                for _ in range(2 if kind == COMPLEX else 1):
                    part_precision, text = int(tokens.pop(0)), tokens.pop(0)
                    precisions.append(part_precision)
                    parts.append(mpfr_text(text, part_precision))
                values.append(tuple(parts) if kind == COMPLEX else parts[0])
            parts = [part for value in values if not isinstance(value, int)
                     for part in (value if isinstance(value, tuple) else (value,))]
            integers = [value for value in values if isinstance(value, int)]
            operand_precision = max(precisions)
            if (other != "-" and other != precision) or any(part in SPECIALS for part in parts) \
                    or any(abs(n) > MPC_POWER for n in integers) \
                    or not all(representable(part, operand_precision) for part in parts):
                counts["mpc_left"] += 1
                continue
            if any(abs(part.exp) > MPC_EXPONENT for part in parts):
                counts["mpc_left"] += 1
                continue
            arguments = [tuple(fraction_or_dyadic(part) for part in value)
                         if isinstance(value, tuple)
                         else value if isinstance(value, int)
                         else fraction_or_dyadic(value)
                         for value in values]
            if function.analytic and not within_reach(function, arguments):
                counts["mpc_left"] += 1
                continue
            try:
                expected = value_of(function, arguments, int(precision), counts)
            except Undecided:
                counts["mpc_left"] += 1
                continue
            file = place.split(":")[0]
            if file != last:
                rows.append(f"# MPC 1.3.1 tests/{file}")
                last = file
            rows.append(columns_of(function, int(precision), operand_precision, arguments,
                                   expected))
    return rows


def within_reach(function, arguments):
    """Whether each part of the function's value, at 53 bits, lies within
    2^(2^20) and above its inverse or is zero: beyond, the default range's
    ends are near or passed, which the special rows hold, and an exact
    Fraction of the value would take megabytes."""
    mp_arguments = [mp_argument(kind, value) for kind, value in zip(function.kinds, arguments)]
    with mpmath.workprec(53):
        value = function.analytic(*mp_arguments)
    parts = (value.real, value.imag) if isinstance(value, mpmath.mpc) else (value,)
    return all(part == 0 or abs(mpmath.mag(part)) < 2**20 for part in parts)


def fraction_or_dyadic(value):
    """A Dyadic of an exponent within `MPC_EXPONENT` as a Fraction."""
    return Fraction(value.man) * Fraction(2) ** value.exp


MPC_EXPONENT = 4096
"""The greatest binary exponent of an operand of MPC's inputs taken: exact
arithmetic of it stays small, and mpmath's reduction of a sine's argument
by pi takes as many bits of pi."""

MPC_POWER = 1024
"""The greatest integer exponent of MPC's inputs computed exactly, by as many
products."""


def found_rows(counts):
    """The rows of FOUND, their values mpmath's by Ziv's rule."""
    rows = []
    for name, precision, operand_precision, arguments in FOUND:
        function = BY_NAME[name]
        for value in arguments:
            assert all(representable(part, operand_precision) for part in value), (name, value)
        expected = value_of(function, arguments, precision, counts)
        rows.append(columns_of(function, precision, operand_precision, arguments, expected))
    return rows


# ---------------------------------------------------------------------------
# Integers and fractions: exact values from Python's int and Fraction.
# ---------------------------------------------------------------------------

EXACT_SEED = SEED + 2
"""The seed of every random exact row."""

EXACT_ROWS = 20
"""Random rows per exact function, beside its hand ones."""

RADIX_ROWS = 35
"""Random rows of the functions of a radix: one in each from 2 to 36."""

BY_RADIX = ("Integer::to_string_radix", "Integer::read")
"""The functions of a radix."""

MOST_BITS = 2**32
"""Integer::MOST_BITS: the most bits a sized operation's result may take."""

LARGEST_EXACT = 2**15
"""The most bits a sized value the generator computes may take by its
bound's estimate, checked before it is computed, and any value it writes:
a few thousand digits, so that the table stays small and no value near a
bound is ever computed."""

U32_MAX = 2**32 - 1
U64_MAX = 2**64 - 1
U128_MAX = 2**128 - 1

NATURAL, TEXT = "natural", "text"

NONE = "none"
"""The result of a row where the crate answers None."""

REFUSED = "refused"
"""The result of a row whose text the crate refuses with its kind's error."""

DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"
"""The digits of the radices 2 to 36, by value."""

SIZES = (1, 8, 63, 64, 65, 128, 1000, 3000)
"""The bits of a random integer operand."""

FRACTION_SIZES = (1, 8, 64, 128, 1000)
"""The bits of a random fraction's numerator and denominator."""


def bits(value):
    """The bits of an integer's magnitude, none for zero."""
    return abs(value).bit_length()


def within(estimate, base=2):
    """Whether a sized value may be computed: its bound's estimate of its
    bits is within LARGEST_EXACT, or its base is zero or one in magnitude,
    whose every power is."""
    assert abs(base) <= 1 or estimate <= LARGEST_EXACT, f"an estimate of {estimate} bits"


def computed(value):
    """An integer the generator computed, held to LARGEST_EXACT."""
    assert bits(value) <= LARGEST_EXACT, f"a value of {bits(value)} bits"
    return value


def written(value):
    """An integer, or a fraction as Rational's Display writes it."""
    if isinstance(value, Fraction):
        computed(value.numerator)
        computed(value.denominator)
        if value.denominator == 1:
            return str(value.numerator)
        return f"{value.numerator}/{value.denominator}"
    return str(computed(value))


def truncated_quotient(x, y):
    """x / y rounded toward zero, as the primitive integers' `/`."""
    magnitude = abs(x) // abs(y)
    return magnitude if (x < 0) == (y < 0) else -magnitude


def truncated_remainder(x, y):
    """The remainder of the truncated quotient: of the dividend's sign."""
    return x - y * truncated_quotient(x, y)


def power(base, exponent):
    """Integer::power: none where bits(base) * exponent exceeds MOST_BITS."""
    if bits(base) * exponent > MOST_BITS:
        return [NONE]
    within(bits(base) * exponent, base)
    return [written(base**exponent)]


def binomial(n, k):
    """Integer::binomial: zero for 0 <= n < k; none where bits(|n| + k) * k
    exceeds MOST_BITS; for a negative n, (-1)^k times C(-n + k - 1, k)."""
    if 0 <= n < k:
        return ["0"]
    if bits(abs(n) + k) * k > MOST_BITS:
        return [NONE]
    within(bits(abs(n) + k) * k)
    if n >= 0:
        return [written(math.comb(n, k))]
    return [written((-1) ** k * math.comb(-n + k - 1, k))]


def factorial(n):
    """Integer::factorial: none where bits(n) * n exceeds MOST_BITS."""
    if bits(n) * n > MOST_BITS:
        return [NONE]
    within(bits(n) * n)
    return [written(math.factorial(n))]


def power_modulo(x, exponent, modulus):
    """Integer::power_modulo: in [0, |modulus|); a negative exponent a power
    of the inverse; none for a zero modulus, or a negative exponent of a
    value with no inverse."""
    if modulus == 0:
        return [NONE]
    try:
        return [written(pow(x, exponent, abs(modulus)))]
    except ValueError:
        return [NONE]


def remove_factor(x, factor):
    """Integer::remove_factor of a value other than zero and a factor of a
    magnitude of at least two: the quotient and how often it divided."""
    assert x != 0 and abs(factor) >= 2, (x, factor)
    count = 0
    while x % factor == 0:
        x //= factor
        count += 1
    return [written(x), str(count)]


def integer_text(value, radix):
    """Integer::to_string_radix: the digits, lowercase, after a `-` where the
    value is negative."""
    magnitude, digits = abs(value), ""
    while True:
        digits = DIGITS[magnitude % radix] + digits
        magnitude //= radix
        if magnitude == 0:
            break
    return ("-" if value < 0 else "") + digits


def integer_of_text(text, radix):
    """Integer::read's grammar: an optional `+` or `-`, then one or more
    digits of the radix in either case, and nothing else; None where the
    text is not of it."""
    sign, digits = 1, text
    if digits[:1] in ("+", "-"):
        sign = -1 if digits[0] == "-" else 1
        digits = digits[1:]
    allowed = DIGITS[:radix]
    if not digits or not all(c.isascii() and c.lower() in allowed for c in digits):
        return None
    value = 0
    for c in digits:
        value = value * radix + allowed.index(c.lower())
    return sign * value


def read_integer(text, radix):
    value = integer_of_text(text, radix)
    return [REFUSED if value is None else written(value)]


def read_fraction(text):
    """Rational::read's grammar: an integer in decimal, then optionally `/`
    and a decimal integer other than zero whose first character is a digit;
    the fraction in its lowest terms."""
    numerator, slash, denominator = text.partition("/")
    if not slash:
        denominator = "1"
    n = integer_of_text(numerator, 10)
    d = integer_of_text(denominator, 10) if denominator[:1] in tuple(DIGITS[:10]) else None
    if n is None or d is None or d == 0:
        return [REFUSED]
    return [written(Fraction(n, d))]


def fraction_power(q, exponent):
    """Rational::power: none where either part's power is past the bound."""
    estimate = max(bits(q.numerator), bits(q.denominator)) * exponent
    if estimate > MOST_BITS:
        return [NONE]
    within(estimate, q.numerator if q.denominator == 1 else 2)
    return [written(q**exponent)]


class Exact:
    """An exact function of the crate: its operands' kinds, what it answers
    for the header, and its result's columns, written."""

    def __init__(self, name, kinds, answers, value):
        self.name, self.kinds, self.answers, self.value = name, kinds, answers, value


EXACT_FUNCTIONS = [
    Exact("Integer::sum", [INTEGER, INTEGER], "an integer", lambda x, y: [written(x + y)]),
    Exact("Integer::difference", [INTEGER, INTEGER], "an integer",
          lambda x, y: [written(x - y)]),
    Exact("Integer::product", [INTEGER, INTEGER], "an integer", lambda x, y: [written(x * y)]),
    Exact("Integer::quotient", [INTEGER, INTEGER], "an integer",
          lambda x, y: [written(truncated_quotient(x, y))]),
    Exact("Integer::remainder", [INTEGER, INTEGER], "an integer",
          lambda x, y: [written(truncated_remainder(x, y))]),
    Exact("Integer::greatest_common_divisor", [INTEGER, INTEGER], "an integer",
          lambda x, y: [written(math.gcd(x, y))]),
    Exact("Integer::least_common_multiple", [INTEGER, INTEGER], "an integer",
          lambda x, y: [written(math.lcm(x, y))]),
    Exact("Integer::power", [INTEGER, NATURAL], "an integer or none", power),
    Exact("Integer::natural_power", [NATURAL, NATURAL], "an integer or none", power),
    Exact("Integer::binomial", [INTEGER, NATURAL], "an integer or none", binomial),
    Exact("Integer::factorial", [NATURAL], "an integer or none", factorial),
    Exact("Integer::power_of_two", [NATURAL], "an integer", lambda n: [written(1 << n)]),
    Exact("Integer::power_modulo", [INTEGER, INTEGER, INTEGER], "an integer or none",
          power_modulo),
    Exact("Integer::remove_factor", [INTEGER, INTEGER], "an integer and a count",
          remove_factor),
    Exact("Integer::to_string_radix", [INTEGER, NATURAL], "a text",
          lambda x, radix: [integer_text(x, radix)]),
    Exact("Integer::read", [TEXT, NATURAL], "an integer or refused", read_integer),
    Exact("Rational::sum", [FRACTION, FRACTION], "a fraction", lambda x, y: [written(x + y)]),
    Exact("Rational::difference", [FRACTION, FRACTION], "a fraction",
          lambda x, y: [written(x - y)]),
    Exact("Rational::product", [FRACTION, FRACTION], "a fraction",
          lambda x, y: [written(x * y)]),
    Exact("Rational::quotient", [FRACTION, FRACTION], "a fraction",
          lambda x, y: [written(x / y)]),
    Exact("Rational::power", [FRACTION, NATURAL], "a fraction or none", fraction_power),
    Exact("Rational::reciprocal", [FRACTION], "a fraction", lambda x: [written(1 / x)]),
    Exact("Rational::read", [TEXT], "a fraction or refused", read_fraction),
]

EXACT_BY_NAME = {function.name: function for function in EXACT_FUNCTIONS}


def draw_integer(d, sizes=SIZES):
    """An integer of a size drawn from `sizes`, its top bit set, of either
    sign."""
    size = sizes[d.below(len(sizes))]
    value = d.random.getrandbits(size) | (1 << (size - 1))
    return -value if d.coin() else value


def draw_fraction(d):
    numerator = draw_integer(d, FRACTION_SIZES)
    denominator = abs(draw_integer(d, FRACTION_SIZES))
    return Fraction(numerator, denominator)


def draw_two_integers(d, i):
    return [draw_integer(d), draw_integer(d)]


def draw_common_factor(d, i):
    """Two integers with a common factor drawn too, so that their greatest
    common divisor is more than one; in every fourth row a zero."""
    common = abs(draw_integer(d, SIZES[:6]))
    x, y = draw_integer(d, SIZES[:7]) * common, draw_integer(d, SIZES[:7]) * common
    if i % 4 == 3:
        return [x, 0] if d.coin() else [0, y]
    return [x, y]


def draw_power(d, i):
    base = draw_integer(d, SIZES[:6])
    return [base, d.between(0, 4000 // bits(base))]


def draw_natural_power(d, i):
    base = d.random.getrandbits(32)
    return [base, d.between(0, 4000 // max(bits(base), 1))]


def draw_binomial(d, i):
    if i % 2 == 0:
        return [d.between(-3000, 3000), d.between(0, 300)]
    return [draw_integer(d, (8, 63, 64, 65, 128)), d.between(0, 20)]


def draw_factorial(d, i):
    return [d.between(0, 500)]


def draw_power_of_two(d, i):
    return [d.between(0, 4000)]


def draw_power_modulo(d, i):
    """A base, an exponent of up to 200 bits, negative in every second row,
    and a modulus of either sign."""
    exponent = d.random.getrandbits(d.between(0, 200))
    exponent = -exponent if i % 2 == 1 else exponent
    return [draw_integer(d), exponent, draw_integer(d, (8, 63, 64, 65, 128, 1000))]


def draw_remove_factor(d, i):
    """A value with a factor's power in it: a small factor, or one of 64 bits."""
    factors = (2, 3, 5, 7, 10, 12, -2, -3)
    if i % 4 == 3:
        factor = draw_integer(d, (64,))
    else:
        factor = factors[d.below(len(factors))]
    return [draw_integer(d, SIZES[:7]) * factor ** d.between(0, 40), factor]


def draw_radix_text(d, i):
    """An integer and a radix, every radix from 2 to 36 in turn."""
    return [draw_integer(d), 2 + i % 35]


def draw_integer_text(d, i):
    """The digits of an integer in every radix from 2 to 36 in turn, each
    letter in either case, after a `-`, or for a value above zero a `+` in
    every fourth row."""
    radix = 2 + i % 35
    value = draw_integer(d)
    digits = "".join(c.upper() if d.coin() else c for c in integer_text(abs(value), radix))
    sign = "-" if value < 0 else ("+" if i % 4 == 0 else "")
    return [sign + digits, radix]


def draw_two_fractions(d, i):
    return [draw_fraction(d), draw_fraction(d)]


def draw_fraction_power(d, i):
    q = draw_fraction(d)
    return [q, d.between(0, 4000 // max(bits(q.numerator), bits(q.denominator)))]


def draw_one_fraction(d, i):
    return [draw_fraction(d)]


def draw_fraction_text(d, i):
    """A fraction's text: in its lowest terms or not, with a `+` or not,
    or an integer alone."""
    q = draw_fraction(d)
    factor = d.between(1, 1000) if d.coin() else 1
    sign = "-" if q < 0 else ("+" if d.coin() else "")
    numerator, denominator = abs(q.numerator) * factor, q.denominator * factor
    if i % 4 == 3:
        return [f"{sign}{numerator}"]
    return [f"{sign}{numerator}/{denominator}"]


H2 = Fraction(1, 2)

SIGNED_PAIRS = [
    (0, 0), (0, 1), (1, 0), (1, -1), (-1, 1), (-1, -1), (I64_MAX, 1), (I64_MIN, -1),
    (I64_MIN, I64_MIN), (I64_MAX, I64_MIN), (U64_MAX, 1), (-U64_MAX, -1), (U128_MAX, 1),
    (-(2**128), 1), (U128_MAX, U128_MAX),
]
"""Pairs at the edges of i64, u64 and u128, and of zero and one."""

DIVISIONS = [
    (7, 2), (-7, 2), (7, -2), (-7, -2), (6, 3), (-6, 3), (6, -3), (-6, -3), (1, 2), (-1, 2),
    (0, 5), (0, -5), (5, 7), (-5, 7), (I64_MIN, -1), (I64_MIN, I64_MAX), (U128_MAX, U64_MAX),
    (-U128_MAX, 2**64), (2**128, -(2**64 + 1)),
]
"""Divisions of every sign of dividend and divisor, exact and not."""

FRACTION_PAIRS = [
    (Fraction(0), Fraction(0)), (H2, H2), (H2, -H2), (Fraction(-1, 3), Fraction(1, 6)),
    (Fraction(1, I64_MAX), Fraction(1, I64_MIN)), (Fraction(U64_MAX, 2**64), Fraction(1, 2**64)),
    (Fraction(2, 3), Fraction(-4, 9)), (Fraction(U128_MAX, 2), Fraction(-1, U128_MAX)),
]
"""Pairs of fractions whose sum, difference or product is zero, one or an
integer, and at the edges of i64, u64 and u128."""

# Each block: the GMP 6.3.0 test program it mirrors, the function, the hand
# operands, and the draw of its random rows (or None). A function may have
# more than one block where more than one program checks it.
EXACT_BLOCKS = [
    ("tests/mpz/t-addsub.c", "Integer::sum", SIGNED_PAIRS, draw_two_integers),
    ("tests/mpz/t-addsub.c", "Integer::difference", SIGNED_PAIRS, draw_two_integers),
    # A product by a power of two is a shift.
    ("tests/mpz/t-mul.c", "Integer::product", SIGNED_PAIRS + [
        (1, 1), (-1, 2**63), (3, 2**64), (-U64_MAX, 2**1000), (I64_MIN, 2**64), (0, 2**1000),
    ], draw_two_integers),
    ("tests/mpz/t-tdiv.c", "Integer::quotient", DIVISIONS, draw_two_integers),
    ("tests/mpz/t-tdiv.c", "Integer::remainder", DIVISIONS, draw_two_integers),
    ("tests/mpz/t-gcd.c", "Integer::greatest_common_divisor", [
        (0, 0), (0, 5), (0, -5), (-5, 0), (-4, -6), (4, -6), (12, 18), (17, 19), (1, U128_MAX),
        (I64_MIN, I64_MIN), (I64_MIN, 2**64), (U64_MAX, U128_MAX),
    ], draw_common_factor),
    ("tests/mpz/t-lcm.c", "Integer::least_common_multiple", [
        (0, 0), (0, 5), (-5, 0), (-4, 6), (4, -6), (-4, -6), (6, 6), (1, -1), (I64_MIN, 3),
        (U64_MAX, 2**64 + 1),
    ], draw_common_factor),
    ("tests/mpz/t-pow.c", "Integer::power", [
        (0, 0), (0, 1), (0, U32_MAX), (1, U32_MAX), (-1, U32_MAX), (-1, U32_MAX - 1), (2, 0),
        (2, 63), (2, 64), (-2, 63), (-3, 3), (10, 40), (I64_MIN, 2), (U64_MAX, 3),
        (2**1000, 3),
        # Beyond the bound: bits(2) * (2^31 + 1) = 2^32 + 2.
        (2, 2**31 + 1), (3, 2**31 + 1), (-2, U32_MAX), (U128_MAX, 2**25 + 1),
        (2**1000, 2**23),
    ], draw_power),
    ("tests/mpz/t-pow.c", "Integer::natural_power", [
        (0, 0), (0, U32_MAX), (1, U32_MAX), (2, 64), (10, 40), (U32_MAX, 2), (U32_MAX, 100),
        # Beyond the bound: 32 * (2^27 + 1) = 2^32 + 32.
        (2, 2**31 + 1), (U32_MAX, 2**27 + 1), (3, U32_MAX),
    ], draw_natural_power),
    ("tests/mpz/t-bin.c", "Integer::binomial", [
        (0, 0), (0, 1), (5, 0), (5, 5), (5, 6), (5, U32_MAX), (100, 2**31), (-1, 0), (-1, 1),
        (-1, 2), (-1, 7), (-4, 2), (-5, 3), (52, 5), (1000, 500), (3000, 1500), (2**64, 3),
        (-(2**64), 3), (U128_MAX, 2),
        # Beyond the bound: bits(|n| + k) * k past 2^32, though C(-1, k) is
        # one in magnitude.
        (-1, U32_MAX), (I64_MAX, U32_MAX), (2**40, 2**31), (2**28, 2**28),
    ], draw_binomial),
    ("tests/mpz/t-fac_ui.c", "Integer::factorial", [
        (0,), (1,), (2,), (3,), (10,), (20,), (21,), (25,), (34,), (35,), (100,), (300,),
        (400,),
        # Beyond the bound: 28 * 153,391,690 = 2^32 + 24, where 28 *
        # 153,391,689 = 2^32 - 4 is the last within it.
        (153391690,), (2**28,), (U32_MAX,),
    ], draw_factorial),
    # 2^n is mpz_setbit's bit n, which t-bit.c holds to mpz_mul_2exp's.
    ("tests/mpz/t-bit.c", "Integer::power_of_two", [
        (0,), (1,), (63,), (64,), (65,), (127,), (128,), (1000,), (3000,),
    ], draw_power_of_two),
    ("tests/mpz/t-powm.c", "Integer::power_modulo", [
        (3, 5, 11), (2, 10, 1000), (-2, 3, 7), (-2, 3, -7), (5, 0, 1), (5, 0, 7), (0, 0, 7),
        (0, 5, 7), (7, 3, 1), (7, 3, -1), (3, 2, 0), (I64_MIN, U64_MAX, 2**64 + 13),
        (2, 2**100, U128_MAX), (-1, U128_MAX, 10**30),
    ], draw_power_modulo),
    # A negative exponent is a power of the inverse, mpz_invert's.
    ("tests/mpz/t-invert.c", "Integer::power_modulo", [
        (3, -1, 11), (3, -2, -11), (-3, -1, 7), (-3, -5, 7), (4, -1, 8), (6, -1, 9), (0, -1, 5),
        (0, -1, 1), (5, -1, -1), (3, -1, 0), (2, -1, 2**64 + 13), (I64_MIN, -1, U64_MAX),
        (10, -3, U128_MAX),
    ], None),
    ("tests/mpz/t-remove.c", "Integer::remove_factor", [
        (360, 2), (360, 3), (360, 5), (360, 7), (360, -2), (360, -3), (-360, -2), (-360, 10),
        (2**1000, 2), (2**64, -2), (-(2**63), 2), (3**500 * 7, 3), (12, 12),
        (U128_MAX, U64_MAX),
    ], draw_remove_factor),
    ("tests/mpz/convert.c", "Integer::to_string_radix", [
        (0, 2), (0, 36), (-1, 2), (35, 36), (-35, 36), (36, 36), (255, 16), (I64_MIN, 16),
        (I64_MAX, 2), (U64_MAX, 36), (U128_MAX, 2), (-U128_MAX, 36), (2**1000, 3),
        (10**100, 10),
    ], draw_radix_text),
    ("tests/mpz/t-set_str.c", "Integer::read", [
        ("0", 10), ("-0", 10), ("+0", 10), ("+5", 10), ("-5", 10), ("007", 10), ("-007", 8),
        ("--5", 10), ("+-5", 10), ("-+5", 10), ("++5", 10), ("", 10), ("+", 10), ("-", 10),
        (" ", 10), (" 5", 10), ("5 ", 10), ("+ 5", 10), ("5-", 10), ("5_0", 10),
        ("1_000", 10), ("1.5", 10), ("1e3", 10), ("8", 8), ("z", 36), ("Z", 36), ("z", 35),
        ("A", 10), ("a", 11), ("A", 11), ("10", 2), ("12", 2), ("2", 2), ("ff", 16),
        ("FF", 16), ("fF", 16), ("0x10", 16), ("0" * 50 + "1", 10), ("9" * 400, 10),
        ("-" + "f" * 300, 16), ("1" * 3000, 2), ("+" + "Zz" * 300, 36),
    ], draw_integer_text),
    ("tests/mpq/t-aors.c", "Rational::sum", FRACTION_PAIRS, draw_two_fractions),
    ("tests/mpq/t-aors.c", "Rational::difference", FRACTION_PAIRS, draw_two_fractions),
    # reuse.c is GMP's one test of mpq_mul and mpq_div.
    ("tests/mpq/reuse.c", "Rational::product", FRACTION_PAIRS, draw_two_fractions),
    ("tests/mpq/reuse.c", "Rational::quotient", [
        (H2, -H2), (Fraction(0), Fraction(5, 7)), (Fraction(-3, 4), Fraction(-3, 8)),
        (Fraction(1), Fraction(U128_MAX)), (Fraction(U64_MAX, 7), Fraction(U64_MAX, 14)),
        (Fraction(I64_MIN), Fraction(-1)), (Fraction(2, 3), Fraction(2, 3)),
    ], draw_two_fractions),
    # Each part's power is mpz_pow_ui's.
    ("tests/mpz/t-pow.c", "Rational::power", [
        (Fraction(0), 0), (Fraction(0), 5), (Fraction(0), U32_MAX), (Fraction(1), U32_MAX),
        (Fraction(-1), U32_MAX), (-H2, 3), (Fraction(2, 3), 0), (H2, 64),
        (Fraction(U64_MAX, 2), 10),
        # Beyond the bound, by the numerator or by the denominator.
        (Fraction(-3, 2), 2**31 + 1), (H2, 2**31 + 1), (Fraction(2), 2**31 + 1),
        (Fraction(2, U64_MAX), 2**26 + 1),
    ], draw_fraction_power),
    ("tests/mpq/t-inv.c", "Rational::reciprocal", [
        (H2,), (-H2,), (Fraction(5),), (Fraction(-5),), (Fraction(1),), (Fraction(-1),),
        (Fraction(U128_MAX, 2),), (Fraction(-(2**64), 3),),
    ], draw_one_fraction),
    ("tests/mpq/t-set_str.c", "Rational::read", [
        ("0",), ("-0",), ("+0",), ("5",), ("1/2",), ("-1/2",), ("+1/2",), ("0/5",), ("4/6",),
        ("-4/6",), ("-6/3",), ("1/00",), ("10/05",), ("007/014",), ("1/" + "9" * 100,),
        ("1/0",), ("0/0",), ("1/-2",), ("1/+2",), ("-6/-3",), ("1/",), ("/2",), ("/",),
        ("",), ("+",), ("-",), (" 1/2",), ("1/2 ",), ("6/ 3",), ("6 /3",), ("1/2/3",),
        ("1.5",), ("1e3",), ("0x1/2",),
    ], None),
]


def text_of(kind, value):
    """An operand's column."""
    if kind == FRACTION:
        value = Fraction(value)
        return f"{value.numerator}/{value.denominator}"
    if kind == TEXT:
        assert value.isascii() and "\t" not in value and "\n" not in value, value
        return value
    if kind == NATURAL:
        assert 0 <= value <= U32_MAX, value
    return str(value)


def exact_rows():
    """The exact rows, block by block, each after its citation; the hand
    and the random rows' counts."""
    draw = Draw(EXACT_SEED)
    lines, counts = [], {"hand": 0, "random": 0}
    for program, name, hand, draw_operands in EXACT_BLOCKS:
        function = EXACT_BY_NAME[name]
        lines.append(f"# {name}, as GMP 6.3.0 {program} checks it:")
        calls = [list(operands) for operands in hand]
        counts["hand"] += len(calls)
        if draw_operands is not None:
            wanted = RADIX_ROWS if name in BY_RADIX else EXACT_ROWS
            calls += [draw_operands(draw, index) for index in range(wanted)]
            counts["random"] += wanted
        for arguments in calls:
            assert len(arguments) == len(function.kinds), (name, arguments)
            columns = [name, "-", "-"]
            columns += [text_of(kind, value) for kind, value in zip(function.kinds, arguments)]
            columns += function.value(*arguments)
            lines.append("\t".join(columns))
    return lines, counts


def exact_grammar():
    """The operands and results of each exact function, for the header."""
    return [
        f"#   {function.name}: {', '.join(function.kinds)}; {function.answers}"
        for function in EXACT_FUNCTIONS
    ]


def exact_header(counts):
    rows = counts["hand"] + counts["random"]
    return [
        "#",
        "# The exact rows: the values every function of Integer and Rational must",
        "# return, exactly (REQ-NUM-2), the texts it reads and refuses",
        "# (REQ-NUM-3), and the sized operations' None beyond their bound",
        "# (REQ-NUM-5), from Python's int and fractions.Fraction, which share no",
        "# code with GMP; the texts read by the grammar the crate's documentation",
        "# gives, written out character by character in make-fixtures.py, and",
        "# each None by its bound alone, never by a value computed.",
        "#",
        "# A row: tab-separated, one call --",
        "#   <function> - - <operand>... <result>...",
        "# both precisions -, as nothing is rounded. An integer, a natural (a",
        "# u32) and a count are in decimal; a fraction operand is",
        "# <numerator>/<denominator>, a fraction result as Rational's Display",
        "# writes it, the numerator alone over one; a text is as it is, white",
        "# space included; none is the crate's None, and refused a text refused",
        "# with its kind's error. Each block of rows follows a line naming the",
        "# test program of GMP 6.3.0 whose function it checks.",
        "# The operands and the result of each function:",
        *exact_grammar(),
        "#",
        f"# {rows} exact rows: {counts['hand']} by hand, {counts['random']} random ones from",
        f"# seed {EXACT_SEED}.",
    ]


def grammar():
    """The operands and results of each function, for the header."""
    lines = []
    for function in FUNCTIONS:
        operands = ", ".join(function.kinds) or "none"
        result = "a float" if function.parts == 1 else "a complex number"
        if function.name in ("Complex::power", "Complex::power_by_real"):
            result += " or none"
        lines.append(f"#   {function.name}: {operands}; {result}")
    return lines


def main():
    if sys.argv[1:2] == ["--mpc-inputs"]:
        extract_mpc_inputs(sys.argv[2], sys.argv[3])
        return
    counts = {"exact": 0, "mpmath": 0, "undecided": 0}
    drawn = random_rows(counts)
    wide = wide_rows(counts)
    special = special_rows()
    found = found_rows(counts)
    counts["mpc_left"] = 0
    mpc = mpc_rows(counts)
    rows = special + drawn + wide + found + mpc
    header = [
        "# The values every function of Float and Complex must return, each part",
        "# the exact value rounded once to the precision asked, to the nearest,",
        "# ties to even (REQ-NUM-1), from an oracle independent of MPFR and MPC:",
        "# exact arithmetic with Python's fractions.Fraction where the value is",
        "# rational, mpmath 1.3.0 by Ziv's rule elsewhere -- its values at p + g",
        "# and p + 2g bits, g = 64, raised to 256 and 1024 where they do not",
        "# decide the rounding -- and the special values and the exponent range's",
        "# ends by hand from IEEE 754-2019, ISO C99 Annexes F and G and MPFR's",
        "# manual. Written by make-fixtures.py beside it, which says each source;",
        "# made again with `python3 -I make-fixtures.py values.tsv` here, and",
        "# held to that by tests/rounding.rs's oracle test.",
        "#",
        "# A row: tab-separated, one call --",
        "#   <function> <precision> <operand precision> <operand>... <result>...",
        "# <function> is the crate's name, Float::<method> or Complex::<method>;",
        "# <precision> the result's, in bits; <operand precision> the precision",
        "# every float operand is read at by Float::read, exactly, or - where",
        "# the function takes no float. The operands follow in the method's",
        "# order, the receiver first, the precision left out: a float as one",
        "# column, the text Float::to_hexadecimal writes at the operand",
        "# precision without its digits' trailing zeros; a complex number as two,",
        "# its real and imaginary part; an integer in decimal; a fraction as",
        "# <numerator>/<denominator> in decimal. The result is one column, or two",
        "# for a complex number: exactly the text Float::to_hexadecimal writes at",
        "# <precision>, its digits' trailing zeros and its zero's sign included;",
        "# none in each column where the crate leaves a power MPC misrounds",
        "# unanswered (src/power.rs, misrounded_by_mpc).",
        "# The operands and the result of each function:",
        *grammar(),
        "#",
        f"# {len(rows)} rows: {len(special)} special values and edges by hand,",
        f"# {len(drawn)} random ones at {', '.join(map(str, PRECISIONS))} bits from seed",
        f"# {SEED}, {len(wide)} at {WIDE} bits, {len(found)} found by a hunt: those",
        "# that ran away and their class, the unit hyperbola x^2 - y^2 = 1, and",
        "# beside it, and the logarithms MPC misrounds; and inputs MPC",
        "# misrounds, the inverse tangent's angle beyond the unit strip -- the",
        "# property's case and its mirrors, and three of a hunt of MPC alone;",
        f"# and {len([row for row in mpc if not row.startswith('#')])} of the inputs",
        "# of MPC 1.3.1's own tests, their expected values left out, each block",
        f"# after a line naming its file, {counts['mpc_left']} of them left out: of a part",
        "# infinite, NaN or zero, an integer exponent above 1024, an operand",
        "# beyond 2^4096 or below its inverse, a value beyond 2^(2^20) or",
        "# below its inverse, of two result precisions, or undecided;",
        f"# {counts['exact']} of the computed ones",
        f"# exact, {counts['mpmath']} mpmath's. {counts['undecided']} draws were left out and",
        "# drawn again: undecided after the 1024-bit guard, or of a zero result,",
        "# whose sign only the special rows say.",
    ]
    exact, exact_counts = exact_rows()
    text = "\n".join(header + rows + exact_header(exact_counts) + exact) + "\n"
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", encoding="ascii") as output:
            output.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()

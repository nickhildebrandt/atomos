#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The table of correctly rounded values tests/rounding.rs holds the crate to.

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
SPECIALS = (NAN, PLUS_INFINITY, MINUS_INFINITY, PLUS_ZERO, MINUS_ZERO)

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
]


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
                value = tuple(part if part in SPECIALS else Fraction(part) for part in value)
                assert all(representable(part, operand_precision) for part in value)
            elif kind == REAL:
                value = value if value in SPECIALS else Fraction(value)
                assert representable(value, operand_precision), (name, value)
            values.append(value)
        rows.append(columns_of(function, precision, operand_precision, values, expected))
    return rows


def hyperbola_point(k, real_sign, imaginary_sign):
    """The point of the unit hyperbola x^2 - y^2 = 1 with |x| + |y| = 2^k,
    of the signs given: |x| = 2^(k-1) + 2^(-k-1), |y| = 2^(k-1) - 2^(-k-1)."""
    half, gap = Fraction(2) ** (k - 1), Fraction(2) ** (-k - 1)
    return (real_sign * (half + gap), imaginary_sign * (half - gap))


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
# at 2 bits is -0x1.8p-8, MPC says -0x2p-8. A known row: tests/rounding.rs
# holds that it still disagrees until roadmap M12.113 mends it.
FOUND.append(("Complex::natural_logarithm", 2, 11, [(Fraction(1, 32), Fraction(2035, 2048))]))


def found_rows(counts):
    rows = []
    for name, precision, operand_precision, arguments in FOUND:
        function = BY_NAME[name]
        for value in arguments:
            assert all(representable(part, operand_precision) for part in value), (name, value)
        expected = value_of(function, arguments, precision, counts)
        rows.append(columns_of(function, precision, operand_precision, arguments, expected))
    return rows


def grammar():
    """The operands and results of each function, for the header."""
    lines = []
    for function in FUNCTIONS:
        operands = ", ".join(function.kinds) or "none"
        result = "a float" if function.parts == 1 else "a complex number"
        lines.append(f"#   {function.name}: {operands}; {result}")
    return lines


def main():
    counts = {"exact": 0, "mpmath": 0, "undecided": 0}
    drawn = random_rows(counts)
    wide = wide_rows(counts)
    special = special_rows()
    found = found_rows(counts)
    rows = special + drawn + wide + found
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
        "# <precision>, its digits' trailing zeros and its zero's sign included.",
        "# The operands and the result of each function:",
        *grammar(),
        "#",
        f"# {len(rows)} rows: {len(special)} special values and edges by hand,",
        f"# {len(drawn)} random ones at {', '.join(map(str, PRECISIONS))} bits from seed",
        f"# {SEED}, {len(wide)} at {WIDE} bits, {len(found)} found by a hunt: those",
        "# that ran away and their class, the unit hyperbola x^2 - y^2 = 1, and",
        "# beside it, and a logarithm MPC misrounds, a known row;",
        f"# {counts['exact']} of the computed ones",
        f"# exact, {counts['mpmath']} mpmath's. {counts['undecided']} draws were left out and",
        "# drawn again: undecided after the 1024-bit guard, or of a zero result,",
        "# whose sign only the special rows say.",
    ]
    text = "\n".join(header + rows) + "\n"
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", encoding="ascii") as output:
            output.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()

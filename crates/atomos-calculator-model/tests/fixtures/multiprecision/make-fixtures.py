#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The expressions the multiprecision golden is made of, made again.

Run from the crate's directory: `python3 tests/fixtures/multiprecision/make-fixtures.py`.

The set is the differential one of measurement 0119, which compared every
result of `rug` with every result of the adopted `atomos-multiprecision`
bit by bit: the rows of the other fixtures (test-equation.vala's at 1000 and
2000 bits, the GCalc and language rows at 2000), each built-in function and
operator over twenty arguments in three angle units at 2, 7, 53, 1000 and
2000 bits, the binary operators and combinatorics over six operands, the
expressions that once found a fault, the bitwise ones in bases 2, 8 and 16,
and 1500 random ones -- all from one seed. One row in twelve of it,
chosen by a second seed, is kept: what QA reruns in a second, and what
tests/golden/multiprecision/results.tsv holds the results of.

A row is base, angle unit, precision in bits, expression.
"""

import itertools
import random
import sys
from pathlib import Path

SEED = 20261220
"""The seed of the random expressions and of the sample."""

SAMPLE = 12
"""One row in this many is kept."""

ARGUMENTS = ["0", "1", "-1", "0.5", "2", "-3", "1e-5", "123.456", "2+3i", "-1.5i",
             "10^20", "1/3", "x", "y", "\u03c0", "e", "-0.25", "7.5", "1000000", "3i"]
UNARY = ["sin", "cos", "tan", "asin", "acos", "atan", "sinh", "cosh", "tanh", "asinh",
         "acosh", "atanh", "ln", "log", "sqrt", "abs", "sgn", "conj", "arg", "re", "im",
         "round", "floor", "ceil", "int", "frac"]
OPERANDS = ["5", "12", "-7", "2.5", "100", "3+4i"]
SPECIAL = ["ncr(1000000;300000)", "npr(1000;300)", "modexp(7;-1;13)", "modexp(3;100;1000)",
           "modexp(2.5;3;7)", "factorize(1234567890)", "100 degC in degF", "1 pc in au",
           "3 m in ft", "30 deg in rad", "1 mile in km", "72 pt in in", "2.5 h in s",
           "0.1+0.2", "1\u00f73\u00d73", "sum(1;2;3.5)", "average(1;2;4)", "median(3;1;2)",
           "stdev(1;2;3;4)", "varp(1;2;3;4)", "min(2;-3;1)", "max(2;-3;1)", "200!", "0.5!",
           "(-0.5)!", "20000!", "2^(2^-70)", "8^(1\u00f73)", "(-8)^(1\u00f73)",
           "(-8)^(1\u00f74)", "sin(30)", "cos(60)", "tan(45)", "tan(90)", "asin(2)",
           "acosh(0.5)", "atanh(1)", "atanh(0.5)", "10^-30\u00d710^-30", "10^1000",
           "1e300\u00d71e300", "sin(10^20)", "sin(10^1000)", "12\u00b034'56\"",
           "0.5\u2192dms"]
BITWISE = ["0xFF and 0x0F", "0xFF or 0x100", "0xFF xor 0xF0", "not 0x0F", "twos(0x0F)",
           "bswap(0x1234)", "0b1010 + 0o17", "0xFF << 4", "0xFFFF >> 3", "ones(5)", "0x1.8",
           "0xA.F \u00d7 2"]


def every_angle_and_precision(expression):
    """The expression in base ten, in each angle unit, at each precision."""
    return [("10", angle, str(precision), expression)
            for angle in ("degrees", "radians", "gradians")
            for precision in (2, 7, 53, 1000, 2000)]


def rows_of_the_fixtures():
    """The rows of the crate's other fixtures."""
    rows = []
    for line in Path("tests/fixtures/equation/rows.tsv").read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        fields = line.split("\t")
        if fields[6] == "delete":
            continue
        angle = fields[3] if fields[3] in ("radians", "gradians") else "degrees"
        rows.append((fields[1], angle, "1000", fields[7]))
        rows.append((fields[1], angle, "2000", fields[7]))
    for name in ("gcalc", "language"):
        for line in Path(f"tests/fixtures/{name}/rows.tsv").read_text().splitlines():
            if line.startswith("#") or not line.strip():
                continue
            for field in line.split("\t"):
                if any(c.isdigit() for c in field) and len(field) < 80 and "\\" not in field:
                    rows.append(("10", "degrees", "2000", field))
                    break
    return rows


def rows_made(rng):
    """Every row of the differential set, in its order."""
    rows = rows_of_the_fixtures()
    for function in UNARY:
        for argument in ARGUMENTS:
            rows += every_angle_and_precision(f"{function}({argument})")
    for a in ARGUMENTS:
        for expression in (f"{a}!", f"\u221a({a})", f"\u221b({a})", f"{a}^2", f"{a}^-3",
                           f"{a}^0.5", f"{a}^(1+i)", f"2^{a}", f"{a}\u207b\u00b9", f"e^({a})",
                           f"10^({a})", f"|{a}|", f"log\u2082({a})", f"{a} mod 7",
                           f"{a}\u00f73", f"{a}\u00d7{a}"):
            rows += every_angle_and_precision(expression)
    for a, b in itertools.product(OPERANDS, repeat=2):
        for expression in (f"{a}+{b}", f"{a}\u2212{b}", f"{a}\u00d7{b}", f"{a}\u00f7{b}",
                           f"{a}^{b}", f"ncr({a};{b})", f"npr({a};{b})", f"gcd({a};{b})",
                           f"lcm({a};{b})"):
            rows += every_angle_and_precision(expression)
    for expression in SPECIAL:
        rows += every_angle_and_precision(expression)
    for base in (2, 8, 16):
        for expression in BITWISE:
            for precision in (53, 2000):
                rows.append((str(base), "degrees", str(precision), expression))
    for _ in range(1500):
        a = rng.choice([f"{rng.randint(-1000, 1000)}", f"{rng.uniform(-100, 100):.6f}",
                        f"{rng.randint(1, 9)}e{rng.randint(-40, 40)}", rng.choice(ARGUMENTS)])
        b = rng.choice([f"{rng.randint(1, 50)}", f"{rng.uniform(0.01, 10):.3f}",
                        rng.choice(ARGUMENTS)])
        operator = rng.choice(["+", "\u2212", "\u00d7", "\u00f7", "^"])
        function = rng.choice([*UNARY, ""])
        expression = f"{function}({a}{operator}{b})" if function else f"{a}{operator}{b}"
        rows.append(("10", rng.choice(["degrees", "radians"]),
                     str(rng.choice([7, 53, 200, 1000, 2000])), expression))
    return [row for row in rows if not any("\t" in field or "\n" in field for field in row)]


def main():
    """Writes expressions.tsv beside this script."""
    rng = random.Random(SEED)
    rows = rows_made(rng)
    kept = sorted(random.Random(SEED).sample(range(len(rows)), len(rows) // SAMPLE))
    out = Path(__file__).with_name("expressions.tsv")
    with out.open("w", encoding="utf-8") as file:
        file.write("# Made by make-fixtures.py beside this file: one row in "
                   f"{SAMPLE} of measurement 0119's {len(rows)} expressions.\n")
        file.write("# base\tangle\tprecision\texpression\n")
        for index in kept:
            file.write("\t".join(rows[index]) + "\n")
    print(f"{len(kept)} of {len(rows)} rows", file=sys.stderr)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""What a second implementation of CBOR reads, recorded for the differential test.

Run from the crate's directory, where Debian's `python3-cbor2` is installed:
`python3 -I tests/fixtures/reference/make-fixtures.py tests/fixtures/reference`.
Where it is not, `apt-get download python3-cbor2` into an empty directory
`<d>` (no root needed), `dpkg-deb -x` the package into `<d>/root`, and run,
from the crate's directory:

    python3 -I -c 'import sys, runpy; sys.path.insert(0, sys.argv[1]);
    sys.argv = sys.argv[2:]; runpy.run_path(sys.argv[0], run_name="__main__")'
    <d>/root/usr/lib/python3/dist-packages
    tests/fixtures/reference/make-fixtures.py tests/fixtures/reference

(`-I` ignores `PYTHONPATH`). Nothing of cbor2 stays in the repository, and
no build of atomos depends on it. A recording by another version of cbor2
or of Python is a new reference: `PACKAGE` names the one recorded with,
and the script refuses another cbor2 until it is changed; the differential
test then says every reading that changed.

The second implementation is cbor2 (github.com/agronholm/cbor2, MIT), as
Debian packages it: its pure-Python decoder, which is all the package
holds. Two things of it are changed before the first input. Its table of
semantic decoders is emptied, so that every tag is read as cbor2's generic
`CBORTag`, its number and its content -- RFC 8949's generic data model, all
atomos-cbor holds (decision 0322) -- rather than as a date, a bignum's
integer or a shared reference. And its decoders of halves and singles are
wrapped, so that each float they return carries the bytes it was written
in: an equal float of the same bits, so that cbor2 reads on as before, and
the test knows which of cbor2's floats were written narrower than a double.

Four files are written, each a header of `#` lines and then one row per
input: the input in lower-case hexadecimal, a tab, and what cbor2 made of
the first item of it, read as `CBORDecoder(...).decode()` reads it from the
input's start:

- `refused <name>`: decoding raised the exception `<name>` (cbor2's
  `CBORDecodeEOF` where the input ended, `CBORDecodeValueError` for the
  rest it refuses, and whatever else escaped it);
- `<end> <reading>`: it read a value, and stopped before byte `<end>`.

A reading is written in RFC 8949 section 8's diagnostic notation, made
exact: an integer in decimal; a byte string `h'...'`; a text string as
JSON writes one, every character outside printable ASCII as `\\uXXXX` (a
surrogate pair beyond the basic plane); `[...]`; a map's entries `k: v`
sorted by their own notation, `{...}`, so that the order the input wrote
them in does not count; a tag `N(...)`; `false`, `true`, `null`,
`undefined`, `simple(N)`; a float as the binary64 cbor2 widened it to,
`binary64(<16 hexadecimal digits>)`, so that a NaN's payload and a zero's
sign are kept, after the bits it was written in where it was a half or a
single, `binary16(<4 digits>)=` or `binary32(<8 digits>)=`; and `break`, cbor2's own `break_marker` object, where it
reads a break as a value.

The inputs, the same each time the script runs (`SEED`):

- `exhaustive.tsv`: every input of one byte; every input of two bytes, and
  of three bytes whose third is one of `THIRD`, but one whose answer is
  the answer to the input one byte shorter -- the script read each input
  it leaves out and compared the two answers;
- `serialisations.tsv`: a serialisation of each of `VALUES` generated
  values, each argument in any width that holds it, each float in any
  width that holds it exactly, a map's pairs in any order, written here
  from RFC 8949 section 3 and IEEE 754 alone (no code of atomos);
- `broken.tsv`: a serialisation of each of `VALUES` more, with one to
  three bytes changed, cut off or put in;
- `differences.tsv`: `DIFFERENCES`, an input of each difference between
  the two readers the differential test names.

What cbor2 reads of a NaN depends on the Python that runs it, as cbor2
widens a half and a single by `struct`'s `e` and `f` formats: under CPython
3.13 the first drops a NaN's payload and the second sets a signalling
NaN's quiet bit. The header names the versions the files were made with.

The generated corpus is fixed, where a property test draws new values on
every run: the comparison with a second implementation is as wide as its
recorded answers. Values drawn anew on every run are held by the crate's
own property tests (`tests/properties.rs`) and its fuzz target.
"""

import io
import platform
import random
import struct
import sys
from collections.abc import Mapping
from datetime import date
from importlib.metadata import version
from pathlib import Path

import cbor2
import cbor2._decoder
import cbor2._types

PACKAGE = "python3-cbor2 5.6.5-1 (Debian 13, trixie)"
"""The package the files were recorded with."""

VERSION = "5.6.5"
"""cbor2's version in `PACKAGE`: the script refuses another."""

SEED = 20261228
"""The seed of the generated values and of how they are written and broken."""

VALUES = 2048
"""How many generated values each of the two generated files holds."""

NODES = 24
"""The most items a generated value holds, itself and those nested in it,
but for the leaves the last container takes."""

THIRD = [0x00, 0x01, 0x17, 0x18, 0x20, 0x7E, 0x80, 0xF4, 0xFF]
"""The third bytes of the inputs of three bytes: an item of one byte, the
boundaries of the head's additional information and of major types 3 and
4, `false` and a break."""

TAGS = [0, 1, 2, 3, 23, 24, 32, 55799, 40000]
"""Tag numbers: RFC 8949 section 3.4's, its examples' and one of no
standard meaning."""

BOUNDARIES = [0, 23, 24, 0xFF, 0x100, 0xFFFF, 0x10000, 0xFFFFFFFF, 0x100000000,
              2**64 - 1]
"""The arguments either side of each boundary of a head's widths."""

FLOATS = [
    0x0000000000000000, 0x8000000000000000, 0x3FF8000000000000, 0x40EFFC0000000000,
    0x40EFFE0000000000, 0x3E70000000000000, 0x3E60000000000000, 0x47EFFFFFE0000000,
    0x36A0000000000000, 0x3690000000000000, 0x3FF199999999999A, 0x7FF0000000000000,
    0xFFF0000000000000, 0x7FF8000000000000, 0x7FF4000000000000, 0x7FF8000020000000,
    0x7FF8000000000001, 0x0000000000000001, 0xFFF4000000000000, 0x7FF0000020000000,
    0x7FF0040000000000, 0xFFFC000000000000, 0x3F10000000000000, 0x3F0FF80000000000,
    0x3810000000000000, 0x380FFFFFC0000000, 0x7FEFFFFFFFFFFFFF, 0x0010000000000000,
]
"""Doubles, by their bits, at the boundaries of the widths: zeros, each
width's largest and smallest, normal and subnormal, a value one width
short of the next, infinities, and NaNs quiet and signalling with payloads
each width holds and none narrower does."""

DIFFERENCES = [
    "5f40ff",
    "a201000101",
    "a2f97e0000f97e0000",
    "a100a2f97e0000f97e0000",
    "da0001000000",
    "81" * 259 + "80",
    "f814",
    "f818",
    "81ff",
    "f97d00",
    "fa7f800001",
    "a2f97e0000f97d0000",
    "a201f5f93c0002",
    "a301f5f5f6e100",
    "5b8000000000000000",
    "9b8000000000000000",
]
"""An input of each difference between the readers: an indefinite length;
a key twice, a NaN of one payload as a key twice, and so inside a map; a
tag of a number not admitted; 260 arrays nested; simple values 20 and 24
in two bytes; a break in an array; a half's and a single's signalling NaN,
and NaNs of two payloads as keys; `1` and `1.0` as keys, and `1`, `true`
and `simple(1)`; and a byte string's and an array's length of 2^63."""

DOUBLE = (11, 52)
SINGLE = (8, 23)
HALF = (5, 10)
"""IEEE 754's binary64, binary32 and binary16: bits of exponent and of
significand after the implicit leading bit."""


def decomposed(bits, width):
    """The float of `width` whose bits are `bits`: its sign and either
    (`m`, `e`) with the value m * 2^e, or the payload of an infinity or a
    NaN, as `("special", payload)`."""
    exponent, fraction = width
    sign = bits >> (exponent + fraction)
    stored = (bits >> fraction) & ((1 << exponent) - 1)
    significand = bits & ((1 << fraction) - 1)
    bias = (1 << (exponent - 1)) - 1
    if stored == (1 << exponent) - 1:
        return sign, ("special", significand << (52 - fraction))
    if stored == 0:
        return sign, (significand, 1 - bias - fraction)
    return sign, ((1 << fraction) | significand, stored - bias - fraction)


def composed(sign, number, width):
    """The bits of `width` that hold `number` exactly, if any do."""
    exponent, fraction = width
    top = sign << (exponent + fraction)
    if number[0] == "special":
        payload = number[1]
        if payload & ((1 << (52 - fraction)) - 1):
            return None
        return top | (((1 << exponent) - 1) << fraction) | payload >> (52 - fraction)
    m, e = number
    if m == 0:
        return top
    while m % 2 == 0:
        m //= 2
        e += 1
    bias = (1 << (exponent - 1)) - 1
    lowest = 1 - bias
    highest = m.bit_length() - 1
    unbiased = highest + e
    if unbiased > bias:
        return None
    if unbiased >= lowest:
        if highest > fraction:
            return None
        return top | (unbiased + bias) << fraction | ((m << (fraction - highest)) & ((1 << fraction) - 1))
    if e < lowest - fraction:
        return None
    return top | m << (e - (lowest - fraction))


def narrowed(bits, width):
    """The double `bits` in `width`, if that width holds it exactly."""
    sign, number = decomposed(bits, DOUBLE)
    return composed(sign, number, width)


def widened(bits, width):
    """The double that the float of `width` whose bits are `bits` is."""
    sign, number = decomposed(bits, width)
    return composed(sign, number, DOUBLE)


def text_notation(text):
    """`text` as JSON writes a string, in printable ASCII."""
    out = ['"']
    for character in text:
        point = ord(character)
        if character in '"\\':
            out.append("\\" + character)
        elif 0x20 <= point < 0x7F:
            out.append(character)
        elif point < 0x10000:
            out.append(f"\\u{point:04x}")
        else:
            point -= 0x10000
            out.append(f"\\u{0xD800 + (point >> 10):04x}\\u{0xDC00 + (point & 0x3FF):04x}")
    out.append('"')
    return "".join(out)


class Written(float):
    """A float cbor2 read from a half or a single: its value, and the
    bytes after the head it was written in."""

    width = 0
    """The bits it was written in: 16 or 32."""

    bits = b""
    """The bytes it was written in, after its head."""


def keeping_the_written_bits(width, decoder):
    """cbor2's `decoder` of a float of `width` bits, its float carrying the
    bytes it was read from."""

    def decode(cbor_decoder):
        start = cbor_decoder.fp.tell()
        value = decoder(cbor_decoder)
        end = cbor_decoder.fp.tell()
        cbor_decoder.fp.seek(start)
        written = Written(value)
        written.width = width
        written.bits = cbor_decoder.fp.read(end - start)
        return written

    return decode


def notation(value):
    """What cbor2 read, in the notation the module's documentation says."""
    if value is cbor2._types.break_marker:
        return "break"
    if value is cbor2.undefined:
        return "undefined"
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, cbor2.CBORSimpleValue):
        return f"simple({value.value})"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, Written):
        return f"binary{value.width}({value.bits.hex()})=binary64({struct.pack('>d', value).hex()})"
    if isinstance(value, float):
        return f"binary64({struct.pack('>d', value).hex()})"
    if isinstance(value, bytes):
        return f"h'{value.hex()}'"
    if isinstance(value, str):
        return text_notation(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(notation(item) for item in value) + "]"
    if isinstance(value, Mapping):
        entries = sorted(f"{notation(key)}: {notation(item)}" for key, item in value.items())
        return "{" + ", ".join(entries) + "}"
    if isinstance(value, cbor2.CBORTag):
        return f"{value.tag}({notation(value.value)})"
    raise TypeError(f"cbor2 read a {type(value).__name__}, which the notation has no form for")


def answer(data):
    """What cbor2 makes of the first item of `data`, as a row says it."""
    stream = io.BytesIO(data)
    try:
        value = cbor2.CBORDecoder(stream).decode()
    except Exception as refusal:  # every refusal is recorded, by its class
        return f"refused {type(refusal).__name__}"
    return f"{stream.tell()} {notation(value)}"


class Generator:
    """Values, and their serialisations as a variant encoder writes them,
    from one seeded source of randomness."""

    def __init__(self, seed):
        self.random = random.Random(seed)

    def below(self, count):
        """A number from 0 to `count` - 1."""
        return self.random.randrange(count)

    def integer(self):
        """An integer of any argument and either sign, boundaries often."""
        if self.below(2):
            argument = BOUNDARIES[self.below(len(BOUNDARIES))]
        else:
            argument = self.random.getrandbits(64)
        return ("integer", -1 - argument if self.below(2) else argument)

    def float(self):
        """A double, by its bits: a boundary, a half's, a single's or any."""
        choice = self.below(4)
        if choice == 0:
            return ("float", FLOATS[self.below(len(FLOATS))])
        if choice == 1:
            return ("float", widened(self.random.getrandbits(16), HALF))
        if choice == 2:
            return ("float", widened(self.random.getrandbits(32), SINGLE))
        return ("float", self.random.getrandbits(64))

    def text(self):
        """Up to twelve characters, ASCII or any Unicode scalar value."""
        characters = []
        for _ in range(self.below(13)):
            if self.below(2):
                characters.append(chr(0x20 + self.below(0x5F)))
            else:
                point = self.below(0x110000 - 0x800)
                characters.append(chr(point + 0x800 if point >= 0xD800 else point))
        return ("text", "".join(characters))

    def leaf(self):
        """A value with no item inside it."""
        choice = self.below(9)
        if choice == 0:
            return self.integer()
        if choice == 1:
            return ("bytes", self.random.randbytes(self.below(40)))
        if choice == 2:
            return self.text()
        if choice == 3:
            return ("bool", bool(self.below(2)))
        if choice == 4:
            return ("null",)
        if choice == 5:
            return ("undefined",)
        if choice == 6:
            simple = self.below(256 - 12)
            return ("simple", simple if simple < 20 else simple + 12)
        return self.float()

    def value(self, depth=4):
        """A value, arrays, maps and tags nested up to `depth` deep, of at
        most `NODES` items in all (`generated` sets the budget)."""
        self.budget -= 1
        if depth == 0 or self.budget <= 0 or self.below(3) == 0:
            return self.leaf()
        choice = self.below(3)
        if choice == 0:
            return ("array", [self.value(depth - 1) for _ in range(self.below(6))])
        if choice == 1:
            pairs = []
            seen = set()
            for _ in range(self.below(6)):
                key = self.value(depth - 1)
                if identity(key) in seen:
                    continue
                seen.add(identity(key))
                pairs.append((key, self.value(depth - 1)))
            return ("map", pairs)
        return ("tag", TAGS[self.below(len(TAGS))], self.value(depth - 1))

    def generated(self):
        """A value of at most `NODES` items, nested up to four deep."""
        self.budget = NODES
        return self.value()

    def head(self, major, argument):
        """A head of `major` and `argument`, in a width that holds it."""
        widths = [(24, 1), (25, 2), (26, 4), (27, 8)]
        widths = [(information, size) for information, size in widths
                  if size == 8 or argument >> (8 * size) == 0]
        choice = self.below(len(widths) + (argument < 24))
        if choice == len(widths):
            return bytes([major << 5 | argument])
        information, size = widths[choice]
        return bytes([major << 5 | information]) + argument.to_bytes(size, "big")

    def written(self, value):
        """`value` in a serialisation chosen among those RFC 8949 allows
        an item of definite length."""
        kind = value[0]
        if kind == "integer":
            number = value[1]
            return self.head(1, -1 - number) if number < 0 else self.head(0, number)
        if kind == "bytes":
            return self.head(2, len(value[1])) + value[1]
        if kind == "text":
            encoded = value[1].encode("utf-8")
            return self.head(3, len(encoded)) + encoded
        if kind == "array":
            return self.head(4, len(value[1])) + b"".join(self.written(item) for item in value[1])
        if kind == "map":
            pairs = list(value[1])
            self.random.shuffle(pairs)
            return self.head(5, len(pairs)) + b"".join(
                self.written(key) + self.written(item) for key, item in pairs)
        if kind == "tag":
            return self.head(6, value[1]) + self.written(value[2])
        if kind == "bool":
            return bytes([0xF5 if value[1] else 0xF4])
        if kind == "null":
            return b"\xf6"
        if kind == "undefined":
            return b"\xf7"
        if kind == "simple":
            number = value[1]
            return bytes([0xE0 | number]) if number < 24 else bytes([0xF8, number])
        widths = [(0xF9, HALF, 2), (0xFA, SINGLE, 4)]
        held = [(head, narrowed(value[1], width), size) for head, width, size in widths]
        held = [(head, bits, size) for head, bits, size in held if bits is not None]
        held.append((0xFB, value[1], 8))
        head, bits, size = held[self.below(len(held))]
        return bytes([head]) + bits.to_bytes(size, "big")

    def broken(self, data):
        """`data` with one to three bytes changed, cut off or put in."""
        data = bytearray(data)
        for _ in range(1 + self.below(3)):
            at = self.below(len(data) + 1)
            how = self.below(3)
            if how == 0 and at < len(data):
                data[at] = self.below(256)
            elif how == 1:
                del data[at:]
            else:
                data.insert(at, self.below(256))
        return bytes(data)


def identity(value):
    """What tells `value` apart as a map key both to RFC 8949 section 5.6.1
    and to Python's equality, which cbor2's maps keep their keys by: two
    keys of one identity are never generated into one map."""
    kind = value[0]
    if kind == "integer":
        return ("number", value[1])
    if kind in ("bool", "simple"):
        return ("number", int(value[1]))
    if kind == "float":
        sign, number = decomposed(value[1], DOUBLE)
        if number[0] == "special":
            return ("special", sign if number[1] == 0 else None, number[1])
        m, e = number
        if m == 0:
            return ("number", 0)
        if e >= 0:
            return ("number", (-1) ** sign * (m << e))
        return ("fraction", sign, m, e) if m % (1 << -e) else ("number", (-1) ** sign * (m >> -e))
    if kind in ("bytes", "text"):
        return value
    if kind in ("null", "undefined"):
        return (kind,)
    if kind == "array":
        return ("array", tuple(identity(item) for item in value[1]))
    if kind == "map":
        return ("map", frozenset((identity(key), identity(item)) for key, item in value[1]))
    return ("tag", value[1], identity(value[2]))


def header(name, what):
    """The lines that open a file of rows."""
    return [
        f"# {name}: {what}",
        f"# Read by cbor2 {VERSION} (github.com/agronholm/cbor2, MIT) of {PACKAGE},",
        f"# its pure-Python decoder under CPython {platform.python_version()}, every tag read as",
        "# its generic CBORTag and each half and single with the bits it was written in;",
        f"# recorded {date.today().isoformat()} by make-fixtures.py beside this file, whose",
        "# documentation says how to record it again and what a row says.",
        "# input\tanswer",
    ]


def exhaustive():
    """The rows of every input of one and two bytes and of three bytes
    whose third is one of `THIRD`, each left out where it is its prefix's."""
    rows = []
    for first in range(256):
        one = bytes([first])
        first_answer = answer(one)
        rows.append((one, first_answer))
        for second in range(256):
            two = one + bytes([second])
            second_answer = answer(two)
            if second_answer != first_answer:
                rows.append((two, second_answer))
            for third in THIRD:
                three = two + bytes([third])
                third_answer = answer(three)
                if third_answer != second_answer:
                    rows.append((three, third_answer))
    return rows


def main():
    """Writes the four files into the directory the one argument names."""
    if version("cbor2") != VERSION:
        sys.exit(f"cbor2 {version('cbor2')} is not {PACKAGE}'s: change PACKAGE and VERSION")
    if cbor2.CBORDecoder is not cbor2._decoder.CBORDecoder:
        sys.exit("cbor2's C decoder is loaded: the recording is of its pure-Python decoder")
    cbor2._decoder.semantic_decoders.clear()
    special = cbor2._decoder.special_decoders
    special[25] = keeping_the_written_bits(16, special[25])
    special[26] = keeping_the_written_bits(32, special[26])
    directory = Path(sys.argv[1])
    generator = Generator(SEED)
    serialisations = [generator.written(generator.generated()) for _ in range(VALUES)]
    broken = [generator.broken(generator.written(generator.generated())) for _ in range(VALUES)]
    files = [
        ("exhaustive.tsv", "every input of one and two bytes, and of three of a spread",
         exhaustive()),
        ("serialisations.tsv", f"a serialisation of each of {VALUES} generated values",
         [(data, answer(data)) for data in serialisations]),
        ("broken.tsv", f"bytes broken from a serialisation of each of {VALUES} generated values",
         [(data, answer(data)) for data in broken]),
        ("differences.tsv", "an input of each difference the differential test names",
         [(bytes.fromhex(data), answer(bytes.fromhex(data))) for data in DIFFERENCES]),
    ]
    for name, what, rows in files:
        lines = header(name, what) + [f"{data.hex()}\t{said}" for data, said in rows]
        (directory / name).write_text("\n".join(lines) + "\n", encoding="ascii")


if __name__ == "__main__":
    main()

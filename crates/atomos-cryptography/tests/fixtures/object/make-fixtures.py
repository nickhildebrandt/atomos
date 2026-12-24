#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The object seal's known answers, made by an implementation of its own.

Run from the crate's directory:
`python3 -I tests/fixtures/object/make-fixtures.py > tests/fixtures/object/known.tsv`.

The frame is written here again from its definition (src/object.rs, the
module's documentation; the STREAM construction of Hoang, Reyhanitabar,
Rogaway and Vizar, CRYPTO 2015), not from atomos's code: each segment of
65536 bytes of the object -- the last from none to 65536, none only where
the object is empty -- sealed with AES-256-GCM under the object's key, its
16-byte tag after it, under a nonce that is the segment's number big-endian
in eleven bytes and then 1 for the last segment and 0 for every other.
AES-256-GCM is Python's `cryptography` package's; what the fixture checks
independently is the frame around it, and the cipher itself is held to
McGrew and Viega's published answers in the module's own tests.

The key is the bytes 0 to 31, and byte i of an object is i modulo 251. A row
is the object's length, then the SHA-256 of what it seals to, in lower-case
hexadecimal.
"""

import hashlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SEGMENT = 65536
"""How many bytes of the object a segment holds, the last excepted."""

LENGTHS = [0, 1, 33, SEGMENT - 1, SEGMENT, SEGMENT + 1, 2 * SEGMENT, 2 * SEGMENT + 1]
"""None, a byte, a few, and the lengths around one and two segments."""


def nonce(number: int, last: bool) -> bytes:
    """The segment's number in eleven bytes, then its flag."""
    return number.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def sealed(key: bytes, plain: bytes) -> bytes:
    """`plain` sealed as the frame says."""
    cipher = AESGCM(key)
    # An empty object is one empty segment; any other ends in a segment of
    # one byte or more.
    starts = list(range(0, len(plain), SEGMENT)) or [0]
    frame = b""
    for number, start in enumerate(starts):
        last = number == len(starts) - 1
        frame += cipher.encrypt(nonce(number, last), plain[start : start + SEGMENT], None)
    return frame


def main() -> None:
    key = bytes(range(32))
    print("# length\tSHA-256 of the sealed object (make-fixtures.py)")
    for length in LENGTHS:
        plain = bytes(index % 251 for index in range(length))
        print(f"{length}\t{hashlib.sha256(sealed(key, plain)).hexdigest()}")


main()

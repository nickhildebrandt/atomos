#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The I-Regexp grammar, made again from RFC 9485.

Run from the crate's directory, with the RFC's text as the RFC Editor
publishes it (<https://www.rfc-editor.org/rfc/rfc9485.txt>):

    python3 -I tests/fixtures/iregexp/make-fixtures.py rfc9485.txt

The text -- which begins with a byte order mark -- is checked against its
SHA-256, then section 3's Figure 1, its lines 139 to 175, is written to
`iregexp.abnf`, each line taken off the three columns of the RFC's page
margin (a blank line stays blank) and nothing else changed, after the note
of the licence the IETF Trust grants a Code Component under.
SHA256SUMS beside it pins what this writes.
"""

import hashlib
import sys
from pathlib import Path

DIGEST = "61e7addfe64e3b0fbff96619d067f3812aa9960cf9b87526d064c3fb3bfbe91f"
"""The SHA-256 of rfc9485.txt."""

FIGURE = range(139, 176)
"""The lines of Figure 1 in the RFC's text, counted from 1."""

MARGIN = "   "
"""The RFC's page margin, which begins each line of the figure."""

NOTE = (
    "; RFC 9485, \"I-Regexp: An Interoperable Regular Expression Format\",\n"
    "; section 3, Figure 1: the syntax of an I-Regexp, as the RFC prints it, each\n"
    "; line taken off its three columns of the RFC's page margin and nothing else\n"
    "; changed. A Code Component of the RFC, under the Revised BSD License of the\n"
    "; IETF Trust's Legal Provisions, section 4.e:\n"
    ";\n"
    "; Copyright (c) 2023 IETF Trust and the persons identified as authors of\n"
    "; the code. All rights reserved.\n"
    ";\n"
    "; Redistribution and use in source and binary forms, with or without\n"
    "; modification, are permitted provided that the following conditions are\n"
    "; met:\n"
    ";\n"
    "; - Redistributions of source code must retain the above copyright notice,\n"
    ";   this list of conditions and the following disclaimer.\n"
    ";\n"
    "; - Redistributions in binary form must reproduce the above copyright\n"
    ";   notice, this list of conditions and the following disclaimer in the\n"
    ";   documentation and/or other materials provided with the distribution.\n"
    ";\n"
    "; - Neither the name of Internet Society, IETF or IETF Trust, nor the names\n"
    ";   of specific contributors, may be used to endorse or promote products\n"
    ";   derived from this software without specific prior written permission.\n"
    ";\n"
    "; THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS \"AS\n"
    "; IS\" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,\n"
    "; THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR\n"
    "; PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR\n"
    "; CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,\n"
    "; EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,\n"
    "; PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR\n"
    "; PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF\n"
    "; LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING\n"
    "; NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS\n"
    "; SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.\n"
)
"""Where the grammar comes from, and the licence it is under."""


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: make-fixtures.py <rfc9485.txt>")
    data = Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        sys.exit(f"{sys.argv[1]} is not the RFC Editor's rfc9485.txt")
    text = data.decode("utf-8-sig").split("\n")
    figure = []
    for number in FIGURE:
        line = text[number - 1]
        if line and not line.startswith(MARGIN):
            sys.exit(f"line {number} of the RFC has no page margin")
        figure.append(line[len(MARGIN):] + "\n")
    made = NOTE + "\n" + "".join(figure)
    (Path(__file__).resolve().parent / "iregexp.abnf").write_bytes(made.encode("ascii"))


if __name__ == "__main__":
    main()

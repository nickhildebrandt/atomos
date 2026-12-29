#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""llhttp's cases of HTTP/1.1 messages, taken from its release v9.5.0.

Run from the crate's directory, with upstream's source of that release --
<https://github.com/nodejs/llhttp/archive/refs/tags/v9.5.0.tar.gz>,
SHA-256 ad335f5cad017e78d454cead4c9ad05c191cdfb6448c6516426819b6810430df,
the tag's commit 51a7cb1fbc1426ff4c3528d771e0563d3c9a17f7 -- unpacked:

    python3 -I tests/fixtures/llhttp/make-fixtures.py <llhttp-9.5.0>

Each file taken is checked against its SHA-256 in that release, then
written here: `LICENSE` as it is, and each case file of `test/request/` and
`test/response/` with every character beyond ASCII written as `\\u{HEX}`,
its code point in lower-case hexadecimal, and nothing else changed, so that
the repository's files stay ASCII (CONTRIBUTING.md section 1). Upstream's
case files hold no `\\u`, so that tests/llhttp.rs reads each such escape as
the character it stands for, before upstream's own escapes, and reads every
case as upstream's harness (`test/md-test.ts`) reads it. SHA256SUMS beside
them pins what this writes.

Taken: every case file that holds a case of the strict reader, the types
`request` and `response`. Left out: `finish.md`, `lenient-version.md` and
`pausing.md` of both, which hold none -- a reading ended by the caller, a
lenient reader's, and the strict reader's cases again with its pauses,
which atomos has no counterpart of -- and `test/url.md`, the cases of
llhttp's reader of a URL alone.

Taken on 2026-12-28.
"""

import hashlib
import sys
from pathlib import Path

UPSTREAM = {
    "LICENSE": "628168d68bb5a8a17e0bbefb3bd74e326e1edc20583d76f52f457c82c921867d",
    "test/request/connection.md": "b636eb8307ef510fbea658095e8067754c023cfa0079fa3689e92e2576bae7d5",
    "test/request/content-length.md": "2abc43fd03e065088e257c254a6c4be010eb00692986421693be6ffd4413c2c7",
    "test/request/invalid.md": "a52327639eea2704f07dff0a5e557a39582c2b88627f07452c58e186e120a866",
    "test/request/lenient-headers.md": "15954dcd89c8d2ef0152853e94cec4f8eb8e65be574008173af1534b589370b0",
    "test/request/lenient-header-value-relaxed.md": "72013f03b23ac87582e294648c91cad13bb5a9a350f9d73eeeff196723edd8ef",
    "test/request/method.md": "5f797f7e06a111f46a9d45dbb5220a8f7a5bcfe0e908421778dc69d9ccac6041",
    "test/request/pipelining.md": "8df1c96570df60c42fe9847091ee3079a48dd0062ae20da854ecde1ff102214c",
    "test/request/sample.md": "882618e494112fda8fa1acf4fee1a6effefb2d006b97b2c3d45ecb18c5347901",
    "test/request/transfer-encoding.md": "f79098f35f0231ef4f9083bbb38fa77fb8ccd9919425068fcb7b4e8abab3eecb",
    "test/request/uri.md": "95102eebcecdb3c1786f0d7c155bf1f00bc264c61f025a7e7548140757802a6e",
    "test/response/connection.md": "1f567470ff8d4c3dc4617182fd12abbd038c352cd40c53763a30a954be4cd7eb",
    "test/response/content-length.md": "dcba180a8b6cba30823d863278dea4cc924cfcb80165f9ef8e3d247398a7f7c2",
    "test/response/invalid.md": "2afcef73b43601b9f6abfeec6da560b8120ce6416b7d69075f2e90c724c26883",
    "test/response/pipelining.md": "4ae927b0cbe54b55535bebe8e4827c383eb0590fd0344e6370b3a2f60124f61d",
    "test/response/sample.md": "be1f22a4f6f4fcda3f8db6a89fbf833d8af1d2e09cde3fa8d6c255cb243e72c4",
    "test/response/transfer-encoding.md": "abfb9472c145e4489902318520eece9764d54fc15186596f8d084b70b0f467d0",
}


def ascii_text(text: str) -> str:
    """Every character beyond ASCII written as `\\u{HEX}`."""
    if "\\u" in text:
        sys.exit("an upstream case file holds \\u, which this escape needs free")
    return "".join(c if ord(c) < 0x80 else "\\u{%x}" % ord(c) for c in text)


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("usage: make-fixtures.py <llhttp-9.5.0>")
    source = Path(sys.argv[1])
    here = Path(__file__).resolve().parent
    sums = []
    for name, digest in sorted(UPSTREAM.items()):
        data = (source / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            sys.exit(f"{name} is not the file of llhttp v9.5.0")
        if name == "LICENSE":
            written, out = data, here / "LICENSE"
        else:
            written = ascii_text(data.decode("utf-8")).encode("ascii")
            out = here / Path(name).relative_to("test")
        out.parent.mkdir(exist_ok=True)
        out.write_bytes(written)
        sums.append(f"{hashlib.sha256(written).hexdigest()}  {out.relative_to(here)}\n")
    (here / "SHA256SUMS").write_text("".join(sorted(sums, key=lambda line: line[66:])))


main()

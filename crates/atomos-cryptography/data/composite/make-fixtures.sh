#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# RFC 10073's known answers for COMPSIG-MLDSA87-ECDSA-P384-SHA512 (its
# Appendix E, tcId `id-MLDSA87-ECDSA-P384-SHA512`), from the unwrapped copy
# the RFC cites as [TestVectors]: lamps-wg/draft-composite-sigs, file
# src/testvectors.json, at the commit the RFC names, f0627ab (2026-01-07),
# which is also the newest to change the file. The Appendix of the RFC
# carries the same bytes, word-wrapped. Run by hand; the file it writes is
# committed: `src/signature.rs`'s tests verify its signatures with its
# public key and derive that key from its private key, and atomos-openssl's
# `src/raw/sign.rs` tests do so for ML-DSA-87's half. Nothing builds or runs
# this.
#
# One field a line: its name, a space, its value in base64, as the vectors
# write it -- the message `m` and the context `ctx` all of the vectors
# share, then the test's public key `pk`, private key `sk` (the ML-DSA seed,
# then the P-384 ECPrivateKey without its public key), the signature over
# `m` with the empty context `s` and the one with `ctx`, `sWithContext`,
# and the test's self-signed certificate `x5c`, whose SubjectPublicKeyInfo
# is the composite key's as RFC 10073 section 5 writes it.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
commit="f0627ab34acfe1aee0abce4bee91ed2b577eab76"
url="https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/$commit/src/testvectors.json"
curl -fsS "$url" | python3 -I -c '
import json, sys
vectors = json.load(sys.stdin)
(test,) = [t for t in vectors["tests"] if t["tcId"] == "id-MLDSA87-ECDSA-P384-SHA512"]
print("m", vectors["m"])
print("ctx", vectors["ctx"])
for field in ("pk", "sk", "s", "sWithContext", "x5c"):
    print(field, test[field])
' > "$here/id-MLDSA87-ECDSA-P384-SHA512.txt"

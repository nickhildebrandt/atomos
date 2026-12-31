# Attribution

This crate, atomos's non-cryptographic checksums and hashes, is atomos's
own. Its files were written for atomos (`[package.metadata.atomos.origin]`
says `own`):

- The CRCs, `src/lib.rs` and its tests, came in as `atomos-crc` with commit
  320ca04b0d5 of 2026-12-21, the Image Viewer's first slice of edits.
- FNV-1a, `src/fnv.rs`, stood in `atomos-cargo`, also written for atomos.
  Commit 6302e87f337 of 2026-12-27 moved it beside the CRCs.
- Commit b9a790ef2f9 of 2026-12-29 renamed the crate `atomos-checksum`.

What the files compute is restated from the standards that define it:

- IEEE 802.3's CRC-32;
- RFC 7143's CRC-32C (Castagnoli's polynomial);
- ITU-T V.41's CRC-16, as ECMA-167 checks a descriptor's tag with it;
- slicing by eight, after Kounavis and Berry (2005);
- FNV-1a's offset bases and primes, from the IETF draft
  draft-eastlake-fnv, "The FNV Non-Cryptographic Hash Algorithm".

None of this is copied as code. The tables are made by the compiler from
the polynomial. The crate names no other project, holds no code of any
other project, and links nothing but the Rust standard library.

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`).

It is a shared part: `atomos-syscall-process`, itself offered so, names a
file it moves across file systems by its FNV-1a. The GPL, version 2, takes
in MIT, not Apache-2.0 (the owner's decision D-20261230-0011-4; CONTRIBUTING
§11, "A shared part offered under MIT as well"). The coordinator chose this
part on 2026-12-31.

Before the offer, every file's origin was read, file by file
(D-20261230-0011-3), as above.

    Copyright (c) The atomos authors

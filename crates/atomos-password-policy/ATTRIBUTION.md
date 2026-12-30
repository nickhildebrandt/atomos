# Attribution

The lists of compromised passwords this crate ships -- `data/common`,
`data/extensive` and `data/extensive-standard` (decision 0270, roadmap
M6.28 and M6.30) -- are built from three lists of passwords published by
others. The crate's code is atomos's own, under Apache-2.0; nothing of the
lists' text is in it.

## What the lists are made of

The lists hold no password. Each holds the first 48 bits of the SHA-256 of
each password of its sources that has 8 to 120 characters -- 15 to 120 for
`data/extensive-standard` -- in its normal form (NFKC), each once: a
fingerprint that says whether a password is on the list and cannot be read
back into one. `data/sources.tsv` records each list as it was downloaded,
by its SHA-256 and its address at a fixed revision, and each list built
from them; the ignored test `the_shipped_lists_are_built_from_their_sources`
of `tests/shipped.rs` builds them again from the downloaded lists and
compares. A fourth list, the one `held-out` in the record, is read by that
test alone, to count how often real passwords no source holds are found:
nothing of it is in any list.

## The lists

All are taken as **SecLists** carries them (repository
<https://github.com/danielmiessler/SecLists>, revision
`d3d6b5508b08e469e2e59560e6251b9f0fbf10f3`), a collection licensed under the
MIT License, Copyright (c) 2018 Daniel Miessler:

- `Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt`:
  the million most frequent passwords of the ten million that Mark Burnett
  gathered from public leaks and published in 2015 (`data/common`,
  `data/extensive`, `data/extensive-standard`).
- `Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt`: the
  hundred thousand most frequent passwords that the United Kingdom's
  National Cyber Security Centre published in 2019, taken from Troy Hunt's
  Pwned Passwords of Have I Been Pwned (all three).
- `Passwords/Common-Credentials/Pwdb_top-10000000.txt`: the ten million
  most frequent passwords of a thousand million leaked credentials, which
  Ata Hakcil's Pwdb-Public published in 2020 (<https://github.com/ignis-sec/Pwdb-Public>,
  MIT License, its notice below) (`data/extensive`,
  `data/extensive-standard`).
- `Passwords/Common-Credentials/xato-net-10-million-passwords.txt`: Mark
  Burnett's whole list, held out: read by the test alone.

Their authors and publishers are named here as the origin only; none of
them endorses atomos.

## The MIT License, as SecLists carries it

```text
MIT License

Copyright (c) 2018 Daniel Miessler

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## The MIT License, as Pwdb-Public carries it

```text
MIT License

Copyright (c) 2020 Ata Hakçıl

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## RFC 3454's tables, for SASLprep

`data/rfc3454/tables.txt` holds the tables of RFC 3454, "Preparation of
Internationalized Strings ("stringprep")" (P. Hoffman and M. Blanchet,
December 2002), that RFC 4013's SASLprep profile reads -- appendices A.1,
B.1, C.1.2 to C.9, D.1 and D.2, as the RFC writes them, copied from
<https://www.rfc-editor.org/rfc/rfc3454.txt> on 2026-12-27 for
`src/preparation.rs`, which prepares a PDF document's password (roadmap
M22.189). Copyright (C) The Internet Society (2002). All Rights Reserved.
The file carries the RFC's Full Copyright Statement, under which it may be
copied provided that notice is kept with it.

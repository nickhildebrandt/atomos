# Attribution

The list of compromised passwords this crate ships, `data/blocklist`
(decision 0270), is built from two lists of passwords published by others.
The crate's code is atomos's own, under Apache-2.0; nothing of the lists'
text is in it.

## What the list is made of

`data/blocklist` holds no password. It holds the first 48 bits of the
SHA-256 of each password of the two lists that has 8 to 120 characters, in
its normal form (NFKC), each once: a fingerprint that says whether a
password is on the list and cannot be read back into one.
`data/blocklist-sources.tsv` records each list as it was downloaded, by its
SHA-256 and its address at a fixed revision, and the list built from them;
the ignored test `the_shipped_list_is_built_from_its_sources` of
`tests/shipped.rs` builds it again from the downloaded lists and compares.

## The lists

Both are taken as **SecLists** carries them (repository
<https://github.com/danielmiessler/SecLists>, revision
`3075205c4515516f99ce22eddb2271a2ff4dd609`), a collection licensed under the
MIT License, Copyright (c) 2018 Daniel Miessler:

- `Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt`:
  the million most frequent passwords of the ten million that Mark Burnett
  gathered from public leaks and published in 2015.
- `Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt`: the
  hundred thousand most frequent passwords that the United Kingdom's
  National Cyber Security Centre published in 2019, taken from Troy Hunt's
  Pwned Passwords of Have I Been Pwned.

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

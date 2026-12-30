# Attribution

This crate, atomos's one reader of command lines, is atomos's own: every
file was written for atomos (`[package.metadata.atomos.origin]` says
`own`), and no code of any other project is in it.

What it reproduces of others is behaviour and the words a program must say
to be told apart from no other: `src/scan.rs` reads an argument vector as
the GNU C Library's `getopt_long(3)` does (glibc 2.41, `posix/getopt.c`,
read for its behaviour), and writes its six diagnostics in glibc's words,
byte for byte, as every GNU program prints them -- short functional
phrases such as `invalid option -- 'x'`; `src/help.rs` lays `--help` out
in the GNU Coding Standards' layout as coreutils writes it; and
`src/completion.rs` writes the completion scripts bash, zsh and fish load,
each in the form its shell documents. `src/value.rs`'s `argmatch` finds a
word in a closed list as gnulib's `argmatch` does (a word whole, else a
prefix of one value's words), `src/reader.rs`'s `quoted` quotes a word as
gnulib's `quote` does in the C locale, and its refusals of a value say
coreutils' and gnulib's short phrases (`invalid argument`, `ambiguous
argument`, `Valid arguments are:`); gnulib, under GPL-3.0-or-later, was
read for that behaviour alone, and each function is written anew in Rust,
none of gnulib's C taken. The tests ask glibc, util-linux's
`getopt(1)`, coreutils and the shells on the machine they run on as
oracles, and carry none of them.

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`): it is a shared part
the atomos Shell, conveyed under GPL-2.0-only, links, and the GPL, version
2, takes in MIT, not Apache-2.0 (the owner's decision D-20261230-0011-4;
CONTRIBUTING §11, "A shared part offered under MIT as well"). Before the
offer, every file's origin was read, file by file (D-20261230-0011-3), as
above.

    Copyright (c) The atomos authors

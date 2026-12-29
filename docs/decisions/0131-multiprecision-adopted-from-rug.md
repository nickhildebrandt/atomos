# 0131 -- The Calculator's numbers are atomos's own crate, adopted from `rug`, on Debian's GMP, MPFR and MPC

**Date:** 2026-12-20 · **Status:** amended; accepted (the owner's, by voice,
2026-12-20: "rug adopted into the monorepo, trimmed for the Calculator, MPFR
stays the engine") · **Paragraphs:** §3, §4, §5, §7, §11, §15 · **Amends:**
[decision 0106](0106-the-calculator-counts-with-mpfr.md) · [measurement
0119](../measurements/0119-the-adopted-multiprecision-crate.md) · **Amended
by:** [0300](0300-the-exit-from-debian.md) (2026-12-23: GMP, MPFR and MPC
are atomos's builds of their releases)

> **Amended 2026-12-23** by [decision 0300](0300-the-exit-from-debian.md)
> (the owner, voice, 02:06): GMP, MPFR and MPC are atomos's builds of
> their projects' official releases, unpatched, linked dynamically;
> "Debian's" reads "atomos's build". A newer MPC is taken when GNU
> publishes it, not when Debian packages it (the recipe list names MPC
> 1.4.1). The hand-written declarations of `src/raw.rs` are held to the
> headers of atomos's build, for amd64 alone, and the test that ties them
> to the headers changes in the commit that switches the build (roadmap
> M24.18). Until then they stay Debian 13's, as written below.

## Context

Decision 0106 chose GNU MPFR and MPC, with GMP under them, for the
Calculator's numbers, and reached them through `rug` 1.28.1 and
`gmp-mpfr-sys` 1.6.8. That choice of engine stands: measurement 0102 found
no library written in Rust as exact, as complete and as fast. The way to it
had four costs:

- **A pin no one could move.** `rug` 1.29 and later need `gmp-mpfr-sys`
  1.7, which requires MPC 1.4; Debian 13 has MPC 1.3.1. The Calculator was
  held to a release of 2025 until Debian moves.
- **A build that runs a C compiler.** `gmp-mpfr-sys`'s build script, 1,410
  lines, compiles and runs three probe programs with the system's C compiler
  to read the libraries' versions and type sizes.
- **`unsafe` outside the project's reach.** `rug` is 65,425 lines, with
  `unsafe` written 1,117 times, and `gmp-mpfr-sys` 5,055 more: CONTRIBUTING
  §3 holds atomos's own `unsafe` to named modules with named preconditions,
  and none of it applied there.
- **Two LGPL grants** in `deny.toml`, the only ones, for two crates of
  which the Calculator used a small part: the adopted crate's public
  surface is 108 functions.

The owner decided on 2026-12-20 that both crates are adopted into the
monorepo as atomos's own code ("adopted code is ours": held to every rule,
its provenance honest, its upstream watched), trimmed to what the
Calculator uses, restructured to the project's standards, linking Debian's
libraries and never building them, with the unsafe FFI in one named
boundary crate.

## Decision

**`atomos-multiprecision` is the fourth crate CONTRIBUTING §3 lets say
`unsafe`, and inside it only `src/raw.rs`.** It is GPL-3.0-or-later, the
licence of the one crate that links it, `atomos-calculator-model`. `rug`,
`gmp-mpfr-sys`, `az`, `libm` and their LGPL grants leave the workspace.

1. **What it links, and how.** `libgmp.so.10`, `libmpfr.so.6` and
   `libmpc.so.3` by name (`#[link]`, so `DT_NEEDED`), GMP's functions under
   the names `gmp.h` gives its macros (`__gmpz_add` for `mpz_add`). There
   is no build script, no `cc` and no `bindgen`: the declarations --
   `raw`'s `extern` blocks, one for each library -- and the four
   structures are written by hand from `gmp.h`, `mpfr.h` and
   `mpc.h` for Debian's amd64, where a limb is a `c_ulong`, an exponent a
   `c_long` and a precision a `c_long`. The tests of MP-1 hold the
   structures' sizes and fields and the libraries' major versions to that.
   Atomos builds for amd64 alone; a 32-bit port would declare them again.
2. **One file holds the `unsafe` code.** The crate root says
   `#![deny(unsafe_code)]`; `raw.rs` lifts it once. Every function there
   makes the foreign calls of one operation -- one call, or a few whose
   precondition is theirs together: a value made and set, a text measured
   and written, a fraction's parts set and then put in lowest terms -- and
   is safe to call; nothing is `pub unsafe fn`. Each `// SAFETY:` comment
   names the preconditions it relies on, MP-1 to MP-9, defined in the
   module's documentation, each with a test that names it: the layouts and
   the ABI; a value initialised once and cleared once, a rational or
   complex number only through its members; a precision of at least one
   bit; an operation in place passing one pointer for both operands; no
   zero divisor ever reaching GMP, which raises `SIGFPE` -- refused by the
   safe modules in their own words and asserted again before each call that
   divides; a text read to its NUL and written into a zero-filled buffer of
   the size the manual asks; an exponent asked only of a regular float;
   `Send` and `Sync`, as each value owns its limbs and MPFR keeps its state
   per thread, which a thread's first float checks of the library's build
   (`mpfr_buildopt_tls_p`, `mpfr_buildopt_sharedcache_p`) and refuses to go
   on without -- and a thread's caches freed as it ends
   (`mpfr_free_cache2`), which `rug` left to its user and the Calculator
   never did, so that every thread that ended leaked them (measurement
   0119: 94 KB over the 21,481 evaluations); a rational always in its
   lowest terms. GMP ends the process where a size overflows what its
   structure counts -- by `SIGFPE`, aborting only if that returns -- and
   aborts it where memory runs out: stated, not hidden, and bounded by the
   engine's budget as before (the amendment of 2026-12-25 names each
   end).
3. **Two kinds of arithmetic, said by the types.** `Integer` and
   `Rational` are exact and have the operators of the standard library, of
   its semantics: `/` truncates, `%` takes the dividend's sign, a zero
   divisor, a zero denominator and the reciprocal of zero panic as an
   integer division by zero does, and a radix outside 2 to 36 panics as
   `from_str_radix` does. `Float` and `Complex` round: every operation
   names the precision of its result, rounding to the nearest, ties to
   even, once. There is no lazy "incomplete" value as in `rug`, so there is
   no operation whose precision is decided later by an assignment.
4. **Exact operands instead of mixed functions.** `rug` reached
   `mpfr_add_ui`, `mpfr_div_si`, `mpfr_ui_div`, `mpfr_pow_z` and their kin
   from operators with primitive operands. `From` makes a float of an `i32`,
   `i64`, `u32`, `u64`, `f32` or `f64` exactly, at the precision that holds
   its type (32, 64, 32, 64, 24, 53 bits), and the general function takes
   it: since MPFR rounds every function correctly, the result is the same
   to the bit, which a property test holds over 2,000 cases against the
   mixed functions themselves, a zero integer among them. The one
   exception is the sign of a zero result made with a zero integer: MPFR
   takes a zero integer as having no sign, `From` makes it +0, so
   `mpfr_add_ui(-0, 0)` is -0 where `-0 + +0` is +0, and
   `mpfr_ui_sub(0, +0)` is -0 where `+0 - +0` is +0 (a test holds both).
   Keeping the mixed functions for this alone would bring back the
   operators of two operand types that this item removes; the Calculator
   is not touched by it, as its integer operands are never zero. Where MPC's mixed functions treat the
   special values part by part -- `mpc_mul_si`, `mpc_mul_fr`, `mpc_div_ui`,
   `mpc_pow_si`, `mpc_pow_fr` -- they are kept, as they differ from the
   general product. The reciprocal of a complex number is MPC's quotient of
   one, which `mpc_ui_div` and `mpc_fr_div` both are (a test holds the
   three equal).
5. **Texts are read twice: their alphabet here, their form by the
   library.** `Integer::read` takes one `+` off, which GMP does not read,
   and lets through letters and digits alone, which GMP's white space and
   a second sign are not; GMP then reads the digits of the radix.
   `Float::read` lets through hexadecimal digits, the point, `@` and the
   signs, or `@inf@` and `@nan@`; `mpfr_strtofr` then reads the form and
   must read all of the text. So no form of the libraries' own -- a `0x`
   prefix, a binary exponent after `p`, the locale's decimal comma, `inf`
   without its `@` -- is ever taken. The fuzz target
   `read_multiprecision_numbers` reads all three kinds.
6. **The store's text of a float is `Float::to_hexadecimal`:** `0` or `-0`,
   `@Inf@`, `@NaN@`, or MPFR's hexadecimal digits with the point after the
   first and the exponent of sixteen after `@` (`-1.8@1` is -24), as many
   digits as `mpfr_get_str_ndigits` says read back exactly at the float's
   precision. It is not `rug`'s text, and no translation reads the old one
   (no compatibility before 1.0).
7. **The upstream is watched, as all adopted code is.** The crate is
   adopted code in [decision 0125](0125-atomos-syscall.md)'s sense, and is
   watched by its one mechanism: two rows of `ci/adopted.tsv`, one per
   upstream crate, say the version taken (`rug` 1.28.1, `gmp-mpfr-sys`
   1.6.8) and the version followed with its `.crate`'s SHA-256, and
   `ci/adopted/rug.sha256` and `ci/adopted/gmp-mpfr-sys.sha256` the 15
   files the adoption took meaning from, which `ATTRIBUTION.md` names; a
   crate may adopt from more than one upstream, and the `deps` stage
   (`cargo xtask adopted check`) holds its `ATTRIBUTION.md` to the files
   of them all. The `deps` stage fails on
   a later release that changes one of those files until it is read, what
   applies is taken over by hand and the version followed moved on, and
   `cargo audit` fails on an advisory against the version followed
   (*changed 2026-12-22 with [decision 0125](0125-atomos-syscall.md) §6*:
   a later release is a dated work item of a scheduled job, no failure of
   the stage; an advisory still fails it). `rug`
   1.29.0 and 1.30.0 and `gmp-mpfr-sys` 1.7.0 and 1.7.1 were read on
   2026-12-20 -- casts renamed, MPC 1.4's `exp2`, `exp10` and `log2`
   (Debian 13 has MPC 1.3.1), operators of the `Mini` types, the
   copyright's years -- with nothing to take over, so the code follows
   `rug` 1.30.0 and `gmp-mpfr-sys` 1.7.1. *Amended 2026-12-24* (block
   originmanifest, roadmap M0.377; [decision 0125](0125-atomos-syscall.md)'s
   amendment of that day): `ci/adopted.tsv` is deleted and `cargo xtask
   adopted check` with it; the two upstreams are declared in the crate's
   manifest, `[package.metadata.atomos.origin]`, and stage 1's rule
   C-ORIGIN-1 holds `ATTRIBUTION.md` to them and to the `.sha256` files.

## Consequences

- The pin of decision 0106 goes: nothing ties the Calculator to a release
  of `rug`. Moving to MPC 1.4 when Debian does is a matter of declaring the
  functions wanted.
- Building the Calculator runs no C compiler and no probe; it still needs
  `libgmp-dev`, `libmpfr-dev` and `libmpc-dev`, for the unversioned links
  `libmpfr.so` and `libmpc.so` the linker resolves `-lmpfr` and `-lmpc`
  through, which `ci/host-setup.sh` installs as before.
- The Calculator's results are the same to the bit: 21,481 expressions --
  the equation rows, the GNOME test rows, every function over 20 arguments
  at 2 to 2,000 bits in three angle units, the units, the bases and 1,500
  random ones -- give the same exact values, signs of zero, precisions and
  errors before and after (measurement 0119), and the 804 equation rows
  pass as before. One row in twelve of that set stays in the tree with
  `rug`'s own results as a golden (`tests/multiprecision.rs` of the
  model), which every tier runs again.
- The workspace has 56 crates; `deny.toml` has no LGPL grant left.
- 4,685 lines of atomos code, tests included (1,546 of them `raw.rs`
  without its tests), stand for the 70,480 of `rug` and `gmp-mpfr-sys`;
  every line is covered by tests that assert, and memcheck finds no error
  and nothing lost in any of the crate's test binaries.

## Alternatives

- **Keep `rug` and `gmp-mpfr-sys` as dependencies** (decision 0106): the
  pin, the C compiler at build time, `unsafe` outside §3's reach and two
  LGPL grants, for 108 functions' worth of 65,425 lines.
- **A fork under `forks/`, kept as published but for a diff** (decision
  0112's kind, as `calloop` was; decision 0149 ended the kind): all of `rug` would stay, its probes and its
  `unsafe` with it; a fork changes what upstream wrote, not what the
  project needs of it.
- **Declarations generated by `bindgen` at build time**: a second program
  the build runs (libclang), for four structures and the functions
  `raw` declares, whose ABI the tests hold anyway.
- **A library in Rust alone**: measurement 0102 -- none is as exact, as
  complete and as fast.
- **Two crates, a `-sys` crate of the declarations and a safe one over
  it**: the boundary would be the crate's edge instead of a module's, and
  §3's check would allow a second module; one crate whose `raw` module is
  the only `unsafe` is the graphics crate's shape (decision 0113), and
  nothing else links the declarations.

## Amendment of 2026-12-23: totality, the accuracy statement and an independent oracle

An adversarial reading (archreview-r23 R23-2, archreview-r32 R32-15; roadmap
M12.92) found the `unsafe` layer sound and five things to put right in
the crate and its tests:

- **The sized integer operations are total.** `Integer::power`,
  `natural_power`, `factorial`, `binomial`, `shifted_left` (which replaces
  the `<<` operator) and `Rational::power` answer `None` where their
  result could take more than `Integer::MOST_BITS`, 2^32 bits: each bounds
  its result from its operands before the call (`bits(base) * exponent`,
  `n * bits(n)` for `n!`, `k * bits(|n| + k)` for a binomial
  coefficient), so that no caller reaches GMP's abort, which item 2 had
  left to the caller. An exponent of a bounded type alone could not do
  it: the result's size is the base's times the exponent, so the bound is
  the operation's, and the type that carries it is its `Option`, as the
  primitive integers' `checked_pow` and `checked_shl` carry theirs. A
  float's precision needs no such bound: a `u32` is far below MPFR's
  largest precision (MP-3), and the memory a float of it takes is the
  caller's to bound, as a vector's is.
- **No silent range.** `Float::read` refuses a text that names a finite
  number other than zero beyond MPFR's exponent range
  (`Error::FloatRange`), which it read as an infinity or as zero; a
  worksheet's damaged value no longer loads as zero.
- **The accuracy statement** (CONTRIBUTING §7): every function of
  `Float` and `Complex` that returns a number says in its first paragraph
  whether it is exact or correctly rounded, held by a conformance rule
  over `ci/accuracy.tsv`. Every function of the crate is correctly
  rounded, as MPFR and MPC state theirs; MPFR's ternary value is not
  handed out, as no caller needs to know a result is exact -- the
  Calculator's logarithm decides exactness from its operands themselves.
- **An oracle independent of MPFR and MPC.** Beside `rug`'s golden of
  the model and MPFR's mixed functions, a table of correctly rounded
  values written by mpmath -- pure Python, no MPFR in it -- at 1 to
  65,536 bits, with exact cases by exact arithmetic and the special
  values from ISO C99's annexes F and G, is held to the bit
  (`tests/rounding.rs`); its oracle test runs mpmath again in the
  mechanism stage. A generic property in the shape of MPFR's
  `tests/tgeneric.c` holds every function's result at `p` bits to its
  result at `p + 20` rounded, and a fuzz target
  (`combine_multiprecision_numbers`) holds arithmetic invariants.
- **Trimmed again**: `Float::infinity`, `Float::nan` and `Complex::new`,
  which had no caller outside tests, are gone with `mpfr_set_inf` and
  `mpfr_set_nan`; `mpfr_log10` (the Calculator's logarithm to the base
  ten) and `mpfr_can_round` (Ziv's test, `Float::decides_rounding`) are
  declared.

## Amendment of 2026-12-25: the ends GMP makes, one shift, every operation tested, and Ziv's test at one bit

A third adversarial reading (archreview-r43 R43-10, archreview-r53 R53-11,
archreview-r65 R65-11; roadmap M12.100) found three things to put right,
and the widened fuzz target a fourth:

- **Each end named as GMP makes it.** Where an integer would outgrow the
  sizes `mpz_t` counts in (2^31 limbs, 2^37 bits), GMP 6.3.0 raises
  `SIGFPE` (`mpz/realloc.c`'s `MPZ_OVERFLOW`, `errno.c`'s
  `__gmp_exception`), which ends the process, and aborts only if the
  signal returns; where memory runs out, its default allocator prints a
  line and aborts (`memory.c`). Item 2 and the crate's documentation said
  "aborts" for both; a probe of `natural_power(u32::MAX, u32::MAX)` on a
  base before the sized operations were bounded ended with status 136,
  `128 + SIGFPE`. Every sized entry -- `Integer::power`,
  `natural_power`, `factorial`, `binomial` and `Rational::power` --
  refuses such a result before GMP is called, held by a test of each at
  its largest operands.
- **One shift.** `Integer::shifted_left` had no caller but tests; it is
  gone. `Integer::power_of_two` and the product make every shifted value,
  and `2^u32::MAX` is within `Integer::MOST_BITS`, so it needs no refusal.
  The prose names the declarations by `raw`'s `extern` blocks rather than
  by a count no check holds.
- **Every operation tested.** The arithmetic fuzz target reaches every
  public operation the Calculator calls, `Integer` and `Rational` among
  them; the reading target reaches past the alphabet's check to the
  exponent range's refusal, with seeds at the range's ends and a
  dictionary; Ziv's test, `Float::decides_rounding`, has a table of its
  own derived from `mpfr_can_round`'s definition (MPFR's manual, section
  5.15) with both answers about `err = p + 1`; and the independent table
  of `tests/rounding.rs` holds integers and fractions too, written by
  Python's `int` and `Fraction`, each block citing the GMP `tests/mpz`
  program it mirrors.
- **Ziv's test at one bit.** At a precision of one bit MPFR 4.2.2's
  `mpfr_can_round`, asked with `MPFR_RNDN` for both directions, answers
  against its definition both ways: that `1.25` within a half decides its
  rounding, where the interval's ends `0.75` and `1.75` round apart, and
  that no power of two within any error does. A unit test of `raw` pins
  those answers as MPFR gives them, so that an MPFR which answers by the
  definition shows the override can go. At two and three bits it answered
  by the definition on every case probed. The Calculator's least
  precision is one bit, and its logarithm loops on the test.
  `Float::decides_rounding` answers to one bit by the definition -- the
  approximation scaled exactly to the exponent zero, both ends of the
  interval rounded and compared, exact at two bits more, so that as
  MPFR's test it assumes an unbounded exponent range -- and asks MPFR at
  two bits and more; the table holds nine rows at one bit, two of them at
  the exponent range's ends.
## Amendment of 2026-12-27: MPC's inverse sine on the unit hyperbola, and the exponent range (MP-10)

The rounding property killed a gate's whole run on 2026-12-26 by the
kernel's out-of-memory killer, at 214 GiB of one process (roadmap
M12.112). The input, found again on a build VM under an address-space
bound, is `asinh(3/4 - 5/4 i)` at 248 bits: `mpc_asinh(w)` is
`-i mpc_asin(iw)`, and `mpc_asin` of `5/4 + 3/4 i`, a point of the unit
hyperbola `x^2 - y^2 = 1`, raises its working precision by half each round
without end, as the real part of `1 - z^2` is zero at every precision and
its loop goes to the next round on a zero (`src/asin.c`, "if Re(z1) = 0,
we can't determine the relative error"; 4 GiB in four seconds, the stack
`mpc_asin` -> `mpc_sqr` -> `mpfr_mul` at the allocation GMP refused). It
is so in MPC 1.3.1, the one linked, in MPC 1.4.1, the newest release and
the one decision 0300's recipes name, and on upstream's main branch --
read on 2026-12-27 from its GitHub mirror, which took INRIA's main branch
in on 2026-06-12, its `src/asin.c` byte for byte 1.4.1's: a defect not
known upstream, written down for the owner to report, never patched here.
`mpc_acos` calls `mpc_asin` and `mpc_acosh` calls `mpc_acos`, so the four
inverse functions meet it; a sweep of every complex function over the
Gaussian dyadic rationals `(a + bi) 2^e`, `|a|, |b| <= 24`, at 2, 7, 53
and 248 bits found no other loop without end. Operands whose parts lie far
apart, which that sweep does not draw, make MPC's working precision grow
with their distance -- bounded, though not by the precisions alone:
`asin(-1 + 2^-N i)` at 64 bits took 0.8 s at `N = 10^5` and 39 s at
`N = 10^6` (the block's review), in one call no cancel flag reaches. That
cost is not this amendment's: measurement 0233 bounds only the tangent, and
the bound on a complex function's operand whose parts lie far apart is
roadmap M12.108's, the block mpbounds', which the coordinator takes up
again; until it is built REQ-NUM-8 is not met for the inverse sine family,
as the specification says.

- **The points are taken before MPC is called.** For two dyadic
  rationals `(|x| - |y|)(|x| + |y|) = 1` holds only where both factors are
  powers of two, so the points are `|x| = 2^(k-1) + 2^(-k-1)`,
  `|y| = 2^(k-1) - 2^(-k-1)`, `k >= 1`, told exactly from the floats
  themselves. There `Re asin z = sgn(x) acos(-4^-k) / 2` and
  `Im asin z = sgn(y) acosh(4^k) / 2` (Abramowitz and Stegun 4.4.37 with
  the double angle), one call of MPFR a part, so each part is correctly
  rounded as before; the inverse cosine's real part for a negative `x`,
  `pi - acos(4^-k) / 2`, is rounded by a loop of Ziv's of the crate's own,
  which ends as the value is no dyadic rational. The crate's module
  `hyperbola` holds it; the table of correctly rounded values holds the
  found input and its class by mpmath, and the Calculator answers each of
  the four within a second in a bounded process.
- **MP-10.** `4^k` lies beyond MPFR's default exponent range from
  `k = 2^29` on, which a float of that range can name. The one function of
  `raw` that makes it widens the range to MPFR's greatest for its two
  calls and sets it back before it returns, as MPC widens it around its own
  loops: a precondition of its own, held by a test, its two inverse
  functions and the range's six declared in `raw`'s `extern` blocks.
- **The property test runs in a bounded process of its own**
  (`atomos_testkit::address_space`): this binary started again for the
  property alone, its address space 512 MiB beyond what it maps, each case
  written to a file before it runs. A loop without end now ends that
  process within a second, and the test says the case it began last.
  The table of correctly rounded values runs so too, as it holds the
  inputs on which MPC's loop never ends.
- **MPC's logarithm misrounds, found by the same hunt.** Three of about
  350,000 cases of the property, at 2, 5 and 20 bits: MPC 1.3.1 and 1.4.1
  give the real part of `ln(1/32 + 2035/2048 i)` at 2 bits as `-0x2p-8`,
  where `ln` of the modulus, `-0.0058736...`, rounds to `-0x1.8p-8`; the
  first loop of `src/log.c`, which its comment calls "fast, but unsafe",
  upstream removed and put back in 2024-09. The table holds the input as a
  known row, which the crate still misses, and the Accuracy lines of the
  logarithm say so, until roadmap M12.113 takes the real part by a way of
  the crate's own.
- **For the owner's reports upstream**, never sent by atomos: (1)
  `mpc_asin` never ends on the unit hyperbola `x^2 - y^2 = 1`, for example
  `mpc_asin(5/4 + 3/4 i)` at any precision, MPC 1.3.1, 1.4.1 and main:
  `src/asin.c` goes to its next round while `Re(1 - z^2)` is zero, which it
  is exactly there; (2) `mpc_log(1/32 + 2035/2048 i)` at 2 bits, the
  operand exact at 11, returns a real part of `-0x2p-8` where the correctly
  rounded one is `-0x1.8p-8`, MPC 1.3.1 and 1.4.1.

## Amendment of 2026-12-27: MPC's inverse tangent misrounds its angle, and the exponent range (MP-10)

The rounding property failed in a line's affected run on 2026-12-27
(roadmap M12.116): `atanh` of `49663/256 + 37541/2048 i`, its parts
exact at 17 bits, at 7 bits had the imaginary part `0x1.9p+0` where its
value at 27 bits rounds to `0x1.94p+0`. The property was right: the
value is `1.5703135560...` (mpmath at 2,000 bits), a millionth above the
midpoint `1.5703125` of the two. MPC called alone gives the same wrong
part, and so does its inverse tangent of `iz`, whose real part it is
(`mpc_atanh(z)` is `-i mpc_atan(iz)`). The cause, read in `src/atan.c`
and measured step by step in a replica of its loop (measurement 0465):
the real part is `(atan2(x, 1 - y) - atan2(-x, 1 + y)) / 2`, and its
error bound takes each `atan2`'s own rounding into the term `|x / (1 -
y)|` by the step `|atan u| <= |u|`, which holds only where `1 - y` and
`1 + y` are above zero. Where `|y| > 1` one of them is below zero, that
`atan2` lies between `pi/2` and `pi`, and its rounding drops out of the
bound wherever `|x|` is small against `|1 - y|`; at `|y| = 1` the bound
counts that `atan2` by a stand-in exponent and drops it alike. At 12 bits
the working value is off by 2.0022 units where the bound claims less than
2, and Ziv's test decides a rounding the error has not decided. It is so
in MPC 1.3.1, the one linked, and in 1.4.1 and its master of 2026, read on
its GitHub mirror on 2026-12-27, whose `src/atan.c` is 1.4.1's: the same
error analysis, only the loop's growth of precision changed. A hunt of
MPC alone over the property's operands, 20 million cases of every complex
function at 1 to 300 bits, found two more inverse hyperbolic tangents and
one more inverse tangent of the class, each beyond the unit strip, and no
other function misrounded but the logarithm, whose real part the block
mprunaway found misrounded and records with its carrier.

The crate takes the angle part its own way where both parts are finite
and the part across from it is at least one in magnitude -- `|Im z| >= 1`
for `atan`, `|Re z| >= 1` for `atanh` -- where MPC's bound does not hold;
within the unit strip the step holds, and MPC's value stands. For `z = x
+ yi` and `h = (1 - x^2 - y^2) / 2`, `Re atan z = atan2(x, h) / 2` and
`Im atanh z = atan2(y, h) / 2`, half the argument of `(1 + z)(1 - conj z)
/ 2` and of the same of `iz`. The squares are exact, `h` is rounded once
by `mpfr_sum`, so its relative error is that of one rounding even where it
cancels, and an angle's relative error is at most twice that of `h`,
whatever its size; MPFR's `atan2` rounds the rest, and a loop of Ziv's on
that proven bound decides the rounding (the module `inverse_tangent`, with
the proof). The other part stays MPC's, and so do the infinities' and
NaN's special values. Where the crate takes the part, a call costs about a
quarter to two fifths more instructions than MPC's alone, 1.24 to 1.42
times from 7 to 16,000 bits, counted under callgrind, which the machine's
load does not move; its times on loaded machines agree (measurement
0465).

The squares of parts beyond `2^(2^29)` and below `2^-(2^29)` leave MPFR's
default exponent range, where they would round to an infinity or a zero
and `h` would come out exact when it is not. The results that would
change are few -- at a precision as wide as the squares' lost bits -- but
the proof holds for every precision a `u32` names only with exact squares;
so the one function of `raw` that computes `h` and its angle widens the
range to MPFR's greatest for its own calls and sets it back before it
returns, as MPC's functions widen it around their loops: precondition
MP-10, which the amendment above made for the power of two of the unit
hyperbola and which now names both functions, held for this one by a test
whose breakers are a square beyond either end of the default range. MPFR keeps the range per thread, as its flags (MP-8).
The found case, its mirrors and the hunt's three are rows of the
independent table, and a test of `raw` pins MPC's own wrong parts. A pin
turned red -- at the switch to MPC 1.4.1 (roadmap M24.18) or a later MPC
-- says only that the one case rounds right, which the loop's growth of
precision alone can bring while the bound stays wrong (1.4.1 changed only
that): it means reading the bound of `src/atan.c` again, and the crate's
way goes only once MPC counts the roundings of both `atan2`s, `ulp(b)` and
`ulp(d)`, in its `err`.

The report for upstream, the owner's to send (not sent by atomos): "MPC
1.3.1 and 1.4.1, `mpc_atan` (and through it `mpc_atanh`), round-to-nearest:
the real part is misrounded where `|Im z| >= 1`. Example: `mpc_atanh` of
`0xc.1ffp+4 + 0x1.254ap+4 i` (17-bit parts) at precision 7 returns the
imaginary part `0x1.9p+0`; the correctly rounded value is `0x1.94p+0` (the
exact value is 1.57031355605575...). In `src/atan.c`, the error analysis
of the real part's loop bounds the error of `b = o(atan2(x, a))` by
`|atan(u)| < |u|`, which fails when `a = 1 - y < 0` (then `|b| > pi/2`);
the term `ulp(b)` is then missing from `err`. At `p = 12` the computed
`e` is 2.0022 ulps from the exact value while `err` claims 2. The same
holds for `c = 1 + y < 0` and for `a = 0` (`err = 2` stands in for
`Exp(a)`). Counting `ulp(b)` and `ulp(d)` in `err` mends it."

## Amendment of 2026-12-29: the logarithm's real part the crate's own, both infinities of the inverse cosines, and powers beyond the range

The block that carries roadmap M12.113 read MPC's `src/log.c` (1.3.1 and
1.4.1, the same there) and measured it on a build VM against MPC built
from its release archives, as released and with each step put right. The
amendment of 2026-12-27 on the inverse sine named the first loop, "fast,
but unsafe"; that loop gives up on the found input as it should. Two steps
of the second way, `ln |x| + ln(1 + (y/x)^2) / 2` with `|x| >= |y|`,
misround:

- **The larger part rounded and counted exact.** `mpfr_abs (w, x,
  MPFR_RNDN); /* exact */` rounds `|x|` to the working precision, which is
  exact only where the part has no more bits than that precision: at the
  found input's first round of 7 bits, `2035/2048` becomes `127/128`, and
  the uncounted error decides `-0x2p-8`. Taking `ln` of the part itself
  mends that input.
- **An error counted in the wrong unit.** The error of `ln(1 + (y/x)^2)
  / 2`, 21.25 units of its own last place, is counted as
  `5 + mpfr_get_exp (v)` lost bits of the sum, where its units are the
  sum's only after `- mpfr_get_exp (w)` -- which matters where the sum
  cancels, near the unit circle.

Over two million operands near the unit circle and of up to 40 bits more
than the result, at 2 to 24 bits, the released MPC 1.3.1 misrounds 5,659
real parts and 1.4.1 5,031, some by a factor of sixteen or in sign; with the
first step put right 1,385 and 795; with both none, in either. The
logarithm is so no rare case at low precisions alone: it is the class of
operands of more bits than the result near the unit circle.

- **The real part is the crate's own** (`src/logarithm.rs`): `ln |z|` of
  two finite parts other than zero is half the logarithm of the norm, the
  norm rounded once with both squares exact (`mpfr_fmma`); where the larger
  part's magnitude lies in `[1/2, 2)`, `log1p` of `(m - 1)(m + 1) + s^2`,
  each factor exact, so that cancellation near one costs nothing. A loop of
  Ziv's decides the rounding and its direction (`mpfr_can_round` toward
  zero at one bit more, as MPFR's own functions ask it), or MPFR rounds the
  value at once where the norm is exact; it ends, as `ln` of a rational
  other than one is transcendental. It runs with MPFR's exponent range
  widened, its result brought into the default range by `mpfr_check_range`
  as MPFR brings its own (MP-10 now names this function beside
  `float_of_power_of_two` and `float_argument_of_complement`, each behind
  one guard that sets the range back
  as it returns or unwinds), so that no square overflows, and a value
  below the least float rounds to it or to zero as MPFR's manual says. The
  imaginary part is the argument, `mpfr_atan2` as MPC's `log.c` and
  `arg.c` take it, one function of MPFR's, correctly rounded; a part zero,
  an infinity or NaN stays MPC's, one function of MPFR's a part.
- **The known row is held as every row**, `tests/rounding.rs`'s list of
  known rows gone with it, the Accuracy lines of `Complex::natural_logarithm`
  and the Calculator's `Number::natural_logarithm` without their exception:
  REQ-NUM-1 holds for the logarithm again. The Calculator's logarithm to a
  base takes the crate's function and so holds with it.
- **The power by a large integer is the crate's own within the range too.**
  `mpc_pow` calls `mpc_log` at 64 bits or more and bounds its error
  absolutely; over 160,000 decided operands of up to 300 bits more than the
  result and exponents of 1 to 12 bits, near the unit circle a third of
  them, the released and the corrected MPC 1.4.1 and the linked 1.3.1
  misround none. Of exponents of 25 bits and more MPC 1.3.1 misrounds: of
  bases within about `2^-20` of the unit circle -- `(1 - 111 * 2^-75) + 13 *
  2^-44 i` by `974,171,427,430` at 34 bits among them -- `mpc_pow_si`,
  `mpc_pow_fr` and `mpc_pow` give the same parts one or two units of the
  last place off `e^A (cos B + i sin B)` of MPFR's functions and of
  mpmath's; none of 15 million such operands by exponents of up to 24 bits
  at results of 1 to 200 bits, nor of 2 million at 1 to 4,095 bits; from 25
  bits on more the larger `|n|`, 2 to 5 of 160,000 at 25 bits, about 330 at
  26, 1,400 at 40; and none of bases farther from the circle (measured on
  build VMs 2026-12-29, MPFR's exponent range the default, as the crate
  calls MPC in -- in the widened range MPC misrounds only from 57 bits).
  `mpc_pow_fr` of `n + 1/2` misrounds likewise from `|n|` of `2^18` on, none
  of 1.4 million below. The crate so takes the power by every integer `n` of
  `|n|` at least `2^12` within the range too (`src/power.rs`), by the loop
  of the powers beyond it: `L = ln |z|` its own (`src/logarithm.rs`), `t =
  arg z`, `A = nL` and `B = nt` within bounds of their own, then `e^A` by
  MPFR's `exp` and `cos B`, `sin B` by MPFR's, each part decided by Ziv's
  test with its direction and the loop widened until it is; a power that is
  exact -- of a base on a diagonal, where a factor is zero or `|x|` a power
  of two, and of `n` above zero, a Gaussian integer scaled -- is taken
  exactly. The bound lies six binades below the least exponent of either
  kind found misrounded, where the misroundings begin at once in every
  family of bases and precisions swept and grow with `|n|`. Below it MPC
  answers, and of exponents that are no integers, whose misrounding from
  `2^18` on the ruling of 2026-12-29 left out -- one of them exact where a
  root is, `(3 + 4i)^((2^k + 1)/2) = (2 + i)^(2^k + 1)` -- MPC answers too,
  the Accuracy lines of `Complex::power` and `Complex::power_by_real` naming
  it. Thirteen rows of the table by mpmath of exponents of up to 63 bits --
  `(1 + 2^-40 i)^(2^62)`, whose angle turns `2^22` radians, six more of
  finite modulus, and six of a modulus beyond the default exponent range or
  below it -- and a property of `z^n` of `n` of 40 to 63 bits by all three
  functions at 1 to 64 bits against `e^A (cos B + i sin B)` of MPFR's
  logarithm, arctangent and exponential and MPC's exponential of `Bi` hold
  it, the property the one that found MPC's misrounding.
- **Powers beyond the range are the crate's own** (archreview-r105
  R105-15). `mpc_pow_si` of `(1 + i)^n` never returns for `n <=
  -(2^63 - 2)` on 1.3.1 and 1.4.1, nor, of the combine target's inputs of
  r86, `mpc_pow` of `(-1 - i)^(-2^63 - 1.24 * 2^-146 i)` at 488 bits, nor
  `(-1 - i)^c` of `c = -2^63` -- the check `z^(c + 0i) = z^c` the target
  asks after `z^w`, for `z^w = (-1 - i)^(-2^63 + 2^353 i)` itself
  overflows and MPC answers it at once, at one and at 488 bits. Where the
  time goes, measured by wrapping `mpc_exp` and `mpfr_exp` at link time:
  `mpc_pow` takes `exp(w ln z)`, and with `Re(w ln z) / ln 2` at the
  bottom of MPFR's greatest exponent range, `-(2^62 - 1/2)` for `(1 +
  i)^-(2^63 - 1)`, `mpc_exp`'s one call never returns -- its loop calls
  `mpfr_exp` at 202, 316, 488, ... bits, 100,912 at the sixteenth round,
  each value a float, and never decides its rounding; of `(-1 - i)^(-2^63
  - 1.24 * 2^-146 i)` at 206, 322, ... bits likewise, and the target's
  stack ends in `mpfr_exp` under `mpc_exp` under `mpc_pow`. At `n = 2^63
  - 1`, beyond the top, `mpfr_exp` overflows at once and MPC answers; from
  `Re(w ln z) / ln 2 = -0.9 * 2^62` up it answers. The crate answers each
  of the three powers first where `|Re(w ln z)|` is at least `2^59`
  (`src/power.rs`), both ends alike: of a base with both parts finite and
  other than zero -- a base on an axis MPC takes its own ways, and thirteen
  such powers far below and beyond the range answered at once -- each part
  an infinity of overflow or a zero of underflow of the sign of `cos` or
  `sin` of `Im(w ln z)`, as MPFR rounds beyond the default range's ends,
  by a loop of Ziv's in the widened exponent range (MP-10 now names
  `parts_in_widened_range` too), whose time and memory grow with the
  binades of `Im(w ln z)`, as MPC's reduction of it does; where that
  factor is exactly zero -- only of a base on a diagonal and an even
  integer exponent, by Baker's theorem -- a positive zero, as IEEE 754
  gives an exact zero sum, where MPC's sign follows its way (`+0` from
  `mpc_pow_si`, `-0` from `mpc_pow_fr` of a negative exponent). A property
  holds the loop to MPC's parts where MPC answers, with the bound lowered
  to `2^34`, and two the powers at the ends of `i64` -- by an integer, and
  by a real `a` and a complex `a + bi` of `a` within 64 of `+-2^63` -- to
  `e^A (cos B + i sin B)` at 1 to 10 bits; the table holds eleven such
  powers by mpmath;
  the combine target passes its edge integers to `power_by_integer`
  unreduced, and three inputs are named seeds.
- **Both infinities of the inverse cosines.** MPC 1.3.1's and 1.4.1's
  `mpc_acos` of `-inf +- inf i` never returns at one bit: its loop for
  `3pi/4` widens by `ceil(log2 p)`, nothing at `p = 1` (`src/acos.c`; the
  stack in `mpc_acos`'s call of `mpfr_const_pi`), and `mpc_acosh` calls it.
  The crate answers those two corners of each before MPC by ISO C99 G.6.1.1
  and G.6.2.1 -- `3pi/4 -+ inf i`, `inf +- 3pi/4 i` -- with `3pi/4` by a loop
  of its own; the fuzz target's input is a named seed of
  `combine_multiprecision_numbers`, and a property holds both functions
  about the infinite corners to C99 at 1 to 10 bits.
- **MPC's own test inputs are rows of the table** (R105-15). The 44
  `tests/*.dat` files of MPC 1.3.1's release archive (the brief counted 45)
  hold 4,344 inputs rounded to the nearest of 28 MPC functions the crate has
  under names of its own; `mpc-inputs.tsv` beside the generator keeps them,
  MPC's expected values never read. The 66 whose operands' parts are all
  finite and other than zero, of one result precision and decided, are rows
  answered by mpmath or exact arithmetic as the random ones are. The other
  4,278 are nearly all of a part infinite, NaN or zero, whose values Annex G
  and the zero's sign decide, which mpmath does not know; they stay out,
  counted in the table's header, until the special rows take them by hand.
- **For the owner's reports upstream**, never sent by atomos, beside (1)
  and (2) of the amendment of 2026-12-27 on the inverse sine: (3) `mpc_log`'s second way in `src/log.c`
  rounds `|x|` and counts it exact, and counts `v`'s error in its own units,
  1.3.1 and 1.4.1 (the found input, and `ln |(961 + 1809 i) / 2048|` at 5
  bits); (4) `mpc_acos(-inf + inf i)` at one bit never returns, 1.3.1 and
  1.4.1, `p += mpc_ceil_log2 (p)` staying at one; (5) `mpc_exp`'s loop
  never ends where the real part's exponential lies at the bottom of the
  greatest exponent range, and so `mpc_pow_si` of `(1 + i)^-(2^63 - 1)`,
  1.3.1 and 1.4.1; (6) `mpc_pow_si`, `mpc_pow_fr` and `mpc_pow` of 1.3.1
  misround powers by integers of 25 bits and more, and `mpc_pow_fr` by
  other reals of `2^18` and more, of bases near the unit circle in the
  default exponent range (`(1 - 111 * 2^-75) + 13 * 2^-44 i`
  by `974,171,427,430` at 34 bits); whether it is told is the owner's.

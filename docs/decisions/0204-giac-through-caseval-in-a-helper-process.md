# 0204 -- The Calculator's algebra is Debian's Giac, through `caseval`, in a helper process alone

**Date:** 2026-12-21 · **Status:** accepted (the owner's, 2026-12-20, Q-601:
"a CAS is required; the CAS is Giac, reached from atomos's own Rust crate
through Debian's library", with the coordinator's constraint that the C++
runs in the sandbox helper of M12.24, never in the Calculator's process,
its FFI in a named unsafe boundary) · **Paragraphs:** §3, §4, §5, §7, §11,
§15 · builds on [decision 0103](0103-the-desktop-s-licence-boundary.md) and
[decision 0131](0131-multiprecision-adopted-from-rug.md) · research
`calculator-mathematics.md` (coordination, 2026-12-20), sections 4 and 5

**Amended 2026-12-24** (block moveprepare, roadmap M3.81; the coordinator's
ruling C1 of 2026-12-23 on block movedomain's report): the crate this record
names `atomos-giac`, the Calculator's algebra, is named
`atomos-calculator-giac` from the repository's move (roadmap M3.82), as its
manifest's `renamed` declares (CONTRIBUTING §5d rule 2), so that its path
changes once: its folder and its name say the product it is a part of, as
the standards' rule of names asks, and the move writes the new name wherever
the tree says the old one -- its package, its program and what names it.
Until the move it is `atomos-giac`; this record keeps the name it was
written with.

**Amended 2026-12-28** (block giacfamily, roadmap M24.25; the coordinator's
ruling 6(b) of 2026-12-28 on its review: the library that parses what a
person types is compiled with its C++ library's checks on): those checks
are not in force in Giac today, and on develop neither -- Giac's
`configure.ac:64` appends `-U_GLIBCXX_ASSERTIONS`, the line's profile names
libstdc++'s assertions no more, and libc++'s hardening mode reaches a
recipe only once recipes build against the line's root. Roadmap M24.8
(basesdk2) carries them into Giac. Until then the walls this record and
roadmap M12.56 to M12.58 name stand between a hostile input and the
machine (`docs/build/recipes.md`, "Giac and the libraries it links").

## Context

The owner made the Calculator a mathematics tool on 2026-12-20 (Q-601):
symbolic differentiation and integration, solving, limits, series and the
rest of the German school-leaving examination and of the first university
years. That needs a computer algebra system. The research compared the
engines that exist (its strand `cas-engines.md`): no library written in
Rust covers the tasks -- integration above all -- and of the C and C++
systems Giac (Bernard Parisse and Renee De Graeve, Universite Grenoble
Alpes, GPL-3.0-or-later) is the one that is packaged by Debian
(`libgiac0t64`, `libgiac-dev` 1.9.0.93+dfsg2-3), maintained, covers every
item of the list, and is battle-tested as the engine inside GeoGebra and
the HP Prime. The owner chose it.

Giac is C++. Reaching it is a question of how much foreign code atomos
writes and where that code runs. Three facts decide it, each measured
(by the research on 2026-12-20 and again by this work on the gate VMs'
Giac 1.9.0.93):

1. **`caseval` is the one entry point with C linkage that evaluates**
   (`giac/gen.h`, lines 1745 to 1747): `const char * caseval(const char *)`,
   a text in, the printed answer out. Every other door -- `giac::gen`,
   `giac::context`, `protecteval` -- is C++ and needs a shim compiled in
   C++.
2. **Every call costs at least 10.1 ms.** `caseval` evaluates on a thread
   of its own and polls it every 10 ms (`usleep(10000)`, `gen.cc` 16575 to
   17007); the control texts it answers itself (`shell off`,
   `timeout 1439`) take 0.02 ms. A whole curve discussion asked as one list
   -- both derivatives, both solutions, both limits, the antiderivative --
   is one call of 10.1 ms.
3. **Giac's own watchdog corrupts the process.** Where an evaluation
   outlasts `caseval`'s time, it cancels the evaluating thread
   asynchronously (`pthread_cancel`, `gen.cc` line 16827), with Giac's
   locks, reference counts and the allocator in any state:
   `ifactor(2^512+1)` under `timeout 1` ended after 1.24 s in "double free
   or corruption (out)", under `timeout 20` at 20.4 s the same way, and
   under a 2 GiB address-space limit in "stack smashing detected". Memory
   bombs (`factorial(10^9)`) end in uncaught C++ exceptions through the C++
   API; `caseval` catches them itself.

And what Giac does with a text is far more than mathematics. `caseval`
answers `caseval contextptr` with the address of its context cast to a
text; it takes `shell on`, `init geogebra`, `close geogebra`, `warn on`
and `timeout N` as commands of its own; the language reads and writes
files (`read`, `write`), runs programs (`system` where built in), loads
modules (`insmod`), and a top-level `=` assigns to a name that persists
in the session (`purge` to undo, measured). One syntax error printed bytes
from outside the text on Giac's standard error once (`at bar in` followed
by bytes of no text, observed once on 2026-12-21, not reproduced): a
library that reads hostile text in C++ is run as one that may misbehave.

## Decision

**`atomos-giac` is the fifth crate CONTRIBUTING §3 lets say `unsafe`, and
inside it only `src/raw.rs`, which declares and calls `caseval` alone.**
Giac runs in a helper process of the Calculator's (M12.58, on the sandbox
of M12.24), never in the Calculator's own; the Calculator asks it only
commands of an allow-list it prints itself and reads its answers as
hostile.

1. **`caseval` by hand, no shim.** `#[link(name = "giac")]` links
   `libgiac.so.0` by name; the one declaration is written from `gen.h`.
   There is no build script, no `cc`, no `bindgen` and no C++ of atomos's.
   A shim would cut the 10 ms floor and reach `gen` directly, but it is a
   second language in the tree, a C++ ABI to hold across Debian's compiler
   changes, and exceptions to translate at a boundary atomos would own: it
   is taken only if a measured need appears (the views batch their
   requests, so one task is one call).
2. **One file, six preconditions.** The crate root says
   `#![deny(unsafe_code)]`; `raw.rs` lifts it once. One function calls
   `caseval`, and its `// SAFETY:` comments name GI-1 to GI-6, each pinned
   by a test that names it: the declaration as `gen.h` has it, from the
   soname of Debian's package (GI-1); a `CStr` borrowed for the call, ended
   at its one zero byte (GI-2); the answer, which points into `caseval`'s
   static storage until its next call, never null, copied whole before the
   lock is let go (GI-3); one call at a time in the process, under one
   mutex (GI-4); never `caseval contextptr` (GI-5); and the watchdog never
   firing: before its first evaluation the process sets `caseval`'s time to
   the longest it takes, 1,439 seconds, and no input may set it again
   (GI-6). The time that holds is the helper's: its parent kills it.
3. **A safe surface a helper is a thin loop over.** `Giac::open()` once
   per process (a second is refused while the first lives; the session is
   neither `Send` nor `Sync`, a compile-fail test holds that), sending
   `shell off` and the measured normalising settings, each answer checked:
   `with_sqrt(0)`, so that `factor` factors over the rationals
   (`factor(x^2-2)` stays `x^2-2`; `x^60-1` gives its 12 rational factors,
   not the 14 over Q(sqrt 5)), and `threads(1)` (Giac starts with as many
   threads as cores, 64 measured), and `angle_radian(1)`, because the
   unit is the process's and an input of an earlier session may have set
   degrees. `restart` is not sent: it purges names, which no input can
   define, and sets `with_sqrt` back to 1 and `threads` to 64 (measured).
   The defaults it relies on are held by tests: exact mode, real mode. `evaluate(&Input)` returns the
   answer as text or an error: `GIAC_ERROR:` and its message, the
   watchdog's own words, an answer that is not UTF-8.
4. **An input is mathematics of a small grammar, checked by the crate
   itself.** `evaluate` is safe to call from any safe code, so what it
   takes cannot be any text: `read(n)` alone would read memory at any
   address. An `Input` is at most 1 MiB, without a zero byte, and made of
   numbers, the symbols `v0`, `v1`, ..., the operators `+ - * / ^ !`,
   brackets that match, no deeper than 1,024 levels (measured: 1,024
   nested `sin` evaluate in Giac's thread), commas, and `=` only directly
   in the arguments of `solve` and `series`, one in an argument -- the
   equation solved, the point expanded at, never an assignment. Brackets alone do not make an
   `=` an equation: Giac's tree has no node for them and its parser closes
   brackets left open, so `(v0=3)`, `((v0=3))` and `(v0=3` assign `v0` as
   `v0=3` does (measured on 1.9.0.93), while `solve(v0=3,v0)` and
   `series(sin(v0),v0=0,3)` leave it free. A second `=` in an argument
   assigns nothing either, but no command reads it (`solve(v0=1=v1,v0)`
   answers `[]`), so it is refused as text without meaning. Its
   only other names are an allow-list of 50 words: the twelve commands,
   the functions and constants the printer writes, and `angle_radian`. No
   space, quote, colon, semicolon or square bracket passes, so no command
   of `caseval`'s own, no second statement and no word that reaches the
   file system, memory, the process or the watchdog. That `caseval`'s two
   prefixes are the only ways to set the watchdog was not proved from
   Giac's sources; it does not need to be, as no word of the allow-list
   but `angle_radian` changes a setting at all. The grammar is held over
   any text by property tests and fuzzed against a reading of its own
   (`check_giac_input`), which links Giac on every machine that fuzzes
   (`ci/host-setup.sh` installs it).
5. **The model asks only the allow-list, with names Giac never sees.**
   `atomos-calculator-model::algebra` prints a request -- differentiate,
   integrate (indefinite or between bounds), limit (from either side),
   series, solve, factor, partial fractions, simplify, normal, sum, the
   Laplace transform and its inverse -- from the model's own parse tree,
   read by the Calculator's lexer and parser and lowered with the
   evaluator's meanings (a variable's exact value, a person's function
   inlined, a constant exact). Every symbol is renamed `v0`, `v1`, ...: no
   text of the person's reaches Giac, so no name of theirs is `read`,
   `system` or an assignment. What has no algebraic meaning -- bitwise
   operations, conversions, assignments, `rand`, the statistics,
   gradians, which Giac does not know -- is refused with its name.
   Degrees are Giac's `angle_radian(0)`, measured correct symbolically
   (`diff(sin(x))` is `pi/180*cos(x)`).
6. **The answer is read as hostile and checked.** A reader of the small
   part of Giac's printed language the allow-list's answers use, bounded in
   bytes (64 KiB), the depth of its reading and the height of its tree
   (2,048), nodes (16,384) and a number's exponent (4,096), refuses every
   other name, and is fuzzed (`read_giac_answer`): what it reads is
   written back for Giac within the same bounds and reads back the same.
   What it reads is written back in the Calculator's language. A
   derivative, an antiderivative, each solution, a factorisation, a
   partial fraction decomposition, a simplification and a normal form are
   checked first at four sample points in MPFR at 256 bits, within 2^-64,
   or 2^-30 for an answer Giac wrote with decimals; the rest says it was
   not checked. The check has nobody to cancel it, so it is bounded: a
   point is left out where it needs more than a search answer's bounds
   (`Limits::search`), reaches a value of 2^4096 or more or below 2^-4096
   (beyond which MPC's correctly rounded complex power took up to two
   minutes in one call), or is not computed within one second of the
   check's start.
7. **Licences.** Giac is GPL-3.0-or-later; so are `atomos-giac` and the
   Calculator's crates (decision 0103), and `deny.toml` grants the crate as
   it grants the others. The model only dev-depends on it: the program
   links nothing of Giac, the helper does.

## Consequences

- CONTRIBUTING §3 names five exceptions; the `unsafe` stage's lists and
  messages, §15.1's first exception and the desktop rulebook's R6.3 and
  R22.1 say so.
- `ci/host-setup.sh` installs `libgiac-dev` on every machine that builds:
  the crate links Giac, and its tests ask it.
- Until the helper exists (M12.58, after M12.24's sandbox), nothing in the
  program calls Giac; the algebra is tested against the live library in
  the model's tests.
- Open for later rows: checks of a definite integral, a limit, a series, a
  sum and a transform; matrices, `desolve` and lists, which need the
  language of the Calculator's views first; Giac assumes its variables
  real, which the views say where it matters.

# 0517 -- The template engine's control-flow macros against functions and `?`

**Date:** 2026-12-29
**Question:** Does atomos-jinja render slower once the control-flow macros it
adopted with MiniJinja -- `ok!` and `some!`, the lexer's
`with_paren_balance!`, the parser's `syntax_error!`, `expect_token!`,
`matches_token!`, `skip_token!`, `with_recursion_guard!`, `const_val!`,
`respan!`, `binop!` and `unaryop!`, and the machine's `recurse_loop!`,
`bail!`, `ctx_ok!`, `assert_valid!`, `func_binop!`, `equality!` and
`order_binop!` -- are written as functions, methods and `?` (CONTRIBUTING
§5d rule 46, roadmap M0.166)? `src/macros.rs` justified them by "less code
on its hot paths than `?`", which nobody had measured; the brief asks for a
difference of 2 % to be told apart.
**Answer:** **No more work than with the macros, on any of the three
templates, once its hottest paths are written as measured: fewer
instructions on each, 0.15 % fewer on the firewall's ruleset, 0.21 % on NetworkManager's
settings and 0.04 % on the site's start page (callgrind, three runs each);
in processor time none slower, the settings 2.8 % faster (120 paired
rounds).** The first
rewrite cost 4.6 %, 3.5 % and 5.1 % more instructions. The block as first
reviewed, with two mends -- the machine's step inlined into its loop and
the lexer's outcome matched whole -- still cost 1.06 %, 0.30 % and 1.23 %
more instructions, and +3.10 %, -1.11 % and +1.54 % processor time. The
coordinator ruled that none of it is let through (2026-12-29 07:38, and
again 11:15), and the block's two fix rounds took the rest:

- the token the parser expects or skips named by a pattern, not compared
  by `Token`'s derived `PartialEq`, a call out of line on nearly every
  token (-0.9 % of the ruleset's instructions, -0.5 % of the page's);
- the machine's value looked up -- a name, an attribute, an item, a loop's
  next -- matched whole rather than carried through `?` (-0.2 % and
  -0.3 %);
- and plain forms in place of the first rewrite's, each worth 0.05 to
  0.1 %: the lexer's results passed on by `map`, the step moving its counter itself rather than
  returning where to go, and each family of operators one arm of the
  machine's match.

The second fix round, by the coordinator's ruling of 11:15, took the first
report's other mend as well -- the token stream's answer matched whole
where the parser keeps or looks at the token -- which moves neither the
instructions nor the time beyond the noise. Written wider, with every
token the parser takes and leaves taken by one method answering only an
error, it did 0.04 to 0.21 % fewer instructions but cost 1.96 % and
4.38 % more processor time on the ruleset and the settings (99 %
intervals +0.78 .. +3.06 % and +2.96 .. +6.33 %), and is not taken.

The macros' claim held in part, and not for the reason they gave:
`From::from` costs nothing, but `?` carrying a large value through `Try`
on the hottest paths does, and so did a call left where a macro had
inlined its code. Where `?` carries a small value or runs rarely it costs
nothing measurable, and it stays.

In the first run's time, NetworkManager's settings took 1.1 % less
processor time beside their 0.3 % more instructions. No counter that would
tell why -- cycles, cache or branch misses -- was read, so the cause is
not known; it is not taken as a gain.

## Input

Two copies of the engine's `src/`, built into one program each: **before**,
`crates/atomos-jinja/src` of develop at `fb96b963e00` (the block's base, the
engine unchanged since jinjasound), and **after**, the block's tree as it
was staged for its gates -- once as the block was first reviewed, and once
as its fix round left it, with every variant between. Each the same
throwaway program (Appendix A),
which never enters the workspace: it compiles and renders, as the engine's
callers do -- a new `Environment`, `template_from_named_str`,
`render_to_write` into a `Vec` -- three templates, each many times:

- **firewall**: the ruleset template `BASELINE` of
  `crates/atomos-modules/src/firewall/mod.rs` (2,391 bytes, 24 slots), as
  `atomos_template::render` renders it, every slot filled with a three-line
  rule text; 4,766 bytes out.
- **networkmanager**: `SETTINGS` of `crates/atomos-modules/src/networkmanager.rs`
  (2,501 bytes: an `if`/`else`, two `if`s, one variable), with
  `resolver_is_ours` false, `wireless` true and two written interfaces;
  2,074 bytes out.
- **site-index**: the site's largest page, `site/templates/index.html`
  (32,679 bytes), then `layout.html` (6,050 bytes) around it, both escaped as
  HTML as `crates/atomos-manual-build/src/site/pages.rs` renders them, with
  the context the site's own build gives the start page: 70,117 bytes of
  JSON, dumped once from the test
  `the_website_is_built_with_the_manual_beneath_it_and_a_release_to_download`
  by a print added for the run and taken out after; 88,785 bytes out.

Both programs write the same bytes for every template (their lengths and
FNV-1a hashes compared before every run). The benchmarks' target the brief
named is not built: a `benches/` target fails the suites' check (a target no
stage runs, `crates/atomos-ci/src/suites.rs`), and the bench of M15.49
(`cargo xtask bench`) measures programs over whole projects, in which the
engine's few milliseconds are below its noise.

## Hardware

An Azure build VM: AMD EPYC 9V45, 64 logical processors, Debian 13, kernel
6.12.122+deb13-cloud-amd64, Valgrind 3.24.0. Shared with other lanes'
builds: load average 52.6 when the run began and 43.6 at its end (66 to 67
over 15 minutes); a count of instructions does not read the load, and the
times are compared round by round so that its drift falls out. The
second fix round's runs had VMs of the same kind, at the loads their
tables name.

## Command lines

Each program is built in a directory of its own with the workspace's release
profile -- `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`,
`panic = "abort"`, `overflow-checks = true` -- symbols kept for Valgrind:

```sh
cargo build --release --offline   # in jinjabench/before and jinjabench/after
```

Instructions, each template alone, twice the iterations less once, so that
the program's start and the context's reading fall out:

```sh
valgrind --tool=callgrind --callgrind-out-file=/dev/null jinjabench data 20 <template>
valgrind --tool=callgrind --callgrind-out-file=/dev/null jinjabench data 40 <template>
# instructions a render = (Collected(40) - Collected(20)) / 20
```

Time, 100 rounds; in each, both programs in turn, the one first changing
every round, each rendering the firewall's ruleset 300 times, the settings
300 times and the page 60 times, and saying the median of its renders by
the monotonic clock and by `CLOCK_THREAD_CPUTIME_ID`, each render timed
alone:

```sh
for r in $(seq 1 100); do
  for v in <before after | after before>; do
    jinjabench data 300 firewall; jinjabench data 300 networkmanager; jinjabench data 60 site-index
  done
done
```

The statistic: for each round, the ratio of after's median to before's;
the median of the 100 ratios, and its distribution-free 99 % interval, the
37th and 64th of the ratios in order (the sign test's, P = 0.9934). The
second fix round's runs time three or four programs in turn, 120 rounds,
the order rotating each round so that each program comes first in as many;
each pair is judged as above, by the 46th and 75th of its 120 ratios (P =
0.9922). The
Hodges-Lehmann shift of `atomos_statistics::compared`, the bench's own,
over the same samples unpaired, is said beside it: it compares every run of
one with every run of the other, so the load's drift between rounds widens
its intervals to 12 to 47 points where the pairs' are 0.9 to 1.6 points
wide. The ratios' quartiles below are the 26th and the 76th of the 100 in
order.

## Raw numbers

### Instructions a render, the final tree (three runs each)

The base, the first fix round's final tree and the final tree built in
one run, each counted three times, in turn. Each version's output is the
same, byte for byte (its length and FNV-1a hash).

| Template | before | the first fix round | after | after against before | against the first fix round |
| --- | --- | --- | --- | --- | --- |
| firewall | 160,144, 160,131, 160,137 | 159,871, 159,890, 159,869 | 159,924, 159,888, 159,867 | -0.15 % | +0.01 % |
| networkmanager | 73,074, 73,069, 73,056 | 72,905, 72,902, 72,914 | 72,916, 72,916, 72,901 | -0.21 % | +0.01 % |
| site-index | 4,921,658, 4,921,738, 4,921,657 | 4,919,934, 4,919,897, 4,919,915 | 4,919,935, 4,919,944, 4,919,869 | -0.04 % | +0.00 % |

### The second fix round's steps

The first report's other mend, W -- `peek`, `expect`, `expect_any` and
`expect_identifier` matching the token stream's answer whole -- and W
widened, A: the 17 places a token is taken and left take it by one
method, `advance`, whose answer is only an error. Instructions a render,
each count of a run of its own build (the first fix round's and A's from
two runs, W's from one):

| Variant | firewall | networkmanager | site-index |
| --- | --- | --- | --- |
| the first fix round | 159,855 to 159,890 | 72,873 to 72,941 | 4,919,855 to 4,919,934 |
| W | 159,886, 159,888 (two) | 72,909, 72,924 (two) | 4,919,882, 4,919,928 (two) |
| A | 159,800 to 159,844 | 72,694 to 72,802 | 4,917,273 to 4,917,394 |

Processor time of the thread, paired rounds, the shift's median and its
99 % interval:

| Run | Comparison | firewall | networkmanager | site-index |
| --- | --- | --- | --- | --- |
| 120 rounds, load 127 to 138 | A against the first fix round | +1.96 % (+0.78 .. +3.06) | +4.38 % (+2.96 .. +6.33) | +0.69 % (-0.72 .. +2.52) |
| 120 rounds, load 309 to 216 | A against W | +3.79 % (+1.83 .. +5.75) | +4.31 % (+2.06 .. +5.43) | +0.42 % (-3.24 .. +3.72) |
| 120 rounds, load 309 to 216 | W against the first fix round | -2.72 % (-4.95 .. -0.50) | +0.52 % (-2.50 .. +3.16) | -1.11 % (-5.05 .. +3.07) |
| 100 rounds, load 48 to 42 | A against the base | +1.07 % (+0.46 .. +1.68) | +0.02 % (-0.45 .. +0.47) | -0.44 % (-0.73 .. +0.01) |

A's fewer instructions cost time on two templates in every run that
could tell; why was not measured. The final tree is the first fix
round's with W. Two runs of A against the base at load 34 to 83 and 182
to 178 held nought in every interval, each 3 to 7 points wide.

### Instructions a render, the first fix round's final tree (three runs each)

| Template | before | after | after against before |
| --- | --- | --- | --- |
| firewall | 160,141, 160,190, 160,137 | 159,918, 159,889, 159,911 | -0.16 % |
| networkmanager | 73,065, 73,098, 73,112 | 72,901, 72,961, 72,900 | -0.23 % |
| site-index | 4,921,596, 4,921,577, 4,921,674 | 4,919,981, 4,919,942, 4,919,927 | -0.03 % |

### The first fix round's steps (one build each, instructions a render)

Each row is a run of its own against the base built in that run, whose
counts moved by up to 70, 100 and 1,330 between runs; each step is the row
above it and one change more.

| Variant | firewall | networkmanager | site-index |
| --- | --- | --- | --- |
| before (the macros) | 160,122 to 160,190 | 73,012 to 73,112 | 4,920,981 to 4,922,308 |
| as first reviewed | 161,848 | 73,234 | 4,982,142 |
| P: the token expected or skipped named by a pattern, `Token` no longer `PartialEq` | 160,316 | 73,033 | 4,945,300 |
| L: and the lexer's results passed on by `map` | 160,313 | 72,973 | 4,942,834 |
| S: and the step moving its counter itself | 160,291 | 72,949 | 4,940,289 |
| M: and each family of operators one arm | 160,171 | 72,954 | 4,935,281 |
| W: and the parser's reads of the stream matched whole | 160,160 | 72,977 | 4,934,139 |
| V: and the machine's values looked up matched whole | 159,873 | 72,902 | 4,918,814 |

W, the parser's reads of the token stream matched whole rather than through
`?` -- the mend the block's first report proposed -- was worth 0.02 % of the
page and nothing the other two can tell from their noise, and was taken
out again: the first fix round's final tree is V without W. The
coordinator ruled it in again (2026-12-29 11:15), and the final tree is V
with W (the second fix round's steps, above). Tried and not taken, as they
changed nothing or traded one template for another: the operators'
helper functions merely `#[inline]` (within 50 of P), the fuel metered
in the loop rather than in the step (within 80 of W), and `skip` and
`expect` forced inline (against S: -1,400 on the page, +120 on the
ruleset and on the settings). Callgrind's
functions, before against W over 100 renders of the page, put what was
left in the machine's loop (+1.38 M instructions, 0.3 % of the page), and
the line counts in it on `?` carrying each value looked up: the reason
for V.

### Instructions a render, the tree as first reviewed (three runs each)

| Template | before | after | after against before |
| --- | --- | --- | --- |
| firewall | 160,166, 160,136, 160,139 | 161,875, 161,830, 161,809 | +1.06 % |
| networkmanager | 73,040, 73,033, 73,118 | 73,279, 73,317, 73,247 | +0.30 % |
| site-index | 4,921,664, 4,921,668, 4,921,648 | 4,982,127, 4,982,135, 4,982,174 | +1.23 % |

The same run with the lexer's `?` put back (**afterQ**, one run each):
164,344, 75,067 and 5,014,468 -- the single match is worth 1.6 %, 2.4 % and
0.6 %.

### How the rewrite came to its form (one build each, instructions a render)

The program's harness differed between these runs and the one above (the
processor clock was added after them), so compare within this table only.

| Variant | firewall | networkmanager | site-index |
| --- | --- | --- | --- |
| before (the macros) | 158,229 | 73,487 | 4,933,158 |
| E: only `ok!` and `some!` written as `?`, every other macro kept | 160,659 (+1.5 %) | 75,279 (+2.4 %) | 4,967,507 (+0.7 %) |
| the whole rewrite, no hints | 165,559 (+4.6 %) | 76,085 (+3.5 %) | 5,185,505 (+5.1 %) |
| B: and the machine's step `#[inline(always)]` | 162,977 (+3.0 %) | 75,571 (+2.8 %) | 5,051,775 (+2.4 %) |
| C: and the parser's new helpers `#[inline(always)]` | 162,221 (+2.5 %) | 75,550 (+2.8 %) | 5,020,200 (+1.8 %) |
| D: and the lexer's brackets as the macro's expansion | 162,261 | 75,542 | 5,017,663 |

C against the helpers merely `#[inline]`, measured in the run of the final
tree's predecessor: 164,183 against 164,339, 75,162 against 75,063,
5,008,708 against 5,014,548 -- within 0.12 %, so the helpers stay `#[inline]`
and only the step is forced. D's change made no difference and was not
taken. Callgrind's functions, before against E over 20 renders of the page,
put E's cost in the lexer's `next_token` (+518,154 instructions, +3.9 %, all
of it the `?` on the lexer's outcome) and in each level of the parser's
chain of operators (+35,000 to +51,000 each); the rewrite's own, in the
step left a call (the loop's body 4.7 M and the call around it), the
parser's `expect`, `skip` and `expect_any` (0.75 M, 0.64 M, 0.53 M before
`#[inline]`) and `Token`'s derived `PartialEq`, called out of line from
`skip` and `expect` (0.32 M).

### The engine's count as the bench takes it (the gate's rows)

The block's gate counts the engine in the release's own build, not in
Appendix A's program: `atomos-manual-build engine render --template <name>
--times <n>` renders copies of the same three templates and contexts,
pinned in `crates/atomos-manual-build/data/engine/` -- the start page's
context with the site's contact address replaced by an `example.org`
one, the firewall's template and the context ending in a line break --
and the bench runs the release set's build of it (`cargo xtask release
programs`) under callgrind at 20 renders and at 40; the difference over
20 is one render. Three runs of one build, on the final tree, each by the
gate itself (`cargo xtask bench --count-engine`, status 0 each):

| Template | instructions a render | the row's bound, 0.5 % above the most |
| --- | --- | --- |
| firewall | 179,144, 179,144, 179,144 | 180,040 |
| networkmanager | 83,685, 83,685, 83,685 | 84,104 |
| site-page | 5,884,037, 5,884,407, 5,884,000 | 5,913,830 |

The first fix round's tree counted 179,075, 83,685 and 5,883,748 to
5,883,973 by hand; A, the parser's widened mend (above), 179,061, 83,494
and 5,881,249 to 5,881,465 by the gate.

The counts lie above Appendix A's; the program, its build and its
profile are others, and why the counts differ was not measured -- the
gate compares the release build only with itself. Each render compiles
the template and renders it; the context is made once before the
renders, so it and the tool's start fall out of the difference. The noise is nought on two of the
three and 0.007 % on the third, the bound's margin seventy times the
noise; any change of the engine that costs 0.5 % on a template fails the
bench in the release tier.

### Time a render, the final tree, 120 paired rounds

The base, the first fix round's final tree and the final tree, each
round in another of three orders, on a build VM at load 91 to 100 (1.4 to
1.6 a logical processor):

| Template | clock | before median | after median | paired shift | 99 % interval | ratios' quartiles |
| --- | --- | --- | --- | --- | --- | --- |
| firewall | thread | 14,557 ns | 14,512 ns | -0.73 % | -1.35 .. +0.27 % | -3.1 .. +2.1 % |
| firewall | wall | 15,584 ns | 15,508 ns | -0.65 % | -1.28 .. +0.32 % | -2.9 .. +2.0 % |
| networkmanager | thread | 7,551 ns | 7,256 ns | -2.78 % | -4.01 .. -1.20 % | -6.0 .. +0.0 % |
| networkmanager | wall | 8,563 ns | 8,278 ns | -2.26 % | -3.35 .. -1.13 % | -5.2 .. +0.2 % |
| site-index | thread | 616,985 ns | 609,004 ns | -1.15 % | -3.02 .. +0.09 % | -7.1 .. +2.1 % |
| site-index | wall | 618,297 ns | 610,942 ns | -1.12 % | -3.05 .. +0.51 % | -6.7 .. +2.4 % |

No template is slower beyond the noise; the settings are faster. Against
the first fix round's tree, in processor time: -0.68 % (-1.22 .. +0.50 %),
+0.21 % (-1.17 .. +0.82 %) and -1.54 % (-3.50 .. +0.08 %), each holding
nought.

### Time a render, the first fix round's final tree, 100 paired rounds

On a build VM at load 107 to 121 (1.7 to 1.9 a logical processor):

| Template | clock | before median | after median | paired shift | 99 % interval | ratios' quartiles | `compared` (unpaired) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| firewall | thread | 9,819 ns | 9,735 ns | -0.42 % | -1.35 .. +0.51 % | -2.3 .. +1.4 % | -0.34 % (-32.45 .. +45.79 %) |
| firewall | wall | 10,676 ns | 10,601 ns | -0.43 % | -1.41 .. +0.47 % | -2.3 .. +1.3 % | |
| networkmanager | thread | 4,978 ns | 4,908 ns | -1.83 % | -2.22 .. -0.85 % | -2.9 .. +0.2 % | -1.41 % (-34.50 .. +43.82 %) |
| networkmanager | wall | 5,844 ns | 5,784 ns | -1.50 % | -1.99 .. -0.69 % | -2.7 .. +0.4 % | |
| site-index | thread | 411,004 ns | 412,846 ns | +0.31 % | -1.56 .. +1.55 % | -2.8 .. +9.0 % | +0.15 % (-27.54 .. +54.83 %) |
| site-index | wall | 412,008 ns | 413,870 ns | +0.32 % | -1.57 .. +1.57 % | -2.8 .. +9.1 % | |

No template is slower beyond the noise: the ruleset's and the page's
intervals hold nought, the settings' lies below it. An earlier run of the
same tree, at load 444 to 568 (up to 8.9 a logical processor), told nothing
narrower: -1.06 .. +3.60 %, -3.24 .. +0.13 % and -0.31 .. +3.81 % for the
three, each holding nought.

### Time a render, the tree as first reviewed, 100 paired rounds

| Template | clock | before median | after median | paired shift | 99 % interval | ratios' quartiles | `compared` (unpaired) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| firewall | thread | 9,084 ns | 9,349 ns | +3.10 % | +2.60 .. +3.51 % | +2.0 .. +4.2 % | +3.06 % (-3.01 .. +9.41 %) |
| firewall | wall | 9,875 ns | 10,146 ns | +2.90 % | +2.29 .. +3.34 % | +1.6 .. +3.9 % | |
| networkmanager | thread | 4,612 ns | 4,552 ns | -1.11 % | -1.56 .. -0.47 % | -1.9 .. +0.0 % | -1.11 % (-6.90 .. +40.30 %) |
| networkmanager | wall | 5,373 ns | 5,348 ns | -0.76 % | -1.32 .. -0.19 % | -1.8 .. +0.6 % | |
| site-index | thread | 376,476 ns | 382,428 ns | +1.54 % | +0.73 .. +2.32 % | +0.1 .. +3.7 % | +1.38 % (-7.82 .. +14.92 %) |
| site-index | wall | 377,318 ns | 383,282 ns | +1.56 % | +0.71 .. +2.30 % | +0.1 .. +3.6 % | |

The least and most ratio of a round lay 26 to 38 % below and 49 to 68 %
above even: a round in which the load moved between the two programs. They
fall out of the median and its interval, which is why the pairs, not the
pooled samples, are judged. The processor-time medians of every round are
Appendix B.

An earlier run of the same comparison, before the lexer's outcome was
matched whole and on a host at load 67, gave +5.31 % (+4.97 .. +5.73 %),
+0.31 % (-0.19 .. +0.84 %) and +1.47 % (+0.81 .. +2.08 %): the match took
2.2 points off the ruleset's time and 1.4 off the settings'.

## Conclusion

Written as functions, methods and plain `?`, the engine first did 0.3 to
1.2 % more work on each template and took 1.5 to 3.1 % more processor
time on two of them -- beyond the noise each. With its hottest paths
written as measured it does less work than with the macros on all three,
and renders none of them slower; the settings, 2.8 % faster. Each measured form is
kept with this record named at its place:

- the machine's step forced inline into its loop;
- the lexer's outcome matched whole;
- the machine's values looked up matched whole, under an expectation of
  clippy's `question_mark`;
- and the token the parser expects or skips named by a pattern.

The plain forms of the fix rounds -- `map` in the lexer, the step moving
its counter, one arm a family of operators, the parser's answers of its
token stream matched whole -- need no exception and none is written. Judged again by running Appendix A's program against a new
engine: the instructions settle it in one run each. A later block cannot
slow it unseen: the bench counts the engine on the three templates in
every release tier and fails a count 0.5 % above its row's bound
(`ci/budgets.tsv`, engine-instructions-*; the table above).

## Appendix A: the program

`jinjabench/before/Cargo.toml` (`after`'s alike, its `jinja` the other
copy; each copy's own manifest is `[package] name = "atomos-jinja"`,
`version = "0.1.0"`, `edition = "2024"`):

```toml
[package]
name = "jinjabench"
version = "0.0.0"
edition = "2024"
publish = false

[[bin]]
name = "jinjabench"
path = "../main.rs"

[dependencies]
atomos-jinja = { path = "jinja" }
libc = "=0.2.192"

[workspace]

[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
panic = "abort"
overflow-checks = true
strip = false
```

`jinjabench/main.rs`:

```rust
// Throwaway measurement program of the jinjamacros lane (M0.166): the
// engine's work on three real templates, compiled and rendered as their
// callers do, N times each. Built twice, against the engine before and after
// the change; never part of the workspace. Its source is the appendix of the
// measurement record.
//
// Usage: jinjabench <data dir> <iterations> [<workload>]
// Prints per workload: name, iterations, the median nanoseconds of one
// iteration by the monotonic clock and by this thread's processor clock
// (CLOCK_THREAD_CPUTIME_ID: the time waited for a processor is not in it),
// each iteration timed alone, output bytes, and an FNV-1a hash of the
// output (the two versions must agree byte for byte).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use atomos_jinja::{Environment, Value};


fn thread_ns() -> u128 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: a valid pointer to a timespec this function owns.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0);
    ts.tv_sec as u128 * 1_000_000_000 + ts.tv_nsec as u128
}

fn fnv(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

// A minimal JSON reader, for the context the site's own build dumped.
struct Json<'a> {
    s: &'a [u8],
    i: usize,
}

impl Json<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn value(&mut self) -> Value {
        self.ws();
        match self.s[self.i] {
            b'{' => {
                self.i += 1;
                let mut map: Vec<(String, Value)> = Vec::new();
                self.ws();
                if self.s[self.i] == b'}' {
                    self.i += 1;
                    return map.into_iter().collect();
                }
                loop {
                    self.ws();
                    let key = self.string();
                    self.ws();
                    assert_eq!(self.s[self.i], b':');
                    self.i += 1;
                    let value = self.value();
                    map.push((key, value));
                    self.ws();
                    let c = self.s[self.i];
                    self.i += 1;
                    if c == b'}' {
                        return map.into_iter().collect();
                    }
                    assert_eq!(c, b',');
                }
            }
            b'[' => {
                self.i += 1;
                let mut list = Vec::new();
                self.ws();
                if self.s[self.i] == b']' {
                    self.i += 1;
                    return Value::from(list);
                }
                loop {
                    list.push(self.value());
                    self.ws();
                    let c = self.s[self.i];
                    self.i += 1;
                    if c == b']' {
                        return Value::from(list);
                    }
                    assert_eq!(c, b',');
                }
            }
            b'"' => Value::from(self.string()),
            b't' => {
                self.i += 4;
                Value::from(true)
            }
            b'f' => {
                self.i += 5;
                Value::from(false)
            }
            b'n' => {
                self.i += 4;
                Value::from(())
            }
            _ => {
                let start = self.i;
                while self.i < self.s.len() && b"+-.eE0123456789".contains(&self.s[self.i]) {
                    self.i += 1;
                }
                let text = std::str::from_utf8(&self.s[start..self.i]).unwrap();
                match text.parse::<i64>() {
                    Ok(n) => Value::from(n),
                    Err(_) => Value::from(text.parse::<f64>().unwrap()),
                }
            }
        }
    }
    fn string(&mut self) -> String {
        assert_eq!(self.s[self.i], b'"');
        self.i += 1;
        let mut out: Vec<u16> = Vec::new();
        let mut bytes: Vec<u8> = Vec::new();
        loop {
            let c = self.s[self.i];
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.s[self.i];
                    self.i += 1;
                    match e {
                        b'u' => {
                            let hex = std::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
                            self.i += 4;
                            out.push(u16::from_str_radix(hex, 16).unwrap());
                            continue;
                        }
                        b'n' => bytes.push(b'\n'),
                        b't' => bytes.push(b'\t'),
                        b'r' => bytes.push(b'\r'),
                        b'b' => bytes.push(8),
                        b'f' => bytes.push(12),
                        other => bytes.push(other),
                    }
                }
                other => bytes.push(other),
            }
            // Flush pending UTF-16 units before any plain byte.
            if !out.is_empty() {
                let last = bytes.pop();
                let s = String::from_utf16(&out).unwrap();
                out.clear();
                bytes.extend_from_slice(s.as_bytes());
                bytes.extend(last);
            }
        }
        if !out.is_empty() {
            bytes.extend_from_slice(String::from_utf16(&out).unwrap().as_bytes());
        }
        String::from_utf8(bytes).unwrap()
    }
}

fn rendered(html: bool, name: &str, source: &str, context: Value) -> Vec<u8> {
    let mut environment = Environment::new();
    if html {
        environment.set_html_escaped();
    }
    let template = environment.template_from_named_str(name, source).unwrap();
    let mut out = Vec::new();
    template.render_to_write(context, &mut out).unwrap();
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = Path::new(&args[1]);
    let n: u64 = args[2].parse().unwrap();
    let read = |file: &str| fs::read_to_string(data.join(file)).unwrap();

    let firewall = read("firewall.tmpl");
    let mut slots = BTreeMap::new();
    let mut rest = firewall.as_str();
    while let Some(at) = rest.find("{{ ") {
        let after = &rest[at + 3..];
        let end = after.find(" }}").unwrap();
        let name = after[..end].to_owned();
        let text = format!(
            "\t\t# {name}\n\t\tiifname \"lan0\" tcp dport {{ 22, 443 }} ct state new accept\n\t\tiifname \"lan0\" udp dport 53 accept\n"
        );
        slots.insert(Value::from(name), Value::from(text));
        rest = &after[end..];
    }
    let firewall_context = Value::from(slots);

    let networkmanager = read("networkmanager.tmpl");
    let networkmanager_context: Value = [
        ("resolver_is_ours", Value::from(false)),
        ("wireless", Value::from(true)),
        ("written", Value::from("interface-name:lan0,interface-name:wan0")),
    ]
    .into_iter()
    .collect();

    let index = read("index.html");
    let layout = read("layout.html");
    let json = read("index.json");
    let site_context = Json { s: json.as_bytes(), i: 0 }.value();

    type Work<'a> = Box<dyn Fn() -> Vec<u8> + 'a>;
    let workloads: Vec<(&str, Work)> = vec![
        (
            "firewall",
            Box::new(|| rendered(false, "/etc/nftables.conf", &firewall, firewall_context.clone())),
        ),
        (
            "networkmanager",
            Box::new(|| {
                rendered(
                    false,
                    "networkmanager.conf",
                    &networkmanager,
                    networkmanager_context.clone(),
                )
            }),
        ),
        (
            "site-index",
            Box::new(|| {
                let body = rendered(true, "index.html", &index, site_context.clone());
                let body = String::from_utf8(body).unwrap();
                let mut with_body: Vec<(Value, Value)> = Vec::new();
                for key in site_context.try_iter().unwrap() {
                    let value = site_context.get_item(&key).unwrap();
                    with_body.push((key, value));
                }
                with_body.push((Value::from("body"), Value::from(body)));
                rendered(true, "layout.html", &layout, with_body.into_iter().collect())
            }),
        ),
    ];
    let only = args.get(3);
    for (name, work) in &workloads {
        if only.is_some_and(|only| only != name) {
            continue;
        }
        let first = work();
        let mut wall = Vec::with_capacity(n as usize);
        let mut cpu = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let start = std::time::Instant::now();
            let started = thread_ns();
            std::hint::black_box(work());
            cpu.push(thread_ns() - started);
            wall.push(start.elapsed().as_nanos());
        }
        wall.sort_unstable();
        cpu.sort_unstable();
        let median = |v: &[u128]| v.get(v.len() / 2).copied().unwrap_or(0);
        println!(
            "{name}\t{n}\t{}\t{}\t{:016x}\t{}",
            median(&wall),
            first.len(),
            fnv(&first),
            median(&cpu)
        );
    }
}
```

`jinjabench/compare/main.rs`, its manifest depending on `crates/atomos-statistics` by path:

```rust
// Throwaway: the samples of jinjabench compared, before against after, by
// atomos-statistics' Hodges-Lehmann shift and its exact 99 % interval (the
// bench's own statistic, crates/atomos-ci/src/bench).
// Input on stdin: lines `<workload>\t<before|after>\t<ns>`.
use std::collections::BTreeMap;
use std::io::Read;

use atomos_statistics::{Level, Sample, compared};

fn main() {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).unwrap();
    let mut samples: BTreeMap<(String, String), Vec<f64>> = BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split('\t');
        let (Some(workload), Some(version), Some(ns)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        samples
            .entry((workload.to_owned(), version.to_owned()))
            .or_default()
            .push(ns.parse().unwrap());
    }
    let workloads: Vec<String> = samples.keys().map(|(w, _)| w.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    for workload in workloads {
        let before = &samples[&(workload.clone(), "before".to_owned())];
        let after = &samples[&(workload.clone(), "after".to_owned())];
        let b = Sample::new(before).unwrap();
        let a = Sample::new(after).unwrap();
        let shift = compared(before, after, Level::percent::<99>()).unwrap();
        println!(
            "{workload}\tn {}/{}\tbefore median {:.0} ns [{:.0}..{:.0}]\tafter median {:.0} ns [{:.0}..{:.0}]\tshift {:+.2} % (99 % interval {:+.2} .. {:+.2} %, attained {:.3})",
            b.count(),
            a.count(),
            b.median(),
            b.least(),
            b.most(),
            a.median(),
            a.least(),
            a.most(),
            (shift.factor - 1.0) * 100.0,
            (shift.low - 1.0) * 100.0,
            (shift.high - 1.0) * 100.0,
            shift.confidence
        );
    }
}
```

## Appendix B: processor time of each round (ns, the median of its renders)

| Round | firewall before | after | networkmanager before | after | site-index before | after |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 8944 | 9324 | 4556 | 4607 | 367311 | 372920 |
| 2 | 9024 | 9344 | 4607 | 4507 | 371157 | 371988 |
| 3 | 8863 | 9244 | 4487 | 4446 | 367652 | 365138 |
| 4 | 8883 | 9354 | 4527 | 4496 | 362994 | 371808 |
| 5 | 8844 | 9134 | 4557 | 4466 | 365679 | 367252 |
| 6 | 8843 | 9093 | 4497 | 4427 | 376746 | 363315 |
| 7 | 8764 | 9134 | 4447 | 4417 | 357326 | 368333 |
| 8 | 8824 | 9184 | 4517 | 4486 | 365158 | 370016 |
| 9 | 8853 | 9254 | 4557 | 4477 | 366360 | 366800 |
| 10 | 8864 | 9164 | 4517 | 4467 | 361322 | 364697 |
| 11 | 8883 | 9093 | 4496 | 4476 | 361342 | 363295 |
| 12 | 8903 | 9053 | 4497 | 4396 | 366981 | 365148 |
| 13 | 9084 | 9113 | 4527 | 4477 | 363035 | 370195 |
| 14 | 8803 | 9674 | 4527 | 4427 | 356205 | 363926 |
| 15 | 8813 | 9094 | 4507 | 4537 | 365369 | 379099 |
| 16 | 8853 | 9113 | 4557 | 4486 | 356945 | 364036 |
| 17 | 8753 | 9163 | 4467 | 4456 | 360681 | 369124 |
| 18 | 8823 | 9093 | 4527 | 4437 | 357286 | 364677 |
| 19 | 8834 | 9064 | 4457 | 4437 | 359039 | 365349 |
| 20 | 8903 | 9084 | 4527 | 4466 | 358047 | 363406 |
| 21 | 8823 | 9104 | 4527 | 4387 | 358578 | 362614 |
| 22 | 8853 | 9164 | 4527 | 4446 | 359640 | 415614 |
| 23 | 8763 | 9214 | 4427 | 4436 | 362084 | 364758 |
| 24 | 8874 | 9153 | 4516 | 4437 | 366971 | 367642 |
| 25 | 8833 | 9074 | 4547 | 4447 | 358097 | 365669 |
| 26 | 9084 | 9144 | 4617 | 4407 | 364767 | 371337 |
| 27 | 8814 | 9193 | 4527 | 4477 | 508633 | 363846 |
| 28 | 8804 | 9094 | 4477 | 4487 | 361122 | 363635 |
| 29 | 8844 | 9094 | 4476 | 4416 | 358808 | 365008 |
| 30 | 8773 | 9084 | 4477 | 4437 | 355413 | 360852 |
| 31 | 8703 | 9104 | 4447 | 4376 | 354332 | 360702 |
| 32 | 8843 | 9054 | 4477 | 4396 | 355934 | 361613 |
| 33 | 8824 | 9134 | 4497 | 4507 | 363395 | 365949 |
| 34 | 8783 | 9043 | 4437 | 4386 | 362043 | 361342 |
| 35 | 8934 | 9044 | 4567 | 4436 | 389394 | 360511 |
| 36 | 8903 | 9164 | 4537 | 4457 | 359279 | 369084 |
| 37 | 8883 | 9023 | 4517 | 4436 | 364286 | 361923 |
| 38 | 8763 | 9124 | 4497 | 4497 | 360892 | 364517 |
| 39 | 8853 | 9294 | 4516 | 4507 | 363185 | 374903 |
| 40 | 8834 | 9224 | 4536 | 4486 | 359289 | 367632 |
| 41 | 8834 | 9144 | 4497 | 4416 | 363215 | 362404 |
| 42 | 8994 | 9173 | 4577 | 4507 | 367912 | 382474 |
| 43 | 8793 | 9324 | 4497 | 4417 | 360071 | 367291 |
| 44 | 8893 | 9073 | 4527 | 4466 | 360521 | 366129 |
| 45 | 8894 | 9073 | 4467 | 4446 | 630566 | 394201 |
| 46 | 8903 | 9093 | 4497 | 4427 | 362955 | 453080 |
| 47 | 8804 | 9104 | 4496 | 4427 | 359910 | 386610 |
| 48 | 9184 | 9164 | 4527 | 4477 | 363786 | 372809 |
| 49 | 8904 | 9344 | 4526 | 4557 | 367151 | 377566 |
| 50 | 8933 | 9114 | 4557 | 6560 | 364166 | 367742 |
| 51 | 8974 | 9274 | 4487 | 4797 | 361052 | 394512 |
| 52 | 9133 | 9384 | 4677 | 4466 | 376205 | 379991 |
| 53 | 9104 | 9434 | 4717 | 4617 | 373681 | 375093 |
| 54 | 9214 | 9424 | 4747 | 4516 | 423055 | 383155 |
| 55 | 11798 | 9515 | 6549 | 4636 | 377247 | 391107 |
| 56 | 9384 | 9444 | 4818 | 4607 | 408313 | 412118 |
| 57 | 9534 | 9594 | 4897 | 6950 | 398829 | 473160 |
| 58 | 13310 | 9744 | 4727 | 7191 | 383846 | 444507 |
| 59 | 9334 | 9634 | 4747 | 7040 | 412179 | 383917 |
| 60 | 9153 | 9534 | 4687 | 4677 | 369695 | 454742 |
| 61 | 9385 | 9524 | 6981 | 6960 | 377917 | 572169 |
| 62 | 9274 | 9415 | 4957 | 6660 | 389314 | 420391 |
| 63 | 9144 | 9475 | 6420 | 4637 | 394122 | 385559 |
| 64 | 9334 | 9344 | 4707 | 4547 | 381132 | 382383 |
| 65 | 9294 | 9444 | 6330 | 4596 | 407211 | 382844 |
| 66 | 9054 | 9814 | 4687 | 4627 | 389805 | 379459 |
| 67 | 9124 | 9494 | 4657 | 4627 | 382154 | 389945 |
| 68 | 9344 | 9665 | 4767 | 4627 | 572009 | 400941 |
| 69 | 12158 | 15383 | 4747 | 6960 | 389083 | 424698 |
| 70 | 9374 | 9524 | 4747 | 6810 | 395403 | 423275 |
| 71 | 9224 | 15483 | 4677 | 4677 | 400982 | 393310 |
| 72 | 13740 | 9605 | 4747 | 4677 | 408974 | 386090 |
| 73 | 9274 | 9695 | 4717 | 4698 | 480461 | 384266 |
| 74 | 9344 | 9474 | 4708 | 4637 | 387702 | 390557 |
| 75 | 9454 | 9605 | 4747 | 4627 | 387873 | 446339 |
| 76 | 9334 | 9615 | 4717 | 6149 | 438558 | 414752 |
| 77 | 9354 | 14491 | 4898 | 6971 | 396385 | 616125 |
| 78 | 9875 | 9905 | 4857 | 4878 | 444257 | 594302 |
| 79 | 9564 | 9554 | 4797 | 4697 | 475874 | 491818 |
| 80 | 9324 | 9564 | 4747 | 4657 | 377467 | 386420 |
| 81 | 9364 | 14572 | 4747 | 7321 | 385549 | 585198 |
| 82 | 9584 | 9864 | 4807 | 4767 | 394422 | 412779 |
| 83 | 9474 | 9744 | 4957 | 4757 | 388593 | 385869 |
| 84 | 12669 | 15573 | 6530 | 6790 | 462003 | 439560 |
| 85 | 12088 | 9525 | 4747 | 6840 | 393951 | 384898 |
| 86 | 12940 | 9545 | 6450 | 4607 | 384136 | 412239 |
| 87 | 9264 | 9694 | 4737 | 4717 | 392289 | 392720 |
| 88 | 9324 | 9594 | 4807 | 4707 | 383225 | 399109 |
| 89 | 9334 | 12149 | 4737 | 4697 | 382934 | 385719 |
| 90 | 9434 | 9565 | 4777 | 4687 | 391898 | 385008 |
| 91 | 9574 | 9875 | 4867 | 4798 | 393611 | 411417 |
| 92 | 9995 | 9725 | 4778 | 4757 | 383145 | 385359 |
| 93 | 9484 | 9704 | 4797 | 4677 | 392289 | 395954 |
| 94 | 9264 | 9654 | 4707 | 4707 | 379400 | 389495 |
| 95 | 9224 | 9575 | 4778 | 4627 | 554712 | 390346 |
| 96 | 9243 | 9504 | 4687 | 4737 | 383636 | 399951 |
| 97 | 9324 | 9454 | 4667 | 4627 | 381021 | 381682 |
| 98 | 9234 | 9534 | 4737 | 6980 | 380602 | 392959 |
| 99 | 9204 | 9844 | 4657 | 4737 | 379780 | 400090 |
| 100 | 9384 | 15754 | 4817 | 7220 | 402945 | 658528 |

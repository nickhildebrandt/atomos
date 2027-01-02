# 0546: The template engine's depth, in release and under AddressSanitizer

## The question

The sanitizers' first full run (atomos-build13, 2026-12-30 00:19) ended
three committed inputs of the fuzz targets `render_template` and
`render_operator_template` in a `stack-overflow` of atomos-jinja's code
generator (`compile_expr`, codegen.rs:449; `compile_stmt`, codegen.rs:224;
ESC-19). Did the inputs pass the parser's bounds -- does the parser's limit
bound the code generator at all -- and at what depth does a release build
overflow the smallest stack a program compiles a template on, a thread's of
Rust's, 2 MiB, against the bounds? Is it the sanitizer's frames alone that
break the fuzz harness's 512 KiB? And, after the mend (decision 0030,
amended 2026-12-30): what does each build need at the new bounds, how deep
does Jinja2 go, and what stack does AddressSanitizer's build need?

## The input

Each construct nested `n` deep, one template a construct, rendered against
`t` true, `z` false, `x` 1, `l` `[1]` and `m` `{'k': 1}`:

| Shape | Template |
| --- | --- |
| parens, lists, maps | `{{ ((...x)) }}`, `[[...x]]`, `{'a': {'a': ...x}}` |
| calls, fargs | `{{ f(f(...x)) }}`, `{{ x\|default(x\|default(...x)) }}` |
| notin | `{{ x not in (x not in (...l)) }}` |
| not, neg | `{{ not not ... x }}`, `{{ --...x }}` |
| plus, filters, tests, isnot | `{{ x + 0 + 0 ... }}`, `{{ x\|abs\|abs ... }}`, `{{ x is defined is defined ... }}`, `{{ x is not none is not none ... }}` |
| attrs, items | `{{ m.k.k ... }}`, `{{ l[0][0] ... }}` |
| ifelse, ifchain | `{{ 0 if z else 0 if z else ... x }}`, `{{ x if t if t ... }}` |
| ifs, fors, withs, setblocks, filterblocks | `{% if t %}`, `{% for i in l %}`, `{% with a = 1 %}`, `{% set a %}`, `{% filter upper %}` nested around `x` |
| targets | `{% for ((...a)) in l %}{% endfor %}` |
| setattrs | `{% set m.k.k ... = 1 %}` |
| filterchain, setfilterchain | `{% filter abs\|abs\|...abs %}1{% endfilter %}`, `{% set a \| abs\|...abs %}1{% endset %}{{ a }}` |
| ifsfilters (mixed) | `n` `{% if t %}` around `{{ x\|abs... }}`, `1000 - n - 3` filters |
| callsifelse (mixed) | `n` `x\|default(` around `0 if z else ...x`; before the mend `1000 - 2n - 4` `if` expressions, after it `1000 - n - 3` |

The fuzz targets' committed corpora at the tree measured, and the three
finds' forms at each `n`: `{{0|abs|abs...}}` and `{% if 0 %}...{% endif %}`
nested, for `render_operator_template`, and `P{{ 0 if z else ... 1 }}` for
`render_template` (its first byte, `P`, the plain mode).

## The hardware

atomos-build7 (runs 1 to 3, before the mend), atomos-build14 (run 4) and
atomos-build19 (run 5), each an AMD EPYC 9V45 of 64 processors given, 251
GiB of memory, kernel 6.12.122+deb13-cloud-amd64; rustc 1.101.0
(4fe83d837 2026-12-22); Jinja2 3.1.6, Debian's, under Python 3 at its
default recursion limit of 1,000.

## The command lines

Scratch scripts run on the build VM as
`bash -c 'nice -n 19 bash <script>'` from a checkout of the tree
a75bfb80b5 (runs 1 to 3) and of it with the block's changes (runs 4 and
5). Each probe is a binary outside the workspace that depends on the
crate by path:

```rust
// depthprobe <shape> <n> <KiB> render: the template of `shape` nested `n`
// deep, compiled and rendered on a thread of <KiB>; prints `ok <bytes>`,
// `refused <kind>` (compile) or `rendered-refused <kind>`; an overflow aborts.
let source = template(&shape, n);
let out = std::thread::Builder::new()
    .stack_size(kib << 10)
    .spawn(move || run(&source, render))
    .unwrap()
    .join()
    .unwrap();
println!("{out}");
```

Its release profile is the workspace's (`opt-level = 3`, `lto = "fat"`,
`codegen-units = 1`, `panic = "abort"`, `overflow-checks = true`), its
`dev` profile the fuzz workspace's (`opt-level = 1`,
`debug = "line-tables-only"`, atomos-jinja at `opt-level = 3`), the
replay's build. A second copy of the crate with both bounds set to
`usize::MAX / 4` (`sed` on `MAX_RECURSION` and `MAX_DEPTH`; before the mend
on `MAX_RECURSION` and `MAX_EXPRESSION_DEPTH`) gives the depth at which a
stack overflows. For each shape:

- the bound: the largest `n` the real crate does not refuse with a syntax
  error, by bisection over 1 to 6,000, on 64 MiB;
- the need: the smallest stack, in steps of 4 KiB, on which the release
  build and the replay's build answer at the bound, by bisection;
- the overflow: the smallest `n` the lifted build does not answer on 2 MiB
  and on 512 KiB, by bisection over 1 to 400,000.

The fuzz targets were built as the sanitizers' job builds them -- `cargo
--config <host config> build --locked --manifest-path fuzz/Cargo.toml
--target x86_64-unknown-linux-gnuasan`, the host configuration of
atomos-build13 (`-C target-cpu=x86-64-v3`, Debian's tss2 libraries named)
-- and as the replay builds them, and every committed input run once,
`ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1`, under
`prlimit --cpu=120:121 --core=0`. A copy of the harness (`fuzz/src/lib.rs`)
reading its stack from `FUZZSTACK` gave each input's need by bisection in
steps of 4 KiB, in both builds; the finds' forms were bisected in `n` for
the least that overflows 512 KiB under AddressSanitizer, run three times
at each end. Jinja2's depth is the largest `n` that
`jinja2.Environment().from_string(...).render(...)` answers without
`RecursionError`, by bisection over 1 to 20,000.

## The raw numbers

### Before the mend (a75bfb80b5)

The three finds, and the harness's stack each input needs (KiB):

| Target | Input | Nesting | AddressSanitizer | Replay |
| --- | --- | --- | --- | --- |
| `render_operator_template` | `at-the-depth-bound-filters.j2` | 998 filters | 6,244 (overflowed 512) | 180 |
| `render_operator_template` | `at-the-depth-bound-blocks.j2` | 149 `{% if %}` | 780 (overflowed 512) | 180 |
| `render_template` | `if-expression-chain.j2` | 900 `if` in `else`, 900 chained | 5,548 (overflowed 512) | 256 |
| `render_operator_template` | `at-the-depth-bound-parentheses.j2` | 74 brackets | 332 | 212 |

The corpora: AddressSanitizer's build failed 1 of 2,180 inputs of
`render_template` and 2 of 1,650 of `render_operator_template`, the three
above, each `SUMMARY: AddressSanitizer: stack-overflow` at codegen.rs:449,
:224 and :449; the replay's build failed none. `render_template`'s seeds
`at-the-depth-bound-*` lacked the mode byte its input begins with and were
read as plain text: 8 KiB each.

Release and replay at the bounds, and the overflow with the bounds lifted:

| Shape | Bound | Release (KiB) | Replay (KiB) | Overflows 2 MiB at | Overflows 512 KiB at |
| --- | --- | --- | --- | --- | --- |
| parens, lists, maps, notin | 74 | 208 | 208 | 768 | 190 |
| calls | 148 | 376 | 428 | 832 | 205 |
| fargs | 148 | 360 | 376 | 870 | 215 |
| not | 148 | 52 | 52 | 7,249 | 1,788 |
| neg | 148 | 76 | 44 | 4,833 | 1,192 |
| plus | 998 | 164 | 180 | 13,068 | 3,237 |
| filters, tests, attrs | 999 | 164 | 180 | 13,067 to 13,068 | 3,237 |
| items | 997 | 164 | 180 | 13,068 | 3,237 |
| ifelse | 998 | 276 | 276 | 7,676 | 1,893 |
| ifchain | 998 | 164 | 180 | 13,068 | 3,237 |
| ifs | 149 | 164 | 176 | 1,978 | 489 |
| fors | 149 | 172 | 176 | 1,865 | 461 |
| withs | 148 | 148 | 212 | 2,213 | 547 |
| setblocks | 150 | 148 | 224 | 2,178 | 539 |
| filterblocks | 150 | 136 | 200 | 2,420 | 599 |
| targets | 149 | 76 | 60 | 4,504 | 1,114 |

Mixed, within both bounds: callsifelse at `n` 148, 100, 50 and 20 needed
544, 456, 368 and 312 KiB in release and 560, 468, 372 and 316 in the
replay's build -- past the fuzz harness's 512 KiB; ifsfilters at 100 and 50,
164 and 180.

The chains the parser read flat, the real crate, release, on 2 MiB:

| Shape | 999 to 5,000 | 20,000 and 100,000 |
| --- | --- | --- |
| setattrs | answered | `fatal runtime error: stack overflow, aborting` |
| filterchain | answered | the same |
| setfilterchain | answered | the same |
| isnot | answered at 999; refused from 1,000 (its links counted, each `is not` two nodes) | refused |

### After the mend (run 4, atomos-build14; run 5, atomos-build19)

| Shape | Bound | Release (KiB) | Replay (KiB) | Overflows 2 MiB at | Overflows 512 KiB at |
| --- | --- | --- | --- | --- | --- |
| parens, lists, maps, notin | 74 | 164 | 176 | 989 | 245 |
| calls | 148 | 352 | 360 | 882 | 218 |
| fargs | 148 | 316 | 304 | 989 | 245 |
| not | 148 | 56 | 52 | 6,870 | 1,697 |
| neg | 148 | 32 | 40 | 13,068 | 3,237 |
| plus, filters, tests, attrs, items | 997 | 164 | 180 | 13,067 to 13,068 | 3,237 |
| isnot | 498 | 164 | 180 | 6,534 | 1,619 |
| ifelse, ifchain | 997 | 164 | 180 | 13,068 | 3,237 |
| ifs, fors | 149 | 136, 148 | 152 | 2,375, 2,214 | 587, 548 |
| withs | 148 | 120 | 184 | 2,720 | 672 |
| setblocks, filterblocks | 150 | 124, 108 | 196, 176 | 2,667, 3,039 | 660, 753 |
| targets | 149 | 132 | 60 | 2,464 | 609 |
| setattrs, filterchain, setfilterchain | 997 | 164 | 180 | 13,066 to 13,069 | 3,236 to 3,239 |

Each answered at its bound and was refused a level past it with a syntax
error. Mixed: callsifelse at 148, 100, 50, 20 and 1 needed 316, 216, 168,
168 and 164 KiB in release, 304, 208, 188, 184 and 180 in the replay's
build; ifsfilters at 148 to 1, at most 164 and 180.

The corpora at the mend, AddressSanitizer's build on its 16 MiB and the
replay's on 512 KiB: `render_template` 0 of 2,188 failed in each,
`render_operator_template` 0 of 1,658, `hold_the_fixed_stack` 0 of 2. The
harness's stack each seed at the bound needs (KiB), the two targets within
32 KiB of each other:

| Seed | AddressSanitizer | Replay |
| --- | --- | --- |
| `at-the-depth-bound-filters`, `-operators`, `-tests`, `-if`, `-else`, `-block-filters` | 6,236 to 6,240 | 180 to 184 |
| `at-the-depth-bound-set-attributes` | 6,228 | 180 |
| `at-the-depth-bound-mixed` | 6,260 to 6,268 | 304 to 308 |
| `at-the-depth-bound-statements` | 5,952 | 180 to 184 |
| `at-the-depth-bound-blocks` | 776 to 780 | 148 to 152 |
| `at-the-depth-bound-calls` | 696 to 700 | 364 |
| `at-the-depth-bound-parentheses` | 296 to 300 | 176 to 180 |
| `if-expression-chain` | 5,544 | 164 |

The finds minimised (run 5), the least nesting of each form that overflows
512 KiB under AddressSanitizer, three runs of three at the upper end, and
the stack the lower end needs:

| Form | Overflows at | Below it | Bytes |
| --- | --- | --- | --- |
| filters, `render_operator_template` | 191 (3 of 3) | 190: 2 of 3, needs 512 KiB | 769 |
| `{% if %}` blocks, `render_operator_template` | 119 (3 of 3) | 118: 0 of 3, 512 KiB | 2,499 |
| `if` in `else`, `render_template` | 191 (3 of 3) | 190: 0 of 3, 512 KiB | 2,300 |

AFL's instrumented build (run 6, atomos-build13, 2026-12-30 05:40, the
tree after the review's fix round, each node carrying the place of its
deepest leaf): the same harness copy built by `cargo afl build` with
`RUSTFLAGS="-C target-cpu=x86-64-v3"`, as the fuzz stage builds it, beside
the replay's build, each seed's need bisected as above (KiB, the two
targets within 4 KiB of each other):

| Seed | AFL | Replay |
| --- | --- | --- |
| `at-the-depth-bound-calls` | 456 to 460 | 364 to 368 |
| `at-the-depth-bound-mixed` | 400 | 308 |
| `at-the-depth-bound-filters`, `-operators`, `-tests`, `-if`, `-else`, `-block-filters`, `-set-attributes`, `-statements`, `-parentheses` | 212 to 216 | 180 to 184 |
| `at-the-depth-bound-blocks` | 168 | 152 |

A need under some 130 KiB cannot be told apart this way: the kernel maps
the main thread 128 KiB of stack at its start, whatever the limit set
after it, so such an input passes on the least size tried, 8 KiB -- the
minimised finds in the replay's build, and all but the blocks (140 KiB)
in AFL's.

Jinja2 3.1.6 at Python's recursion limit of 1,000, the deepest it renders:
69 brackets, 69 calls, 69 calls of `default` nested; 328 `not`, filters,
lookups and chained `if`; 327 `+ 0` and filters of a `{% filter %}` block;
246 `if` in `else`; 244 `{% if %}` and `{% for %}` blocks.

## The conclusion

- The parser's bounds did not bound the code generator. A chain's links
  were counted where the parser knew of them; three chains -- a
  `{% filter %}` block's and a `{% set %}` block's filters and what `set`
  sets -- nested the tree without a bound (a release build overflowed 2 MiB
  at 20,000), comparisons and `is not` nested uncounted, and a mix of calls
  and `else` within both bounds needed 544 KiB of release stack, past the
  fuzz harness's 512. The three finds were within the bounds: in release
  each needs 164 to 276 KiB, and only AddressSanitizer's frames -- some 35
  times the replay's for an expression -- break 512 KiB, at 191 filters, 119
  blocks and 191 `if` expressions. Both causes are mended: the tree's depth
  is one bound, 1,000 levels, checked where each node is made (decision
  0030, amended 2026-12-30), and AddressSanitizer's build has 16 MiB.
- At the new bounds a release build needs at most 352 KiB (148 calls
  nested), a sixth of 2 MiB; the code generator over the deepest tree 164
  KiB, which 2 MiB holds to 13,000 levels. Of the fuzz targets' 512 KiB
  the replay build needs at most 368 KiB and AFL's 460, both the 148
  nested calls the parser's recursion allows.
- Under AddressSanitizer every seed at a bound needs at most 6,268 KiB,
  under half the 16 MiB its build runs on; the 512 KiB of the other builds
  overflows there at under a fifth of the tree's bound.
- Jinja2 refuses less deep than either bound: 69 brackets or calls against
  the parser's 74 and 148, 327 or 328 links of a chain against the tree's
  997.
- Read for the same, beside the measurement: the evaluator runs the
  instructions in a loop, its frames a list bounded at 500 and values
  nested at most 100 deep, and recurses over no tree; the tree's drop
  recurses through its boxes as deep as the tree, now bounded by it; the
  parser recursed per nested `else` of an `if` expression, outside its
  own bound in mixes (ifelse needed 276 KiB at 998, 164 after the loop).
  MiniJinja 3.1.0, the newest, bounds its parser's recursion at 150 on
  primaries, `if` expressions and statements alone (`MAX_RECURSION`,
  `src/compiler/parser.rs`): no bound on a chain, signs and nested `else`
  unguarded, its `stacker` feature only for the evaluator's nested calls.

# 0032 — Paying for the work inside values

**Date:** 2026-10-11 · **Question:** what does it cost a template that the
engine now pays fuel for the work one instruction does inside its values —
the items an iteration yields, text compared or counted, a table's keys copied
out — and what did that work cost before it was paid for?

## Why it was measured

A fuzzing campaign on `render_template` found a template that took 8.4
seconds at a fuel of 100,000: `zip(*100000*'…')` pushed fourteen million
arguments in one instruction. The engine counted instructions, text written
and lists made; it did not count what one instruction did inside a value, and
much of what a template can ask for is exactly that — two lists that share
their items compared as often as they share them, a 16 MiB text compared in a
loop, a sum over a hundred thousand items. [Decision
0030](../decisions/0030-the-template-engine-is-ours.md) now says what is paid
for; this is what it costs.

## What was measured

The program of [measurement 0031](0031-the-template-engine.md), its ten cases
and context unchanged, with both of its engines atomos-jinja: as committed at
`c4e480f`, and with the change. The same release build — fat LTO, one codegen
unit, the default x86-64 target, no overflow checks — on the same machine,
with nothing else running but a desktop and an idle virtual machine. Best of
five, three runs.

## Measured

| Case | before | after | after ÷ before |
| --- | --- | --- | --- |
| firewall ruleset | 2,800–2,840 ns | 2,770–2,840 ns | 0.98–1.00 |
| loop, attribute, filter | 4.48–4.55 ms | 4.51–4.60 ms | 1.00–1.01 |
| map, join | 6.07–6.65 ms | 5.97–6.06 ms | 0.91–0.99 |
| printf | 4.45–4.48 ms | 4.56–4.59 ms | 1.02–1.03 |
| range, empty body | 2.18–2.20 ms | 2.20–2.21 ms | 1.00–1.01 |
| list, empty body | 3.18–3.19 ms | 3.27–3.34 ms | 1.02–1.05 |
| list, loop.index | 7.74–7.77 ms | 7.75–7.80 ms | 1.00–1.01 |
| range(1) many times | 16.08–16.42 ms | 17.45–17.84 ms | 1.08–1.09 |
| nested loops to the fuel | 233.2–233.6 ms | 235.8–239.5 ms | 1.01–1.03 |
| compile a 30 KB template | 0.522–0.529 ms | 0.528–0.540 ms | 1.01–1.02 |

`range(1) many times` alone, the two engines taking turns five times: 16.12 to
16.43 ms before, 17.55 to 17.90 ms after — 1.3 ms for 100,000 loops started,
some 13 ns each. Callgrind counts 3,004,950,358 instructions before and
3,048,951,377 after for that case, 1.5 % more: the counter is read where the
state's was, at no more cost in instructions, and the rest is where the code
lands.

**The first form of the change paid for every item a loop went through as
well as for the loop's turn**, which made a loop's turn cost two fuel and its
range's iterator a box inside a box: `range, empty body` 1.21–1.22,
`range(1) many times` 1.14, and `nested loops to the fuel` ran out of fuel
where it had used a fifth of it, at 1.19. A loop's turns are instructions,
paid for as instructions; only what the items do inside — a zip's tuples, a
chain's parts — is paid as it happens. That is the form measured above.

## What it bounds

The same templates at a build's fuel of 50 million, before and after, each
stopped after two minutes:

| Template | before | after |
| --- | --- | --- |
| `zip(*100000*'…')`, a text of 140 characters | refused after 2.28 s | refused after 7.6 ms |
| `range(30000)\|zip(*[range(30000)]*29999)\|list` | rendered after 20.3 s | out of fuel after 1.06 s |
| two lists doubled 60 times, compared | running at 120 s | out of fuel after 1.02 s |
| two texts of 16 MiB, compared ten million times | running at 120 s | out of fuel after 0.11 s |
| a text of 16 MiB, counted ten million times | running at 120 s | out of fuel after 0.05 s |
| a chain of 100,000 tables, looked up ten million times | running at 120 s | out of fuel after 0.70 s |
| a list of 100,000 items, summed ten million times | running at 120 s | out of fuel after 1.15 s |

Of the five still running at two minutes, the comparison of lists doubled 60
times goes through 2^60 items, which nothing finishes; the other four repeat
their work ten million times, and at the rate each shows at a million fuel
that is from some forty minutes (the texts compared) to some eight hours (the
sum). After, the longest any of them takes to run out is about a second — the
decision's "some seconds' work and no more".

**Amended 2026-12-26** ([measurement 0419](0419-the-fuel-wall.md)): the 64
bytes a fuel held for text copied, compared and counted, the work measured
here, and not for text that a filter reads a character at a time, lays into
lines or reads as markup. The fuel wall of 0419 -- every built-in that walks
text, a list or a table, looped at its worst input to the default fuel --
ran up to 96 seconds on the engine this measurement left (a list of floats
written out), 74 (`striptags` over named character references) and 33
(`wordwrap`). After walks were priced by their rate and the slowest made
fast, every render runs out within about a second, where a plain loop
takes a third of one: the slowest, `groupby`, in 1.01 seconds. The sum of a
hundred thousand items took 2.14 seconds to the fuel on a build VM under
load, and 0.74 after, each addition paid for as an instruction.

Memory too: `([1]|chain(*[range(100000)]*1000))|reverse|first` peaked at
2.3 GB before running out of fuel after 1.94 s — the depth walk gathered the
chain's hundred million items before paying for any — and peaks at 3.7 MB
now, out of fuel after 0.68 s.

The campaign's whole queue, 31,848 inputs, rendered twice each through the
changed engine: no panic, and the slowest 23.5 ms.

## What it costs

Nothing a build notices: a few per cent on a microbenchmark of starting loops,
less or nothing elsewhere, and `map, join` faster. A build renders its
templates in milliseconds.

## Commands

The program of 0031, with its dependencies the engine twice — the committed
one under another name:

```sh
git -C atomos archive c4e480f crates/atomos-jinja | tar -x -C before
# in before/crates/atomos-jinja/Cargo.toml: name = "atomos-jinja-before",
# the workspace's fields written out, and [lib] name = "before"
cargo build --release
./target/release/engine-bench                           # every case, both
./target/release/engine-bench new "range(1) many times" # one case, one engine
```

```toml
[dependencies]
before = { package = "atomos-jinja-before", path = "before/crates/atomos-jinja" }
atomos-jinja = { path = "atomos/crates/atomos-jinja" }
```

`old()` in the program renders with `before::`, as `new()` does with
`atomos_jinja::`.

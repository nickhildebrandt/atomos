# 0031 — The template engine against the one it came from

**Date:** 2026-10-11 · **Question:** what does atomos's own template engine,
`atomos-jinja` ([decision 0030](../decisions/0030-the-template-engine-is-ours.md)),
cost in time against MiniJinja 2.24.0 as atomos carried it — given that it
pays for work MiniJinja does not count, and refuses what MiniJinja let run?

## What was measured

One program links both engines and renders the same ten templates with the
same values through each; its source is at the end. Each engine is set up as
atomos uses it: MiniJinja as `atomos-template` set it up at `b32bc76` — strict
undefined, nothing escaped, the final line break kept, 50 million units of fuel
— and atomos-jinja with the same fuel, which is the whole of its configuration.
Every case compiles its template and renders it `repeat` times; a run's time is
the mean of those, and each case runs five times per engine, the best kept.
Beside the times the program prints what each engine rendered — the output's
length, or the kind of error — and it is the same for both in every case.

| Case | Template | What it exercises |
| --- | --- | --- |
| firewall ruleset | `BASELINE` of `crates/atomos-modules/src/firewall.rs` at `b32bc76`, its seven slots forty rules each | what a build with a firewall renders: mostly text |
| loop, attribute, filter | 20,000 turns of `{{ i }} {{ items[i % 10].name\|upper }}` | arithmetic, lookups, a filter, printing |
| map, join | 100 × `range(1000)\|map('string')\|join(',')\|length` | a filter applying a filter, a list made and joined |
| printf | 10,000 × `'%05d %s %.3f'\|format(i, 'x', i / 7)` | Python's `%` |
| range, empty body | `{% for j in range(100000) %}{% endfor %}` | what a loop costs by itself |
| list, empty body | the same over a list of 100,000 integers | |
| list, loop.index | the same, printing `loop.index` | the `loop` object |
| range(1) many times | 100,000 loops of one turn | starting and ending a loop |
| nested loops to the fuel | 100,000 × 100 empty turns | ten million turns, a fifth of the fuel |
| compile a 30 KB template | 500 lines of `{% if %}`, a filter, `~` and text | lexer, parser, code generator |

**The machine:** AMD Ryzen 7 PRO 8700G, 8 cores, 16 threads, 62 GiB; Linux
6.12.107 (Debian 13); rustc 1.99.0. Both engines in one release binary — fat
LTO, one codegen unit, the default x86-64 target and no overflow checks, where
the workspace builds for x86-64-v3 with them — on a desktop otherwise idle but
for two fuzzers holding two of the sixteen threads.

## Measured

The time of one compile and render, three runs of the program as built
above:

| Case | MiniJinja | atomos-jinja | atomos-jinja ÷ MiniJinja |
| --- | --- | --- | --- |
| firewall ruleset | 2,883 / 2,893 / 2,943 ns | 2,906 / 2,915 / 2,929 ns | 1.00–1.01 |
| loop, attribute, filter | 4.474 / 4.432 / 4.432 ms | 4.601 / 4.616 / 4.680 ms | 1.03–1.06 |
| map, join | 6.691 / 6.706 / 6.621 ms | 6.359 / 6.244 / 6.327 ms | 0.93–0.96 |
| printf | 7.281 / 7.191 / 7.274 ms | 4.672 / 4.631 / 4.658 ms | 0.64 |
| range, empty body | 2.704 / 2.703 / 2.711 ms | 2.262 / 2.260 / 2.252 ms | 0.83–0.84 |
| list, empty body | 3.694 / 3.665 / 3.691 ms | 3.305 / 3.292 / 3.287 ms | 0.89–0.90 |
| list, loop.index | 8.248 / 8.247 / 8.189 ms | 8.027 / 7.986 / 7.896 ms | 0.96–0.97 |
| range(1) many times | 16.908 / 16.247 / 16.490 ms | 17.158 / 16.786 / 16.948 ms | 1.01–1.03 |
| nested loops to the fuel | 286.4 / 283.9 / 283.2 ms | 243.4 / 240.8 / 243.9 ms | 0.85–0.86 |
| compile a 30 KB template | 0.502 / 0.497 / 0.503 ms | 0.546 / 0.546 / 0.545 ms | 1.08–1.10 |

**Instructions**, counted by callgrind for the whole process of one case —
building the values once included, which is the same work for both:

| Case | MiniJinja | atomos-jinja | ÷ |
| --- | --- | --- | --- |
| firewall ruleset | 117,884,248 | 120,712,265 | 1.02 |
| loop, attribute, filter | 1,509,608,849 | 1,510,264,282 | 1.00 |
| map, join | 2,098,037,053 | 2,013,795,156 | 0.96 |
| printf | 2,525,370,177 | 1,508,083,895 | 0.60 |
| range, empty body | 2,456,444,699 | 1,551,436,113 | 0.63 |
| list, empty body | 2,811,276,330 | 1,876,252,607 | 0.67 |
| list, loop.index | 2,568,307,624 | 2,245,037,680 | 0.87 |
| range(1) many times | 3,100,959,471 | 3,010,968,106 | 0.97 |
| nested loops to the fuel | 15,513,505,428 | 10,110,809,687 | 0.65 |
| compile a 30 KB template | 469,023,972 | 483,150,008 | 1.03 |

**With the workspace's settings** — x86-64-v3 and overflow checks, as atomos
itself is built — three runs, and one run with each setting alone:

| Case | v3 and checks | v3 alone | checks alone |
| --- | --- | --- | --- |
| firewall ruleset | 0.98–0.99 | 0.93 | 0.95 |
| loop, attribute, filter | 1.03–1.05 | 1.05 | 1.04 |
| map, join | 0.82–0.93 | 0.98 | 0.84 |
| printf | 0.67–0.76 | 0.65 | 0.66 |
| range, empty body | 0.94–0.98 | 0.96 | 0.85 |
| list, empty body | 0.99–1.01 | 1.00 | 0.91 |
| list, loop.index | 1.12–1.15 | 0.97 | 0.99 |
| range(1) many times | 1.02–1.09 | 1.05 | 0.95 |
| nested loops to the fuel | 0.96–0.97 | 0.95 | 0.85 |
| compile a 30 KB template | 1.04 | 1.07 | 1.01 |

The loops move with the build where the work does not: `range(1) many times`
is 2,995 million instructions with the checks alone and 3,009 million with
both, the same calls in the same numbers, and yet 16.5 ms against 17.4–22.0.
Where an engine's hottest loop lands in the code decides more there than the
instructions in it, and it lands elsewhere in each build — for MiniJinja too,
whose loops happen to suffer less from this one.

## Where it was before, and what moved it

The engine as it stood once its behaviour was settled — every bound in place,
its tests passing — was slower on every case but `printf`:

| Case | before (three runs) | now |
| --- | --- | --- |
| firewall ruleset | 1.06–1.11 | 1.00–1.01 |
| loop, attribute, filter | 1.11–1.16 | 1.03–1.06 |
| map, join | 1.15–1.43 | 0.93–0.96 |
| printf | 0.73–0.74 | 0.64 |
| range, empty body | 1.12–1.15 | 0.83–0.84 |
| list, empty body | 1.10–1.12 | 0.89–0.90 |
| list, loop.index | 1.27–1.32 | 0.96–0.97 |
| range(1) many times | 1.11–1.14 | 1.01–1.03 |
| nested loops to the fuel | 1.14–1.16 | 0.85–0.86 |
| compile a 30 KB template | 1.09–1.10 | 1.08–1.10 |

Each cause was found by comparing the two engines' callgrind profiles case by
case, and each change kept only where it measured:

- **A frame was 144 bytes**, past what the compiler moves inline: every loop
  started with three calls to `memcpy`. Holding the items around the current
  one behind a box made only for loops that ask for them, and boxing a frame's
  table of names, made it 112. The calls are gone, and `range(1) many times`
  went from 19.0–19.2 ms to 17.6–17.8 ms, MiniJinja taking 16.3–18.0 in the
  same runs.
- **A frame's names were a tree** that each turn of a loop cleared, so that
  setting the loop's variable allocated a node and the next turn freed it —
  MiniJinja does the same. Up to sixteen names are a list now, cleared in
  place; past that a tree again, so that a template with thousands of names
  does not make every lookup a walk. Against the tree: `range, empty body`
  2.96 to 2.71 ms, `list, loop.index` 10.76 to 9.72 ms.
- **A range's numbers were worked out in `i128`**, with a choice per number of
  how to hold it: 60 instructions a number, against MiniJinja's 11. Where the
  numbers and the step fit an `i64`, a plain stepper does it in 24.
- **Every loop that named `loop` kept the items around the current one**, a
  look ahead, two copies and a lock each turn, for `loop.previtem` and
  `loop.nextitem`. Now only a loop whose body may ask for those two does:
  `loop.index` alone no longer pays for them, 1.20 to 1.04 by this change.
- **Text was read as text to be paid for**, which checks short text for being
  UTF-8 each time; printing text went through Rust's formatting, an integer's
  text through a writer that counts. Paid by its bytes now, written as it is,
  converted by the integer's own conversion: `map, join` 1.13 to 0.94, the
  loop with a filter 1.11 to 1.03.
- **The lexer's three smallest helpers** stayed calls once the compiler was
  left to decide. Inlined again (a justified `allow` in `lexer.rs`): compiling
  the 30 KB template took 0.546, 0.546, 0.564, 0.550 and 0.561 ms, against
  0.573, 0.613, 0.591, 0.575 and 0.598 ms.

## What it costs

What holds in every build: `printf` a quarter to a third faster than
MiniJinja, `map, join` faster, compiling 1–10 % slower — with three per cent
more instructions, spread over the lexer, the parser and the code generator,
each of which does more than it did: reading numbers as Jinja2 reads them,
counting how deep an expression goes and where `loop` is read, compiling call
arguments in Python's order. The loops do the same work in fewer instructions
or as many, and take from 15 % less time to 15 % more depending on the build,
which is to say the same.

What the bounds cost is in all of these numbers — fuel for text written and
made, a list paid for by its items, every list and table an instruction makes
walked for its depth: the figures are the engine with them.

In a build none of it matters: a build renders its templates in milliseconds
and takes forty seconds ([0030](0030-the-tree-kept-from-run-to-run.md)). The
decision did not hang on speed; it was measured so that taking the engine over
is known to have cost none worth naming.

## Commands

```sh
git -C atomos worktree add --detach ../atomos-b32bc76 b32bc76   # MiniJinja as carried
cd engine-bench          # the program below, beside both checkouts
cargo build --release
./target/release/engine-bench                         # every case, both engines
./target/release/engine-bench new "range, empty body" # one case, one engine
# the workspace's settings: overflow-checks = true in the profile, and
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release
valgrind --tool=callgrind --callgrind-out-file=cg.new \
  ./target/release/engine-bench new "range, empty body"
callgrind_annotate cg.new
```

`Cargo.toml`:

```toml
[package]
name = "engine-bench"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
# MiniJinja 2.24.0 with the Q-104 patch, as that commit carried it in its tree
minijinja = { path = "../atomos-b32bc76/<the carried copy>", default-features = false, features = ["builtins", "debug", "fuel", "serde"] }
atomos-jinja = { path = "../atomos/crates/atomos-jinja" }

[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
debug = "line-tables-only"

[workspace]
```

`src/baseline.rs` is `pub const BASELINE: &str = …;`, the constant of that
name from `crates/atomos-modules/src/firewall.rs` at `b32bc76`. `src/main.rs`:

```rust
//! The engine before and after: MiniJinja 2.24.0 as atomos carried it, and
//! atomos-jinja, rendering the same templates with the same values.
use std::time::{Duration, Instant};

mod baseline;

const FUEL: u64 = 50_000_000;

struct Case {
    name: &'static str,
    template: String,
    repeat: u32,
}

fn cases() -> Vec<Case> {
    vec![
        // The ruleset atomos-modules writes, its seven slots filled with forty
        // rules each from the context.
        Case { name: "firewall ruleset (slots)", template: baseline::BASELINE.to_owned(), repeat: 2000 },
        Case { name: "loop, attribute, filter", template: "{% for i in range(20000) %}{{ i }} {{ items[i % 10].name|upper }}\n{% endfor %}".into(), repeat: 20 },
        Case { name: "map, join", template: "{% for i in range(100) %}{{ range(1000)|map('string')|join(',')|length }}{% endfor %}".into(), repeat: 20 },
        Case { name: "printf", template: "{% for i in range(10000) %}{{ '%05d %s %.3f'|format(i, 'x', i / 7) }}\n{% endfor %}".into(), repeat: 20 },
        Case { name: "range, empty body", template: "{% for j in range(100000) %}{% endfor %}".into(), repeat: 50 },
        Case { name: "list, empty body", template: "{% for j in big %}{% endfor %}".into(), repeat: 50 },
        Case { name: "list, loop.index", template: "{% for j in big %}{{ loop.index }}{% endfor %}".into(), repeat: 20 },
        Case { name: "range(1) many times", template: "{% for i in range(100000) %}{% for j in range(1) %}{% endfor %}{% endfor %}".into(), repeat: 10 },
        Case { name: "nested loops to the fuel", template: "{% for i in range(100000) %}{% for j in range(100) %}{% endfor %}{% endfor %}".into(), repeat: 3 },
        Case { name: "compile a 30 KB template", template: format!("{}{}", "{% if x %}{{ a.b|default('c') ~ 'd' }}{% endif %} text text text\n".repeat(500), "{{ 1 }}"), repeat: 50 },
    ]
}

fn slot_text() -> String {
    "\t\tip saddr 192.0.2.0/24 tcp dport 22 accept\n".repeat(40)
}

fn old(case: &Case) -> (Duration, String) {
    let mut env = minijinja::Environment::new();
    env.set_auto_escape_callback(|_| minijinja::AutoEscape::None);
    env.set_undefined_behavior(minijinja::UndefinedBehavior::Strict);
    env.set_fuel(Some(FUEL));
    env.set_keep_trailing_newline(true);
    let items: Vec<minijinja::Value> = (0..10)
        .map(|n| minijinja::Value::from_iter([("name", minijinja::Value::from(format!("item{n}")))]))
        .collect();
    let slot = slot_text();
    let ctx = minijinja::Value::from_iter([
        ("items", minijinja::Value::from(items)),
        ("x", minijinja::Value::from(true)),
        ("big", minijinja::Value::from((0..100000).collect::<Vec<i64>>())),
        ("a", minijinja::Value::from_iter([("b", minijinja::Value::from("v"))])),
        ("forwarding", minijinja::Value::from(slot.clone())),
        ("guards", minijinja::Value::from(slot.clone())),
        ("limits", minijinja::Value::from(slot.clone())),
        ("named_limits", minijinja::Value::from(slot.clone())),
        ("openings", minijinja::Value::from(slot.clone())),
        ("sets", minijinja::Value::from(slot.clone())),
        ("translation", minijinja::Value::from(slot)),
    ]);
    let start = Instant::now();
    let mut last = String::new();
    for _ in 0..case.repeat {
        let tmpl = env.template_from_named_str("bench", &case.template).expect("compiles");
        last = match tmpl.render(&ctx) {
            Ok(text) => text.len().to_string(),
            Err(error) => format!("{:?}", error.kind()),
        };
    }
    (start.elapsed() / case.repeat, last)
}

fn new(case: &Case) -> (Duration, String) {
    let mut env = atomos_jinja::Environment::new();
    env.set_fuel(FUEL);
    let items: Vec<atomos_jinja::Value> = (0..10)
        .map(|n| [(atomos_jinja::Value::from("name"), atomos_jinja::Value::from(format!("item{n}")))].into_iter().collect())
        .collect();
    let slot = slot_text();
    let pairs: Vec<(&str, atomos_jinja::Value)> = vec![
        ("items", atomos_jinja::Value::from(items)),
        ("x", atomos_jinja::Value::from(true)),
        ("big", atomos_jinja::Value::from((0..100000).collect::<Vec<i64>>())),
        ("a", [(atomos_jinja::Value::from("b"), atomos_jinja::Value::from("v"))].into_iter().collect()),
        ("forwarding", atomos_jinja::Value::from(slot.clone())),
        ("guards", atomos_jinja::Value::from(slot.clone())),
        ("limits", atomos_jinja::Value::from(slot.clone())),
        ("named_limits", atomos_jinja::Value::from(slot.clone())),
        ("openings", atomos_jinja::Value::from(slot.clone())),
        ("sets", atomos_jinja::Value::from(slot.clone())),
        ("translation", atomos_jinja::Value::from(slot)),
    ];
    let ctx: atomos_jinja::Value = pairs.into_iter().map(|(k, v)| (atomos_jinja::Value::from(k), v)).collect();
    let start = Instant::now();
    let mut last = String::new();
    for _ in 0..case.repeat {
        let tmpl = env.template_from_named_str("bench", &case.template).expect("compiles");
        let mut out = Vec::new();
        last = match tmpl.render_to_write(ctx.clone(), &mut out) {
            Ok(()) => out.len().to_string(),
            Err(error) => format!("{:?}", error.kind()),
        };
    }
    (start.elapsed() / case.repeat, last)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 {
        let case = cases().into_iter().find(|case| case.name == args[2]).expect("a case by name");
        let (time, outcome) = if args[1] == "old" { old(&case) } else { new(&case) };
        println!("{time:?} {outcome}");
        return;
    }
    println!("{:<28} {:>12} {:>12} {:>8}   outcome (old / new)", "case", "minijinja", "atomos-jinja", "ratio");
    for case in cases() {
        // Best of five runs, each the mean over its repeats.
        let best = |f: &dyn Fn(&Case) -> (Duration, String)| {
            (0..5).map(|_| f(&case)).min_by_key(|(d, _)| *d).expect("five runs")
        };
        let (a, ao) = best(&old);
        let (b, bo) = best(&new);
        println!(
            "{:<28} {:>10.3?} {:>12.3?} {:>8.2}   {ao} / {bo}",
            case.name, a, b, b.as_secs_f64() / a.as_secs_f64()
        );
    }
}
```

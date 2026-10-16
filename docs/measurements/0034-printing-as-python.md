# 0034 — Printing a list as Python does

**Date:** 2026-10-16 · **Question:** what does it cost the engine to print a
list or a table as Jinja2 does — text in Python's quotes and escapes, with
Python's table of printable characters, and floats as Python writes them
(Q-126) — against printing them as MiniJinja did?

## Why it was measured

Q-126 settled that the engine prints a list and a table as Jinja2 does
([decision 0030](../decisions/0030-the-template-engine-is-ours.md)). Before,
text inside one was written by Rust's debugging form and a float by Rust's
shortest form; now text goes through Python's `repr`, character by character,
asking a table for every one past ASCII, and a float through the engine's own
Python `repr`, which a float printed on its own already used. That the answers
are Jinja2's is the oracle's to say; this is what they cost.

## What was measured

A program that compiles one template and renders it twenty times, reporting
the fastest render, built `--release` with fat LTO and one codegen unit —
twice: against `atomos-jinja` as committed at `cdee24b`, and with the change.
Each template three times per build; the three fastest renders are given.

AMD Ryzen 7 PRO 8700G, 8 cores and 16 threads, 60 GiB, Linux
6.12.107+deb13-amd64; a desktop and an idle virtual machine running beside it.

## Measured

| Template | before | after |
| --- | --- | --- |
| a list of 100,000 short texts | 6.88–7.35 ms | 7.43–7.60 ms |
| a list of 10,000 texts of 100 characters | 1.00–1.07 ms | 1.28–1.35 ms |
| a list of 50,000 texts past ASCII | 4.92–4.99 ms | 4.68–5.43 ms |
| a list of one text of 1 MB | 0.41 ms | 0.66–0.75 ms |
| a list of one text of 1 MB past ASCII | 11.97–12.01 ms | 5.42–5.44 ms |
| a list of 100,000 numbers | 3.01–3.05 ms | 3.02–3.07 ms |
| a table of three, 10,000 times | 6.50–6.62 ms | 6.73–6.78 ms |
| a list of 99,999 floats | 7.60–7.68 ms | 11.12–11.26 ms |
| 100,000 floats, each on its own | 91.3–91.7 ms | 81.8–82.1 ms |

Every output is as long as before but for the list of floats: Python writes
`1e16` as `1e+16`, and the list is 566,661 bytes where it was 533,328.

## What follows

Nothing a build notices. Text past ASCII prints twice as fast, and a long
ASCII text takes 0.3 ms more for a megabyte; why each moved was not looked
into, as neither is time a build spends. A
float in a list costs what a float on its own costs, which is a third more than
Rust's shortest form; writing that form without the six small strings it was
made of on the way made a float on its own a tenth faster, which every float a
template prints gains.

The new float printing was compared with Python's own `repr` on 400,012
floats — 300,000 of random bits, 100,000 of chosen magnitudes, and the edges:
zero both ways, the smallest and largest, ties of the last digit — each in a
list and on its own: all alike, and on its own unchanged from before.

## Commands

```rust
fn main() {
    let template = std::env::args().nth(1).expect("a template");
    let runs: usize = std::env::args().nth(2).map_or(20, |n| n.parse().unwrap());
    let mut environment = atomos_jinja::Environment::new();
    environment.set_fuel(50_000_000);
    let compiled = environment.template_from_named_str("bench", &template).unwrap();
    let mut best = std::time::Duration::MAX;
    for _ in 0..runs {
        let start = std::time::Instant::now();
        let mut out = Vec::new();
        compiled.render_to_write(atomos_jinja::Value::from(()), &mut out).unwrap();
        best = best.min(start.elapsed());
    }
    println!("{best:?}");
}
```

with `atomos-jinja = { path = "…/crates/atomos-jinja" }`, once to the working
tree and once to `git archive cdee24b | tar -x`. The templates, with `P` a
text past ASCII, `M\u00fcnchen stra\u00dfe`, and `E` the character `\u00e9`,
each written into the template as it is:

```text
{{ ['abcdefgh'] * 100000 }}
{{ ['aaaa…a' (100 of them)] * 10000 }}
{{ ['P'] * 50000 }}
{{ ['x' * 1000000] }}
{{ ['E' * 1000000] }}
{{ range(100000)|list }}
{% for i in range(10000) %}{{ {'a': 1, 'b': 'x', 'c': [none, true, 1.5]} }}{% endfor %}
{{ [1.5, 1e16, 0.1] * 33333 }}
{% for i in range(100000) %}{{ i / 7 }}{% endfor %}
```

The floats against Python: each chunk of 2,000 rendered as
`{{ [x, …] }}` and `{{ x }}` a line, with every `x` written as Python's
`repr(x)`, and the output compared with Python's own `repr` of the list and of
each.

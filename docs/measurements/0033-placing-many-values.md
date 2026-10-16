# 0033 — Placing many values

**Date:** 2026-10-16 · **Question:** what does a configuration that prints
many values cost to render, now that it prints at most 100,000 of them (Q-129),
and what did it cost before?

## Why it was measured

Q-129 bounded the values a configuration prints to 100,000, because each is
an account in the parser that holds the result to what was meant ([decision
0021](../decisions/0021-a-value-is-one-value.md)), whatever its size: one list
of two million small values, shared, rendered to 14.7 MB of YAML in 4.1 s and
took 3.2 GB of memory on the way. Measuring at the new bound showed the time
growing with the square of the number of values: a hundred thousand numbers in
one list took 6.9 s, and doubling the count took four times as long.

Callgrind put 95.7 % of the instructions in placing the values: for each event
the parser read, every mark was asked whether it was inside; for each mark,
every scalar was asked whether it held it; a value in a scalar with others was
written in by copying the whole scalar again for each; and a block scalar's
indentation was worked out again for every value in it, from every line of it.
Now the marks, which are in the order of the text, are found by halving; each
scalar and comment is asked only about the marks that start in it; a scalar's
values are written in one pass; and a block's indentation is worked out once.

## What was measured

`render_yaml` called once on each template, in a program of one call that
prints the time it took, built `--release` (opt-level 3, no LTO, line tables) —
twice: against `atomos-template` as committed at `7f6beb0`, before both the
bound and the change, and against the working tree with both. Each template
three times per build; the time is the program's own, around the call; the
peak is `ru_maxrss` of the program, from `getrusage(RUSAGE_CHILDREN)` in a
parent that runs it alone.

AMD Ryzen 7 PRO 8700G, 8 cores and 16 threads, 60 GiB, Linux
6.12.107+deb13-amd64; a desktop and an idle virtual machine running beside it.

## Measured

Fastest and slowest of three runs, and the larger peak.

| Template | before | after | peak before | peak after |
| --- | --- | --- | --- | --- |
| a flow list, 12,500 numbers | 108.5–110.8 ms | 12.5–13.9 ms | 12.5 MiB | 12.7 MiB |
| a flow list, 25,000 numbers | 438.9–448.1 ms | 23.8–29.7 ms | 22.9 MiB | 23.2 MiB |
| a flow list, 50,000 numbers | 1,690–1,755 ms | 45.4–58.7 ms | 39.9 MiB | 42.0 MiB |
| a flow list, 99,998 numbers | 6,813–6,911 ms | 87.7–99.9 ms | 76.3 MiB | 79.3 MiB |
| a flow list, 12,500 texts of 160 | 115.9–117.1 ms | 19.7–20.5 ms | 15.8 MiB | 16.4 MiB |
| a flow list, 25,000 texts of 160 | 461.1–467.5 ms | 36.8–46.9 ms | 31.7 MiB | 30.0 MiB |
| a flow list, 50,000 texts of 160 | 1,715–1,734 ms | 73.0–79.6 ms | 56.9 MiB | 57.0 MiB |
| a flow list, 99,998 texts of 160 | 6,895–7,008 ms | 144.6–158.0 ms | 107.2 MiB | 109.3 MiB |
| one double-quoted scalar, 25,000 | 116.4–119.9 ms | 9.7–9.8 ms | 11.7 MiB | 11.7 MiB |
| one double-quoted scalar, 50,000 | 446.3–450.3 ms | 19.9–22.5 ms | 12.6 MiB | 12.1 MiB |
| one double-quoted scalar, 99,998 | 1,833–1,841 ms | 38.3–39.7 ms | 22.7 MiB | 22.0 MiB |
| one block scalar, 25,000 lines | 4,381–4,453 ms | 10.8–12.4 ms | 11.8 MiB | 11.8 MiB |
| one block scalar, 50,000 lines | 17,498–17,552 ms | 22.0–22.4 ms | 14.5 MiB | 14.1 MiB |
| one block scalar, 99,998 lines | 70,517–70,928 ms | 42.7–43.6 ms | 26.9 MiB | 25.1 MiB |
| one comment, 25,000 | 114.6–120.0 ms | 9.5–10.1 ms | 11.8 MiB | 11.8 MiB |
| one comment, 50,000 | 450.2–453.7 ms | 18.5–21.6 ms | 12.6 MiB | 12.1 MiB |
| one comment, 99,998 | 1,834–1,884 ms | 37.3–44.6 ms | 23.2 MiB | 21.0 MiB |
| a list of 2^17 leaves, shared | 210.1–226.2 ms | refused, 26.6–33.8 ms | 200.9 MiB | 14.7 MiB |
| a list of 2^20 leaves, shared | 2,061–2,073 ms | refused, 113.4–124.9 ms | 1,579.8 MiB | 21.7 MiB |
| a list of 2^21 leaves, shared | 4,103–4,181 ms | refused, 211.3–226.1 ms | 3,156.9 MiB | 28.6 MiB |

Every template rendered to the same text before and after, byte for byte
(compared by SHA-256), but for the shared lists: they print more than 100,000
values — the 2^17 one 262,143, its lists counted with its leaves — and are
refused with `it prints more than 100000 values, which no configuration comes
near`.
The time a refused one still takes is the engine writing the list as Jinja
would, which it does before the value is placed; it is bounded by the 16 MiB
of text, and its memory with it.

Beyond these, both builds rendered every input the fuzzing campaigns of the
template engine and of `render_config` had kept — 58,761 of them, each read as
a configuration with no variables — and the results were compared, an error's
message with its line and column included. 58,755 were the same; the six that
were not print more than 100,000 values, and are now refused for that before
the error they ended with before — a value against text, or the 16 MiB.

## What follows

Placing values is now linear in their number: a doubled count doubles the time
in every kind of place, where before it quadrupled it, and the worst before —
values in one block scalar — took 70 s for a hundred thousand of them. A
configuration at the bound renders in at most a few tenths of a second, and
the most a configuration can make a build hold while rendering is now about
110 MiB, for a hundred thousand texts that together reach the 16 MiB, rather
than 3.2 GB.

## Commands

The program:

```rust
fn main() {
    let template = std::env::args().nth(1).expect("a template");
    let start = std::time::Instant::now();
    let said = atomos_template::render_yaml("probe", &template, &atomos_template::Context::new());
    match said {
        Ok(text) => println!("ok {} bytes", text.len()),
        Err(error) => println!("err: {error}"),
    }
    println!("took {:?}", start.elapsed());
}
```

with `atomos-template = { path = "…/crates/atomos-template" }`, once to the
working tree and once to `git archive 7f6beb0 | tar -x`. The templates, with
`N` the count and `D` the depth:

```text
a: [{% for i in range(N) %}{{ 1 }}, {% endfor %}]
a: [{% for i in range(N) %}'{{ 'x' * 160 }}', {% endfor %}]
a: "{% for i in range(N) %}{{ 1 }} {% endfor %}"
a: |
{% for i in range(N) %}  {{ 1 }}
{% endfor %}
# {% for i in range(N) %}{{ 1 }} {% endfor %}
a: 1
{% set ns = namespace(x=[0]) %}{% for i in range(D) %}{% set ns.x = [ns.x, ns.x] %}{% endfor %}a: {{ ns.x }}
```

Each run as `python3 peak.py ./tplprobe "$template"`, where `peak.py` runs the
program and prints `resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss`
after it. The profile: `valgrind --tool=callgrind` on the flow list of 6,000
numbers, before. The comparison: the same program, given the directories of
the campaigns' queues, renders each file in them in name order and prints the
file, `ok` or `err`, and a hash of the text or the message; the two lists are
compared line for line.

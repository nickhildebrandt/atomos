# 0247: The template engine's stack and its folding's memory, by build

## The question

`atomos-jinja` compiles and renders every template its parser's bounds
allow on a thread of 1 MiB of stack: the tests run the deepest ones there
(`tests/api.rs`, `SMALL_STACK`), and the fuzz target `render_template`
runs every input there (`STACK`), so that a nesting a bound misses
overflows within kilobytes of input rather than past AFL's largest input of
1 MB (CONTRIBUTING section 7, the depth rule). Is 1 MiB at least twice
what the deepest template needs in every build that runs it -- the tests'
build, the release build, the instrumented build AFL runs and the build
coverage is measured in? And does leaving the repeats of large text to the
render, rather than folding them before it (decision 0030, amended
2026-12-23), keep a template's compilation small?

## The input

The deepest template of each kind the bounds allow (the parser's nesting
of 150 and its 1,000 links), as the test
`the_deepest_template_the_bounds_allow_runs_on_a_small_stack` writes them,
and two templates of a thousand dead repeats:
`{% if false %}{{ 'a' * 16000000 }}{% endif %}` (`repeats`, which a
folding without its 1 KiB bound made 16 GB of) and the same with 16 bytes
(`small`). Each runs against `t` true and `z` false.

## The hardware

atomos-build13: AMD EPYC 9V45 (64 processors given), 251 GiB of memory,
kernel 6.12.122+deb13-cloud-amd64; rustc 1.100.1, cargo-afl 0.18.2 (AFL++
4.40c), cargo-llvm-cov 0.9.1. Each run held to 4 GiB of address space
(`prlimit --as=4294967296`).

## The command lines

The probe below, `crates/atomos-jinja/examples/measure.rs` while measured
and not kept, run by the script below from the tree's root through
`vm-run.sh <worktree> -- bash crates/atomos-jinja/examples/measure.sh`
(2026-12-24, tree of the jinjasound block on 004893b86a). For each build
and template it runs the template on a thread of each size in turn, 64 to
1,024 KiB, and gives the first size that ran it to its answer; an overflow
aborts the process, which the next size follows. The four builds: `cargo
build` (the tests' profile, which optimises the engine), `cargo build
--release`, `cargo afl build` (AFL's instrumentation and its optimisation)
and `cargo build` under `cargo llvm-cov show-env` (coverage's
instrumentation).

```rust
//! Scratch measurement probe (deleted before handover).
#![allow(clippy::unwrap_used, reason = "scratch")]
use atomos_jinja::{Environment, Value};
fn template(kind: &str) -> String {
    let r = |s: &str, n: usize| s.repeat(n);
    match kind {
        "calls" => format!("{{{{ {}1{} }}}}", r("f(", 148), r(")", 148)),
        "parens" => format!("{{{{ {}1{} }}}}", r("(", 74), r(")", 74)),
        "fargs" => format!("{{{{ {}1{} }}}}", r("1|default(", 148), r(")", 148)),
        "lists" => format!("{{{{ ({}1{})|length }}}}", r("[", 73), r("]", 73)),
        "ifs" => format!("{}x{}", r("{% if t %}", 149), r("{% endif %}", 149)),
        "fors" => format!("{}x{}", r("{% for i in [1] %}", 140), r("{% endfor %}", 140)),
        "plus" => format!("{{{{ 1{} }}}}", r(" + 0", 998)),
        "filters" => format!("{{{{ -1{} }}}}", r("|abs", 998)),
        "ifelse" => format!("{{{{ {}1 }}}}", r("0 if z else ", 998)),
        "ifchain" => format!("{{{{ 1{} }}}}", r(" if t", 998)),
        "neg" => format!("{{{{ {}1 }}}}", r("-", 148)),
        "repeats" => r("{% if false %}{{ 'a' * 16000000 }}{% endif %}", 1000),
        "small" => r("{% if false %}{{ 'a' * 16 }}{% endif %}", 1000),
        _ => panic!("{kind}"),
    }
}
fn run(source: &str) -> String {
    let env = Environment::new();
    let ctx: Value = [("t", Value::from(true)), ("z", Value::from(false))]
        .into_iter()
        .map(|(k, v)| (Value::from(k), v))
        .collect();
    let rendered = env.template_from_named_str("t", source).and_then(|t| {
        let mut o = Vec::new();
        t.render_to_write(ctx, &mut o).map(|()| o)
    });
    match rendered {
        Ok(o) => format!("ok {}", o.len()),
        Err(e) => format!("err {:?}", e.kind()),
    }
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args[1].as_str() {
        "stack" => {
            let kb: usize = args[3].parse().unwrap();
            let source = template(&args[2]);
            let out = std::thread::Builder::new()
                .stack_size(kb << 10)
                .spawn(move || run(&source))
                .unwrap()
                .join()
                .unwrap();
            println!("{out}");
        }
        "hwm" => {
            let source = template(&args[2]);
            let start = std::time::Instant::now();
            let out = run(&source);
            let ms = start.elapsed().as_millis();
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let hwm = status.lines().find(|l| l.starts_with("VmHWM")).unwrap().to_owned();
            println!("{out} {ms} ms {hwm}");
        }
        _ => panic!(),
    }
}
```

```sh
set -u
kinds="calls parens fargs lists ifs fors plus filters ifelse ifchain neg"
sizes="64 128 192 256 320 384 448 512 640 768 1024"
exe() { python3 -c "import json,sys
for m in map(json.loads, sys.stdin):
    if m.get('executable'): print(m['executable'])" | tail -1; }
measure() {
  name=$1; bin=$2
  echo "BUILD $name $bin"
  for k in $kinds; do
    need=none; out=
    for s in $sizes; do
      if out=$(prlimit --as=4294967296 "$bin" stack $k $s 2>/dev/null) && [ -n "$out" ]; then need=$s; break; fi
    done
    echo "STACK $name $k needs<=${need}KiB ($out)"
  done
  for k in repeats small; do echo "HWM $name $k $(prlimit --as=4294967296 "$bin" hwm $k 2>&1 | tail -1)"; done
}
measure tests "$(cargo build --locked --example measure -p atomos-jinja --message-format=json 2>/dev/null | exe)"
measure release "$(cargo build --locked --release --example measure -p atomos-jinja --message-format=json 2>/dev/null | exe)"
measure afl "$(cargo afl build --locked --example measure -p atomos-jinja --target-dir target/afl-measure --message-format=json 2>/dev/null | exe)"
( eval "$(cargo llvm-cov show-env --export-prefix 2>/dev/null)"; export LLVM_PROFILE_FILE=/dev/null; measure coverage "$(cargo build --locked --example measure -p atomos-jinja --target-dir target/llvm-cov-measure --message-format=json 2>/dev/null | exe)" )
```

## The raw numbers

The smallest stack, in KiB, that ran each template to its answer:

| Template | Tests' build | Release | AFL | Coverage |
| --- | --- | --- | --- | --- |
| 148 calls nested, `f(` ... `)` (refused at render: no such function) | 448 | 384 | 448 | 384 |
| 74 brackets nested | 256 | 256 | 256 | 192 |
| 148 calls of `default` nested in its argument | 384 | 384 | 384 | 320 |
| 73 lists nested, then `\|length` | 256 | 256 | 256 | 192 |
| 149 `{% if %}` blocks nested | 192 | 192 | 192 | 192 |
| 140 `{% for %}` blocks nested | 192 | 192 | 192 | 192 |
| 998 links of `+ 0` | 64 | 64 | 64 | 64 |
| 998 links of `\|abs` | 192 | 192 | 256 | 256 |
| 998 `if` expressions chained (`0 if z else ...`) | 320 | 320 | 320 | 256 |
| 998 `if` expressions chained (`1 if t if t ...`) | 192 | 192 | 256 | 256 |
| 148 signs | 64 | 128 | 64 | 64 |

The peak resident memory (`VmHWM`) and the time of compiling and rendering
a thousand repeats, each in a process of its own:

| Template | Tests' build | Release | AFL | Coverage |
| --- | --- | --- | --- | --- |
| `repeats`, 16,000,000 bytes each | 4924 kB, 2 ms | 4280 kB, 1 ms | 5756 kB, 10 ms | 5224 kB, 7 ms |
| `small`, 16 bytes each | 4668 kB, 2 ms | 4224 kB, 1 ms | 5560 kB, 9 ms | 4964 kB, 8 ms |

## The conclusion

- The deepest template needs at most 448 KiB in any of the four builds
  (148 nested calls, in the tests' build and in AFL's); 1 MiB is more than
  twice that in each, and the depth bounds hold on it.
- A thousand repeats of 16 MB compile and render in a few milliseconds at
  a peak within 300 kB of a thousand repeats of 16 bytes: nothing large is
  made before the render, which never reaches the dead branches.
- The fuzz workspace's `replay` build optimises the engine as the tests'
  build does (`fuzz/Cargo.toml`); unoptimised, the deepest `if` chain
  overflowed 1 MiB, which no build that runs a template is.

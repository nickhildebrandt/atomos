# 0112 — The CycloneDX checker against jsonschema

**Date:** 2026-12-20
**Question:** `atomos-cyclonedx` replaces `jsonschema` as the check of a
bill of materials against CycloneDX's own schema ([decision
0119](../decisions/0119-cyclonedx-held-to-its-schema-by-atomos-s-own-checker.md)).
Before `jsonschema` left, did the two give the same verdict on the
specification's examples and on documents near them, where they did not,
which was right, and what does the checker cost in time?
**Answer:** They agree on 18,047 of 18,090 documents. All 43 others are
one defect of `jsonschema` 0.64.1: its `idn-email` format takes any
string (`x`, `""`, `../rel`, `SHA-256`) where RFC 6531 asks for an
address, so it passes a contact's address that is none; `atomos-cyclonedx`
refuses each. Neither misjudges one of CycloneDX's own 90 examples.
`atomos-cyclonedx` takes about 10 microseconds a document, `jsonschema`
under 1: 0.18 s against 0.016 s for all 18,090, which a test that checks
the bills one build writes does not notice.

## The input

- The schema: CycloneDX 1.7.2's `bom-1.7.schema.json` and the three
  documents it refers to, as `atomos-cyclonedx` pins them in `data/` by
  their SHA-256 (`jsonschema` is handed the same bytes by a retriever: no
  network).
- The documents: the 90 examples of the specification's
  `tools/src/test/resources/1.7/` at the tag `1.7.2`, as
  `crates/atomos-cyclonedx/tests/fixtures/examples/` pins them (61 valid,
  29 invalid), and 200 mutants of each, made by a seeded xorshift64
  (`0x9E3779B97F4A7C15`): one to three edits apiece, each a member or an
  item taken away, a member `unexpected` added, or a value replaced by one
  of a pool of 40 -- each JSON kind, and dates, times with and without a
  leap second, URIs and references well and badly formed, addresses,
  serial numbers in both cases, hashes, licence identifiers, language
  tags. The same seed gives the same 18,090 documents on every run.
- `jsonschema` 0.64.1 without its default features, formats asserted
  (`should_validate_formats(true)`), against `atomos-cyclonedx` as staged
  in block deptrim; both built for release by Rust 1.100.1.

## The hardware

AMD Ryzen 7 PRO 8700G (8 cores, 16 threads), 60 GiB, Debian 13.8, kernel
6.12.121+deb13-amd64; the harness single-threaded, at `nice -n 19` beside
other work, so its times are an upper bound.

## The command lines

The harness is a crate of its own beside an atomos checkout named `atomos`
(its manifest says `../atomos/crates/atomos-cyclonedx`), with the
checkout's `rust-toolchain.toml` copied in:

```sh
export CARGO_BUILD_JOBS=6
nice -n 19 cargo build --release
for run in 1 2 3; do nice -n 19 cargo run --release -q > run$run.txt; done
```

An argument sets the number of mutants per example (200 where none is
given).

## The raw numbers

| Run | Documents | Agree | `jsonschema` valid | `atomos-cyclonedx` valid | `jsonschema` | `atomos-cyclonedx` |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 18090 | 18047 | 2895 | 2852 | 0.015s | 0.179s |
| 2 | 18090 | 18047 | 2895 | 2852 | 0.016s | 0.183s |
| 3 | 18090 | 18047 | 2895 | 2852 | 0.016s | 0.178s |

Every run gives the same 43 disagreements, in each `jsonschema` taking the
document and `atomos-cyclonedx` refusing it, never the other way: 37 an
`email` that is no address, said as such, and 6 the same inside a
licence's `licensing` -- its purchaser's or licensor's contact -- where
`atomos-cyclonedx` says that the licence holds to none of `oneOf`'s two
schemas, the address being the reason in each (each of the six documents
was written out and read back for it). The strings `jsonschema` took as an
address where it was said:

| String | Times |
| --- | --- |
| `../rel` | 4 |
| `library`, `http://[::1/`, `#frag`, `Apache-2.0` | 3 each |
| `urn:uuid:3E671687-395b-41f5-a30f-a58921a69b79`, `software`, `SHA-256`, `not a uri`, `//host/path`, `abab...ab` (32 characters), `1998-12-31T23:59:60Z` | 2 each |
| `x`, `urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79`, `""`, `https://example.org/a b`, `en-GB`, `2026-12-20`, `1998-12-31T22:59:60Z` | 1 each |

and inside a licence: `MIT` and `software` twice each, `library` and
`en-GB` once.

The same harness against the checker before the independent review of
2026-12-20 (its budget then counting no comparisons and no pattern steps,
and a combination's schemas checked to their last violation) gave the same
43, in 0.191 s against `jsonschema`'s 0.027 s.

## Conclusion

On CycloneDX's schema the checker holds exactly where `jsonschema` does,
but for `idn-email`, where `jsonschema` 0.64.1 asserts nothing and the
checker holds RFC 6531's grammar: the replacement is the stricter one and
the right one. Its cost, about ten times `jsonschema`'s, is microseconds a
bill.

## The harness

`Cargo.toml`:

```toml
[package]
name = "cyclonedx-differential"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
atomos-cyclonedx = { path = "../atomos/crates/atomos-cyclonedx" }
jsonschema = { version = "=0.64.1", default-features = false }
serde_json = "1.0.157"

[workspace]
```

`src/main.rs`:

```rust
//! Every example of CycloneDX 1.7.2's test resources and 200 mutants of
//! each, held to the published schema by `jsonschema` and by
//! `atomos-cyclonedx`: how often the two agree, where they do not, and the
//! time each takes.

use std::path::Path;
use std::time::Instant;

use serde_json::{Value, json};

/// The schema's three referenced documents, from `atomos-cyclonedx`'s own
/// pinned copies: no network.
struct Pinned;

impl jsonschema::Retrieve for Pinned {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        let wanted = uri.path().as_str().rsplit('/').next().unwrap_or_default();
        let (_, text) = atomos_cyclonedx::FILES
            .iter()
            .find(|(name, _)| *name == wanted)
            .ok_or("no pinned document of that name")?;
        Ok(serde_json::from_str(text)?)
    }
}

/// xorshift64, seeded: the same mutants on every run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// The JSON pointer of every value in `value`, as its steps.
fn places(value: &Value, at: &mut Vec<String>, found: &mut Vec<Vec<String>>) {
    found.push(at.clone());
    match value {
        Value::Object(members) => {
            for (name, member) in members {
                at.push(name.clone());
                places(member, at, found);
                at.pop();
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                at.push(index.to_string());
                places(item, at, found);
                at.pop();
            }
        }
        _ => {}
    }
}

/// The value at `steps` in `value`.
fn at<'v>(value: &'v mut Value, steps: &[String]) -> &'v mut Value {
    steps.iter().fold(value, |value, step| match value {
        Value::Object(members) => members.get_mut(step).expect("a member"),
        Value::Array(items) => &mut items[step.parse::<usize>().expect("an index")],
        _ => unreachable!("a step into a scalar"),
    })
}

/// Values a mutant puts in place of another: each kind, and strings near
/// and across the formats' and patterns' edges.
fn pool() -> Vec<Value> {
    vec![
        json!(null), json!(true), json!(0), json!(-1), json!(1.5), json!(101),
        json!(""), json!("x"), json!("2026-12-20T07:00:00Z"), json!("2026-02-30T07:00:00Z"),
        json!("2026-12-20"), json!("https://example.org/a b"), json!("https://example.org/\u{e9}"),
        json!("not a uri"), json!("mailto:a@b"), json!("a@b.c"), json!("a@@b"),
        json!("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"),
        json!("urn:uuid:3E671687-395b-41f5-a30f-a58921a69b79"),
        json!("urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#x"), json!("ab".repeat(16)),
        json!("SHA-256"), json!("MIT"), json!("Apache-2.0"), json!("library"), json!("software"),
        json!("en-GB"), json!("de"), json!([]), json!({}), json!(["a", "a"]),
        json!({"name": "x", "value": "y"}), json!("1998-12-31T23:59:60Z"),
        json!("1998-12-31T22:59:60Z"), json!("2026-12-20T07:00:00+01:00"), json!("//host/path"),
        json!("../rel"), json!("#frag"), json!("http://[::1]/"), json!("http://[::1/"),
    ]
}

/// `example` changed in one to three places: a member or an item taken
/// away, a member added, or a value replaced by one of `pool`.
fn mutant(example: &Value, pool: &[Value], random: &mut Random) -> Value {
    let mut changed = example.clone();
    for _ in 0..1 + random.below(3) {
        let mut found = Vec::new();
        places(&changed, &mut Vec::new(), &mut found);
        let steps = found[random.below(found.len())].clone();
        let kind = random.below(4);
        if kind == 0 && !steps.is_empty() {
            let (last, parent) = steps.split_last().expect("a step");
            match at(&mut changed, parent) {
                Value::Object(members) => {
                    members.remove(last);
                }
                Value::Array(items) => {
                    items.remove(last.parse::<usize>().expect("an index"));
                }
                _ => {}
            }
        } else if kind == 1 {
            let replacement = pool[random.below(pool.len())].clone();
            match at(&mut changed, &steps) {
                Value::Object(members) => {
                    members.insert("unexpected".to_owned(), replacement);
                }
                value => *value = replacement,
            }
        } else {
            *at(&mut changed, &steps) = pool[random.below(pool.len())].clone();
        }
    }
    changed
}

fn main() {
    let mutants: usize = std::env::args().nth(1).map_or(200, |count| count.parse().expect("a count"));
    let examples = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../atomos/crates/atomos-cyclonedx/tests/fixtures/examples");
    let root: Value = serde_json::from_str(atomos_cyclonedx::FILES[0].1).expect("the schema");
    let theirs = jsonschema::options()
        .with_retriever(Pinned)
        .should_validate_formats(true)
        .build(&root)
        .expect("jsonschema reads the schema");
    let ours = atomos_cyclonedx::published().expect("atomos-cyclonedx reads the schema");
    let pool = pool();
    let mut named: Vec<(String, Value)> = std::fs::read_dir(&examples)
        .expect("the examples")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "json"))
        .map(|path| {
            let name = path.file_name().expect("a name").to_string_lossy().into_owned();
            (name, serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("JSON"))
        })
        .collect();
    named.sort_by(|left, right| left.0.cmp(&right.0));
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let (mut total, mut agree, mut theirs_valid, mut ours_valid) = (0u64, 0u64, 0u64, 0u64);
    let (mut theirs_time, mut ours_time) = (0f64, 0f64);
    let mut disagreements = Vec::new();
    for (name, example) in &named {
        let mut documents = vec![example.clone()];
        documents.extend((0..mutants).map(|_| mutant(example, &pool, &mut random)));
        for (index, document) in documents.iter().enumerate() {
            let started = Instant::now();
            let theirs_holds = theirs.is_valid(document);
            theirs_time += started.elapsed().as_secs_f64();
            let started = Instant::now();
            let said = ours.violations(document).expect("within the budget");
            ours_time += started.elapsed().as_secs_f64();
            let ours_holds = said.is_empty();
            total += 1;
            theirs_valid += u64::from(theirs_holds);
            ours_valid += u64::from(ours_holds);
            if theirs_holds == ours_holds {
                agree += 1;
            } else {
                let why: Vec<String> = said.iter().map(ToString::to_string).collect();
                disagreements.push(format!(
                    "{name} #{index}: jsonschema={theirs_holds} atomos-cyclonedx={ours_holds} {}",
                    why.join(" | ")
                ));
            }
            if index == 0 && theirs_holds != name.starts_with("valid") {
                println!("jsonschema misjudges the example {name}: {theirs_holds}");
            }
        }
    }
    println!(
        "documents={total} agree={agree} disagree={} jsonschema_valid={theirs_valid} atomos_cyclonedx_valid={ours_valid}",
        total - agree
    );
    println!("time jsonschema={theirs_time:.3}s atomos-cyclonedx={ours_time:.3}s");
    for disagreement in disagreements {
        println!("{disagreement}");
    }
}
```

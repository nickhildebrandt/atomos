# 0151 — The names index's memory and speed

**Date:** 2026-12-21
**Question:** The central search holds every name of a person's home in
memory and scans their foldings for each query, at every keystroke
([decision 0205](../decisions/0205-the-central-search-s-names-index.md)).
The research guessed about 30 MB and a millisecond or two per million
names. What does the index built here take, how long does a search take at
a hundred thousand and at a million names, how long does a walk of a real
tree take, and is the kept file read fast enough to answer at a session's
start?
**Answer:** About 66 bytes of resident memory per name (64 MiB for a
million), twice the research's guess: a name's entry (20 bytes), its
folding with its terminator and number (about 28), its own spelling where
the folding differs, and each directory's sorted children. A query of three
characters or more takes about 5 ms at a million names, 0.5 ms at a hundred
thousand; a single character, which every name holds, about 60 to 75 ms at
a million -- 4 ms at a hundred thousand. Before the two changes this
measurement led to (an allocation-free rank for ASCII names, and the scan
in parallel parts, each name passed over once found), a single character
took 485 ms at a million. A warm walk of `/usr` (328,941 names, 31,836
directories) takes 0.50 s on one thread and 0.17 s on four. The kept file
is 25.6 bytes a name and reads back in about 0.2 s a million.

## The setup

AMD Ryzen 7 PRO 8700G (8 cores, 16 threads), 60 GiB, NVMe; Debian 13,
kernel 6.12.121+deb13-amd64; rustc 1.100.1. The machine was shared and
loaded: a load average of 16 to 24 on 16 threads during every run, which
inflates every number here -- the conclusions hold a margin for it. Every
run under `nice -n 19`.

A scratch program outside the workspace (below), built with the
workspace's release settings (opt-level 3, fat LTO, one codegen unit,
abort on panic) against `atomos-search` and `atomos-matching` at the tree
of this change (develop 48891121d and the block's work tree):

```toml
[package]
name = "search1-measure"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
atomos-search = { path = "<the worktree>/crates/atomos-search" }
atomos-matching = { path = "<the worktree>/crates/atomos-matching" }

[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
panic = "abort"

[workspace]
```

```rust
use std::os::fd::OwnedFd;
use std::time::Instant;

use atomos_search::names::{Kind, Names, ROOT};
use atomos_search::{store, walk};

const WORDS: &[&str] = &[
    "report", "invoice", "photo", "holiday", "budget", "draft", "final", "notes", "meeting", "project",
    "atlas", "garden", "recipe", "letter", "contract", "scan", "music", "album", "track", "video",
    "backup", "config", "module", "index", "test", "main", "library", "paper", "thesis", "chapter",
    "Stra\u{df}e", "caf\u{e9}", "R\u{e9}sum\u{e9}", "\u{fc}bersicht", "na\u{ef}ve", "plan", "map", "data", "export", "import",
];
const EXTENSIONS: &[&str] = &["txt", "pdf", "odt", "jpg", "png", "rs", "md", "flac", "mp4", "json", "c", "h"];

struct Random(u64);
impl Random {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize
    }
    fn word(&mut self) -> &'static str {
        WORDS[self.next() % WORDS.len()]
    }
}

fn rss_kib() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    status.lines().find(|l| l.starts_with("VmRSS:")).unwrap().split_whitespace().nth(1).unwrap().parse().unwrap()
}

fn synthetic(count: usize) -> Names {
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let mut names = Names::new();
    let mut directories = vec![ROOT];
    let mut made = 0;
    while made < count {
        let parent = directories[random.next() % directories.len()];
        let name = if random.next() % 8 == 0 {
            format!("{} {}", random.word(), random.next() % 1000)
        } else {
            format!("{}_{}-{}.{}", random.word(), random.word(), random.next() % 10000, EXTENSIONS[random.next() % EXTENSIONS.len()])
        };
        let directory = !name.contains('.');
        let kind = if directory { Kind::Directory } else { Kind::File };
        if let Some(node) = names.insert(parent, name.as_bytes(), kind) {
            if directory { directories.push(node); }
            made += 1;
        }
    }
    names
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments[0].as_str() {
        "synthetic" => {
            let count: usize = arguments[1].parse().unwrap();
            let before = rss_kib();
            let started = Instant::now();
            let names = synthetic(count);
            let built = started.elapsed();
            let after = rss_kib();
            println!("names {} built {:.0} ms footprint {} bytes ({:.1} B/name) rss +{} KiB ({:.1} B/name)",
                names.len(), built.as_secs_f64() * 1e3, names.footprint(), names.footprint() as f64 / count as f64,
                after - before, (after - before) as f64 * 1024.0 / count as f64);
            for typed in ["a", "re", "rep", "report", "report 2026", "caf", "strasse", "resume final", "xyzq", "e"] {
                let pattern = atomos_matching::Pattern::new(typed).unwrap();
                let mut times = Vec::new();
                let mut hits = 0;
                for _ in 0..15 {
                    let started = Instant::now();
                    hits = names.search(&pattern, 64).len();
                    times.push(started.elapsed().as_secs_f64() * 1e3);
                }
                println!("  search {typed:?}: median {:.2} ms (min {:.2}), {hits} shown", median(times.clone()), times.iter().cloned().fold(f64::MAX, f64::min));
            }
            let started = Instant::now();
            let bytes = store::written(&names);
            let written = started.elapsed();
            let started = Instant::now();
            let read = store::read(&bytes).unwrap();
            let readt = started.elapsed();
            println!("  store: {} bytes ({:.1} B/name), written {:.0} ms, read {:.0} ms ({} names)", bytes.len(), bytes.len() as f64 / count as f64, written.as_secs_f64() * 1e3, readt.as_secs_f64() * 1e3, read.len());
        }
        "walk" => {
            let path = &arguments[1];
            for threads in [1, 4, 8, 16] {
                let home = OwnedFd::from(std::fs::File::open(path).unwrap());
                let mut names = Names::new();
                let started = Instant::now();
                let walked = walk::walk(&home, &mut names, ROOT, threads);
                println!("walk {path} threads {threads}: {:.0} ms, {} names, {walked:?}, footprint {} B", started.elapsed().as_secs_f64() * 1e3, names.len(), names.footprint());
            }
        }
        _ => unreachable!(),
    }
}
```

`synthetic N` builds an index of N names shaped like a home: directories
(one name in eight) and files named from forty words -- five of them with
accents or `\u{DF}`, so that one name in four or so takes the folding's slow
path -- numbers and twelve extensions, from a fixed xorshift seed (since 2026-12-29 drawn from the workspace's
one seeded stream, `Seeded`, roadmap M3.248; the figures here are the
xorshift corpus's), each
placed in a directory picked at random. It measures the resident set
before and after, the index's own count of its capacities
(`Names::footprint`), fifteen runs of each query at a limit of 64, and the
kept file written and read. `walk PATH` walks a tree with 1, 4, 8 and 16
threads, twice over, the page cache warm from the first.

```sh
CARGO_TARGET_DIR=target cargo build --release
nice -n 19 ./target/release/search1-measure synthetic 100000
nice -n 19 ./target/release/search1-measure synthetic 1000000
nice -n 19 ./target/release/search1-measure walk /usr
```

## Memory

| Names | Built in | `footprint` | Bytes a name | Resident set added | Bytes a name |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 100,000 | 47 to 127 ms | 7,549,200 | 75.5 | 6,792 KiB | 69.6 |
| 999,995 | 0.99 to 1.50 s | 88,015,568 | 88.0 | 64,464 KiB | 66.0 |
| `/usr`, 328,941 | (walked) | 25,853,952 | 78.6 | -- | -- |

`footprint` counts every vector's capacity, which runs ahead of what is
used after growing; the resident set is what the pages touched take. The
walk's index holds real names, longer than the synthetic ones.

## Search

Median and least of fifteen runs, milliseconds, a limit of 64; the last
column the results shown at a million. The first table is before the two
changes, the second after.

Before (one thread; a candidate made and matched for every name found):

| Query | 100,000 | 1,000,000 |
| --- | ---: | ---: |
| `a` | 29.94 (28.24) | 485.19 (447.32) |
| `re` | 5.56 (5.18) | 86.00 (83.20) |
| `rep` | 1.66 (1.58) | 36.75 (34.84) |
| `report` | 1.77 (1.67) | 36.63 (34.08) |
| `report 2026` | 1.38 (1.33) | 23.16 (18.44) |
| `caf` | 1.85 (1.69) | 38.99 (36.39) |
| `strasse` | 2.15 (2.02) | 42.25 (38.06) |
| `resume final` | 1.77 (1.68) | 22.71 (22.32) |
| `xyzq` | 0.04 (0.04) | 0.57 (0.50) |
| `e` | 30.26 (29.30) | 552.49 (509.10) |

After (the arena scanned in parts of at least 256 KiB, up to eight
threads; a name ranked without a candidate where it is ASCII, the
candidate made for the 64 shown alone; the rest of a name passed over once
it is found):

| Query | 100,000 | 1,000,000 | Shown |
| --- | ---: | ---: | ---: |
| `a` | 4.31 (3.74) | 74.86 (59.46) | 64 |
| `re` | 1.06 (0.99) | 18.21 (14.62) | 64 |
| `rep` | 0.49 (0.45) | 5.36 (4.82) | 64 |
| `report` | 0.47 (0.41) | 4.89 (4.68) | 64 |
| `report 2026` | 0.34 (0.30) | 2.43 (2.34) | 5 |
| `caf` | 0.70 (0.62) | 9.27 (6.49) | 64 |
| `strasse` | 0.72 (0.67) | 7.10 (6.18) | 64 |
| `resume final` | 0.66 (0.56) | 4.57 (4.33) | 64 |
| `xyzq` | 0.20 (0.16) | 0.54 (0.43) | 0 |
| `e` | 4.76 (4.05) | 57.31 (55.39) | 64 |

The time grows with the names a query's longest word is found in, not with
the index: `xyzq` scans the whole arena of a million names in half a
millisecond. A word with accents (`caf` finds `caf\u{E9}`) costs about twice an
ASCII one, the candidate made for those names.

## Walk

`/usr` on Btrfs, as a home: 328,941 names in 31,836 directories, nothing
excluded or closed.

| Threads | First pass | Second pass |
| ---: | ---: | ---: |
| 1 | 537 ms | 496 ms |
| 4 | 202 ms | 167 ms |
| 8 | 185 ms | 183 ms |
| 16 | 313 ms | 287 ms |

Four threads take most of the gain; sixteen lose to their own contention
on a loaded machine. A walk with a cold cache was not measured: dropping
the page cache needs root, which this machine's sessions do not use.

## The kept file

| Names | Bytes | Bytes a name | Written | Read |
| ---: | ---: | ---: | ---: | ---: |
| 100,000 | 2,562,434 | 25.6 | 12 to 29 ms | 20 to 34 ms |
| 999,995 | 25,620,948 | 25.6 | 213 to 234 ms | 208 to 226 ms |

## Conclusion

- Memory: 64 MiB per million names is affordable on every machine the
  desktop targets (8 GiB and more), but twice the research's figure. The
  largest parts are the folding with its node number (6 bytes of framing a
  name) and the entry; a later slice may halve the framing by finding a
  folding's node through a sorted table of the arena's offsets instead of
  bytes beside it. Not done here: the scan and the staleness check depend
  on the framing, and the numbers do not ask for it yet.
- Speed: at a person's realistic home (10^5 to 10^6 names), every query of
  two characters or more answers well inside a frame's budget at 10^5 and
  inside 20 ms at 10^6; a single character at 10^6 takes 60 to 75 ms on a
  loaded machine, which the shell's per-provider deadline absorbs, and the
  next keystroke narrows. No minimum query length is set.
- The walk: four threads, the number the person's service is to pass
  `Index::new`.
- The kept file reads a million names in a fifth of a second, so a
  session's first search is answered from it while the home is walked.

**Amended 2026-12-24** (roadmap M22.48, block searchserve): the figures
above are now the person's service's budget, held by a test of its own,
`crates/atomos-search/tests/budget.rs` (ignored, a measurement: `cargo
test --release -p atomos-search --test budget -- --ignored --nocapture`).
It builds the same seeded million names as the measuring program and asks
the search as the service does -- `search_until`, which asks every 4096
names found whether its query went stale -- eight queries of three
characters or more 40 times each and two of one character 150 times each,
and holds the median and the 99th percentile (nearest rank) to 5 and 16 ms,
and to 75 and 150 ms. On atomos-build14 (Azure, 2026-12-24, release, load
about 1.2 a core as it ran):

| Queries | Samples | Median | 99th percentile |
| --- | ---: | ---: | ---: |
| three characters or more | 320 | 3.17 ms | 5.99 ms |
| one character | 300 | 39.24 ms | 49.05 ms |

Both stay within the figures above, measured on another machine; the
cost of the question beside the scan alone was not measured apart. The
service walks with four threads at most, as above.

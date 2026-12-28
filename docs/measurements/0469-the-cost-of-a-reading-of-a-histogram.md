# 0469 -- The cost of a reading of a histogram of 20 bounds

**Date:** 2026-12-27
**Question:** What does a histogram cost the reading of a provider of
`io.systemd.Metrics`, now that it is written as three counter families --
`<name>.Bucket{le}`, `.Count`, `.Sum` -- and folded back into one by the
reader (decision 0324 as amended on 2026-12-27, roadmap M7.101)? The brief
of block metrichistogram asked for the cost of a family read for a
histogram of 20 buckets.
**Answer:** **47 µs a reading of one subject's histogram of 20 bounds,
1.63 times a gauge family of as many metrics (29 µs); 0.55 ms for 10
subjects (1.49 times) and 5.7 ms for 100 (1.46 times).** At the shipper's
one reading a minute it is no cost that decides anything: a provider's
instance alone takes about 83 ms to start (decision 0324). The replies
are 1.55 times the gauge's bytes for one subject and 1.34 times for 100:
the bound each bucket carries as a field. The run does not part the time
between that field and the fold.

---

## Input and hardware

- **What one reading is:** the provider's `Describe` and `List` parameters
  written by `atomos_metrics::wire::described` and `listed`, each reply
  encoded as the JSON Varlink carries (`serde_json::to_vec`), decoded again
  (`serde_json::from_slice`), and read by `atomos_metrics::wire::read`,
  which folds the histogram's three families into one. The socket and the
  Varlink framing are left out: they cost both families alike.
- **The histogram:** 20 bounds, 0.0005 s to 50 s (the edge's
  `http.server.request.duration`-like spread), each subject a field
  `route`, every bucket counted (1000 to 1740), a sum of 12345.678.
- **The comparison:** a gauge family of as many metrics -- 21 buckets, a
  count and a sum make 23 metrics a subject -- each a field `route` and the
  value 0.25.
- **Hardware:** the Azure build VM `atomos-build19`, 64 processors, under
  load (the run's own lines: 1.43 per processor at its start, 2.14 at its
  end); Rust 1.101.0, the `release` profile. The figures are a loaded
  machine's and compare the two cases; they are no reference.
- **Runs:** 20,000 timed readings for 1 and 10 subjects, 2,000 for 100,
  after a tenth as many untimed; each reading timed alone by
  `std::time::Instant`.

## Command

From the block's worktree, with the program below in
`measure-metrichistogram/` beside the workspace (its own `[workspace]`,
path dependencies on `atomos-catalogue`, `atomos-metrics` and
`atomos-namespace`, and `serde_json`):

```console
~/tcc/atomos-coordination/vm-run.sh <worktree> -- cargo run --release --offline --manifest-path measure-metrichistogram/Cargo.toml
```

## Raw numbers

| Case | Subjects | Metrics | Bytes of the replies | p10 ns | Median ns | p90 ns |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| histogram, 20 bounds | 1 | 23 | 2882 | 45218 | 46660 | 51377 |
| gauge | 1 | 23 | 1862 | 27792 | 28583 | 29725 |
| histogram, 20 bounds | 10 | 230 | 24689 | 529214 | 545009 | 568493 |
| gauge | 10 | 230 | 18138 | 341984 | 365118 | 403126 |
| histogram, 20 bounds | 100 | 2300 | 244829 | 5562046 | 5734277 | 6650529 |
| gauge | 100 | 2300 | 182968 | 3773476 | 3918563 | 4304776 |

## Conclusion

A histogram costs a reading 1.46 to 1.63 times what a gauge of as many
metrics costs, in time, and 1.34 to 1.55 times in bytes, at every number of
subjects measured: the cost grows with the metrics, as the gauge's does.
A provider of 100 subjects' histograms is read in under 7 ms at its 90th
percentile, well inside the shipper's 10 s a provider and its 16384
metrics. No cheaper form is called for; were one, the bound's field could
be written once a subject rather than once a bucket, at the price of a
form systemd's own tools could not list.

## The program

```rust
//! The cost of a reading of a histogram of 20 bounds (block metrichistogram):
//! the provider's `Describe` and `List` parameters written, each reply
//! encoded as the JSON Varlink sends, decoded again, and read by the one
//! reader, which folds the three counter families back into one -- beside a
//! gauge family of as many metrics, read the same way.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

use atomos_catalogue::runtime::Measure;
use atomos_metrics::histogram::{Distribution, Histogram};
use atomos_metrics::{Family, LabelSet, Number, Subject, Total, label_name, metric_name, wire};

static DURATION: Histogram = Histogram::constant(
    metric_name!("Example", "RequestDuration"),
    Measure::Seconds,
    &[
        0.0005, 0.001, 0.0025, 0.005, 0.0075, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0,
        2.5, 5.0, 7.5, 10.0, 25.0, 50.0,
    ],
);

fn subjects(count: usize) -> Vec<Subject> {
    (0..count)
        .map(|at| Subject::from(LabelSet::new().with(label_name!("route"), format!("/r{at}"))))
        .collect()
}

fn histogram(count: usize) -> Family {
    let counts: Vec<u64> = (0..21).map(|bucket| 1000 + bucket * 37).collect();
    let sum = Total::new(Number::real(12_345.678).expect("finite")).expect("positive");
    let readings = subjects(count)
        .into_iter()
        .map(|subject| {
            (
                subject,
                Distribution::new(DURATION.bounds(), &counts, sum).expect("a reading"),
            )
        })
        .collect::<BTreeMap<_, _>>();
    DURATION.family("How long a request took", readings)
}

fn gauge(count: usize) -> Family {
    // As many metrics as the histogram lists: 21 buckets, a count, a sum.
    let values = subjects(count * 23)
        .into_iter()
        .map(|subject| (subject, Number::real(0.25).expect("finite")))
        .collect::<BTreeMap<_, _>>();
    Family::gauge(metric_name!("Example", "Level"), "A level", values)
}

/// One reading as the reader meets it: the replies written, as JSON, read.
fn reading(families: &[Family]) -> usize {
    let described: Vec<Vec<u8>> = wire::described(families)
        .iter()
        .map(|parameters| serde_json::to_vec(parameters).expect("json"))
        .collect();
    let listed: Vec<Vec<u8>> = wire::listed(families)
        .iter()
        .map(|parameters| serde_json::to_vec(parameters).expect("json"))
        .collect();
    let bytes = described.iter().chain(&listed).map(Vec::len).sum::<usize>();
    let described: Vec<_> = described
        .iter()
        .map(|bytes| serde_json::from_slice(bytes).expect("json"))
        .collect();
    let listed: Vec<_> = listed
        .iter()
        .map(|bytes| serde_json::from_slice(bytes).expect("json"))
        .collect();
    let read = wire::read("de.ts13.atomos.Example", &described, &listed).expect("a reading");
    black_box(read);
    bytes
}

fn median(families: &[Family], runs: usize) -> (u128, u128, u128, usize) {
    let bytes = reading(families);
    for _ in 0..runs / 10 {
        black_box(reading(families));
    }
    let mut times: Vec<u128> = (0..runs)
        .map(|_| {
            let start = Instant::now();
            black_box(reading(black_box(families)));
            start.elapsed().as_nanos()
        })
        .collect();
    times.sort_unstable();
    (
        times[runs / 10],
        times[runs / 2],
        times[runs * 9 / 10],
        bytes,
    )
}

fn main() {
    println!("case\tsubjects\tmetrics\tbytes\tp10_ns\tmedian_ns\tp90_ns");
    for count in [1, 10, 100] {
        for (case, family) in [("histogram-20", histogram(count)), ("gauge", gauge(count))] {
            let runs = if count == 100 { 2_000 } else { 20_000 };
            let (p10, median, p90, bytes) = median(&[family], runs);
            println!(
                "{case}\t{count}\t{}\t{bytes}\t{p10}\t{median}\t{p90}",
                count * 23
            );
        }
    }
}
```

# 0379 -- The erasure codec's packet, and its speed

**Date:** 2026-12-25
**Question:** The XOR form of a Cauchy Reed-Solomon code cuts each block
of a shard into eight packets, one for each bit of the field's symbols,
and the packet's size is part of the format: every parity byte depends on
it, so `atomos-erasure` keeps it for as long as data coded by it exists
(roadmap M23.9). Which size codes fastest, what does it cost in padding,
and how fast is the codec then against the research's prototype and
reed-solomon-simd (s3-placement §8.2)?
**Answer:** **512 bytes, a block of 4096.** It encodes fastest at every shape
measured but two cells, where 256 bytes was ahead by 0.3 % and 6 %: 8+2 at
35 GB of data a second on one core, 1.4 to 2.0 times the 64-byte packet
the research's text assumed at every shape; 12+3 at 20 GB/s. The padding it costs, at most a block less
a byte for each shard of a blob's last stripe, is no more than the 4 KiB
sector a ZFS dataset rounds every shard file below a record to
(s3-placement §7.4). Its decoder for two lost shards of 8+2 is made in
2.1 to 2.5 µs, where reed-solomon-simd pays about 100 µs on every decode.

## Method

The codec's schedule applied to 256 KiB cells, the S3's (s3-placement
§7.4), its kernel (`Schedule::apply`) made generic over the packet's size
for the run and instantiated for each size, nothing else changed: forty
stripes a run, the best of seven runs, one thread, a release build for
x86-64-v3 (decision 0301), on the build VMs -- AMD EPYC 9V45, 64 vCPUs,
48 KiB of first-level data cache and 1 MiB of second-level cache a core,
Debian's kernel 6.12.122 -- while they ran other blocks' gates. The rates
are bytes of data a second of the wall clock. The harness was a test of
the crate's `schedule` module, removed once the size was chosen, which
the codec keeps no generic kernel for; to repeat it, make `apply` call a
`run::<const P: usize>` with `PACKET` replaced by `P`, add the test below
to the module, and run
`cargo test --locked --release -p atomos-erasure --lib packet_measurement -- --ignored --nocapture --test-threads=1`:

```rust
#[cfg(test)]
mod packet_measurement {
    use super::Schedule;
    use crate::matrix;
    use std::time::Instant;

    fn measure<const P: usize>(k: u8, m: u8, cell: usize, rounds: usize) -> f64 {
        let parity = matrix::generator(k, m);
        let schedule = Schedule::new(&parity, k.into(), m.into());
        let data: Vec<Vec<u8>> = (0..k)
            .map(|shard| (0..cell).map(|place| (place * 31 + usize::from(shard) * 7) as u8).collect())
            .collect();
        let mut out = vec![vec![0_u8; cell]; m.into()];
        let inputs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
        let mut best = f64::MAX;
        for _ in 0..7 {
            let mut outputs: Vec<&mut [u8]> = out.iter_mut().map(Vec::as_mut_slice).collect();
            let started = Instant::now();
            for _ in 0..rounds {
                schedule.run::<P>(&inputs, &mut outputs);
            }
            best = best.min(started.elapsed().as_secs_f64());
        }
        std::hint::black_box(&out);
        (usize::from(k) * cell * rounds) as f64 / best / 1e9
    }

    #[test]
    #[ignore = "a measurement: run it with --ignored when the packet changes"]
    fn packets_measured() {
        for (k, m) in [(2_u8, 1_u8), (5, 1), (5, 2), (8, 2), (12, 3)] {
            println!(
                "| {k}+{m} | P=32 {:.1} | P=64 {:.1} | P=128 {:.1} | P=256 {:.1} | P=512 {:.1} | P=1024 {:.1} |",
                measure::<32>(k, m, 256 << 10, 40),
                measure::<64>(k, m, 256 << 10, 40),
                measure::<128>(k, m, 256 << 10, 40),
                measure::<256>(k, m, 256 << 10, 40),
                measure::<512>(k, m, 256 << 10, 40),
                measure::<1024>(k, m, 256 << 10, 40),
            );
        }
    }
}
```

The table is every line the two runs printed; each cell is already the
best of its seven runs, which the harness did not print one by one.

## Results

Encoding, GB of data a second, run 2 (atomos-build14) with run 1
(atomos-build18) in brackets; run 1's 2+1 line was lost to the filter its
output was read through (it began on the line of libtest's own "test ...")
and is not given:

| Code | 32 B | 64 B | 128 B | 256 B | **512 B** | 1024 B |
|---|---|---|---|---|---|---|
| 2+1 | 27.6 | 49.9 | 70.3 | 87.3 | **87.0** | 71.4 |
| 5+1 | 34.0 (20.6) | 56.6 (33.3) | 65.7 (41.2) | 75.6 (54.3) | **78.7 (57.4)** | 68.7 (47.6) |
| 5+2 | 12.0 (6.9) | 20.9 (12.1) | 27.5 (17.3) | 31.7 (22.0) | **34.4 (24.7)** | 26.9 (20.0) |
| 8+2 | 12.6 (7.4) | 22.3 (12.0) | 29.7 (17.7) | 33.6 (21.4) | **35.0 (23.9)** | 25.1 (17.9) |
| 12+3 | 7.3 (4.9) | 12.8 (10.6) | 17.1 (10.6) | 19.7 (16.5) | **20.3 (15.5)** | 13.8 (11.1) |

The two runs differ by the load their VM carried (build18's was the
heavier); 512 bytes is first in every row of both runs but 2+1 (256 bytes ahead
by 0.3 %) and 12+3 in run 1 (by 6 %), and first in the sum of every
row. Below 512 bytes the
loop over a packet's sources costs as much as the exclusive or it
schedules (an inference from the rates, not profiled); at 1024 bytes an
8+2 block's packets, 80 KiB, no longer fit the 48 KiB first-level cache,
where at 512 bytes they take 40 KiB.

The codec at 512 bytes, its budgets' runs (`tests/budgets.rs`, atomos-build13,
the median of fifteen runs of eight stripes on the thread's own time):

| | release | test build (`opt-level = 3`, overflow checks on) |
|---|---|---|
| Encoding 8+2 | 35.2 GB/s | 32.9 GB/s |
| Making two lost data shards of 8+2 again, a decoder made each stripe | 32.8 GB/s | 30.9 GB/s |
| Making a decoder of 8+2 for two lost shards | 2.05 µs | 2.54 µs |

Against s3-placement §8.2 (same CPU, single runs, 1 MiB objects): the
research's prototype, at packets of up to 1 KiB and no schedule, encoded
8+2 at 16.7 GB/s and 12+3 at 7.1; reed-solomon-simd at 23.2 and 16.6, and
it costs about 100 µs on every decode. The codec's gain over the
prototype is the schedule (Plank's "smart" schedule, a block's outputs
gathered apart from memory) and the rows scaled to the fewest ones (Plank
and Xu, 2006); over the packet of 64 bytes, the size.

## Consequences

- `atomos_erasure::BLOCK` is 4096 bytes, and a shard's length a multiple
  of it: the last stripe's cells are padded to 4 KiB, where s3-placement
  §7.4 planned 64 bytes. The stripe layout (roadmap M23.10) pads to
  `BLOCK`.
- The budgets (REQ-ERASURE-21 to REQ-ERASURE-23) are set at the 25 GbE
  link's 3.1 GB/s and at 20 µs, ten and eight times below what the codec
  does here, so that a gate on a loaded VM judges a codec become slower by
  its kind, not by a percent; the crate is optimised in the tests
  (`[profile.dev.package.atomos-erasure]`) so that they judge the code as
  it ships.
- Not measured: the router's, the test laptop's and an Intel server's
  processors (s3-placement §13), and the end-to-end degraded read
  (M23.11's performance suite).

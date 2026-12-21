# 0147 — The coarsened position under averaging

**Date:** 2026-12-21
**Question:** An application granted the approximate position asks for it
every minute and averages what it is given. How close does its average
come to the truth after a day, a week and a month, with the location
service's offset kept on the disk across its idle restarts
([decision 0201](../decisions/0201-the-location-service.md)), and how
close would it come were the offset drawn afresh at every start?
**Answer:** **Kept, the average stays about as far from the truth as one
answer is: 0.45 of the city grid after a day, 0.47 after a week, 0.39 after
a month; drawn afresh at each start, it falls to 0.12, 0.09 and 0.09 --
some 180 m of a 2 km grid.** The country grid behaves the same at ten
times the scale. A service that ends after a minute idle and draws a new
offset at each start would hand an application the averaging attack the
offset exists to stop; the kept offset is what makes socket activation
and coarsening compatible.

---

## Input and hardware

A simulation, which depends on no hardware: the crate's own
`coarsening::coarsened` and `Offset` as the service uses them, in a test
binary built `--release` on the workstation of the block (Debian 13,
Rust 1.100.1). 200 places drawn uniformly over 48 to 54 degrees north and
6 to 15 degrees east -- Germany's latitudes, where a degree of longitude
is some 70 km -- each with its own offset, from a SplitMix64 stream seeded
`0x5eed`. Every minute the application is given the coarsened position
and adds it up; every hour the offset moves on (`Offset::at`, 3 % an hour,
AR(1)). In the *kept* runs the offset survives every restart, as the
service keeps it; in the *drawn afresh* runs a restart every 61 minutes --
a service idle for a minute between two sessions -- draws a new one. The
error is the distance from the truth to the day's, week's or month's
average, averaged over the 200 places. *One answer* is the distance of the
first answer alone.

The run is the integration test's `averaged_error`
(`crates/atomos-location/tests/coarsening.rs`) extended by the number of
days and the restart's draw:

```rust
for minute in 0..1_440 * days {
    if minute % 60 == 0 && minute > 0 {
        offset = offset.at(minute / 60, stream.entropy());
    }
    if minute % 61 == 0 && minute > 0 && !kept {
        offset = Offset::drawn(minute / 60, stream.entropy());
    }
    let answer = coarsened(truth, grid, &offset);
    // summed, then averaged over the minutes
}
```

The test that stays in the tree holds the kept, one-day case above a
quarter grid for both grids.

## Results

| Grid | Days | One answer | Average, offset kept | Average, offset drawn afresh at each start |
| --- | --- | --- | --- | --- |
| City, 2 km | 1 | 921 m | 891 m | 247 m |
| City, 2 km | 7 | 1005 m | 941 m | 188 m |
| City, 2 km | 30 | 953 m | 771 m | 176 m |
| Country, 20 km | 1 | 9668 m | 9401 m | 2394 m |
| Country, 20 km | 7 | 10034 m | 9173 m | 1813 m |
| Country, 20 km | 30 | 9128 m | 7808 m | 1713 m |

## Reading

- With the offset kept, a month of answers every minute -- 43 200 of them
  -- leaves the application three quarters of a grid from the truth. The
  offset's correlation time at 3 % an hour is some 33 hours, so a month
  holds about 20 independent offsets; the average of those is what the
  application learns, and it shrinks as their square root, slowly.
- Drawn afresh at each start, the offsets of a day are 23 independent
  draws in the first hour's place: the average converges on the grid
  cell's centre beneath them, and the error left -- some 180 m of 2 km --
  is the snapping's, not the offset's.
- Android keeps its fudger's offset in the memory of a process that does
  not end; a service that ends when idle has to keep it elsewhere. The
  file is the machine's alone (mode 0600, the unit's state directory) and
  holds nothing of the position.

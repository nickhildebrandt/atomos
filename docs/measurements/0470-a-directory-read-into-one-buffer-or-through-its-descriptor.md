# 0470 -- A directory read into one buffer, or through the descriptor it is handed, against the base's reading and GNU find

**Date:** 2026-12-27
**Question:** What do `fs::Dir`'s changes of roadmap M24.31 buy a command
that walks a tree and asks every entry's size, as `find <tree> -size +1`
does -- the one buffer every batch is read into, never cleared between
batches, and `Dir::from_owned`, which reads through the descriptor it is
handed instead of opening the directory a second time -- measured on the
base the block was built on (`1d476e3421d`), and where does the walk
stand against GNU find, as the build VM's Debian 13 has it?
**Answer:** **The buffer alone buys nothing measurable: 0.7 % on `/usr`,
1 % and 4 % on the smaller trees, within the rounds' spread. Reading
through the descriptor handed, without the second open, buys 10 to 17 %:
the walk is 1.25 to 1.43 times GNU find's speed, where the base's is 1.13
to 1.25 times.** The base already read into one buffer per directory,
kept between batches (the syscallsound block's iterator); what it did per
batch was to fill the buffer with zeros before the kernel wrote it, which
costs far less than the call. The prototype of the study corecommands
measured 0.78 times find's speed before its change and 1.02 after, on an
older line; on this base the walk is faster than find before the change
already.

---

## Input and hardware

- **Trees:** the build VM's own `/usr` (110,467 entries above 512 bytes),
  `/usr/share/doc` and `/usr/lib/x86_64-linux-gnu`, Debian 13's packages
  as installed; every tree walked once by each way and counted by GNU
  find before a figure is taken, so that the page cache is warm and the
  counts agree.
- **Hardware:** an Azure build VM: AMD EPYC 9V45, 64 processors, 252 GiB,
  Debian 13, Linux 6.12.122 (`/proc/version`, `/proc/cpuinfo`); not quiet
  -- its load rose from 149 to 179 on 64 processors during the run (the
  log's `uptime` lines). The rounds alternate, so a drift of the load
  falls on every way alike; the seconds are a loaded machine's and no
  reference.
- **Before:** `crates/atomos-syscall/src/fs/directory.rs` as it is at
  `1d476e3421d`, the rest of the tree as the block left it. **After:** the
  block's `directory.rs`.

## The method

One program, built twice in the release profile from the same tree: once
with the block's `directory.rs` (`walk-new`), once with the base's and
the `owned` way cut out between its markers (`walk-base`). Each run of
either asks GNU find (`find <tree> -size +1 -fprint /dev/null`, its
names written nowhere, as the walk writes none) and each of its ways in
turn, five rounds, and says each way's median and least time. The two
binaries run in turn, five times each, per tree: 25 rounds per way and
tree, the table's figure the median of the five runs' medians. The ways:

- `reopened`: each directory read by `Dir::read_from`, which opens it
  again, as the base's only way;
- `owned`: each directory read by `Dir::from_owned` from the descriptor
  the walk opened it by, and asked and opened relative to by the
  reading itself (`AsFd`).

Each entry is asked by `statx(2)` with `STATX_SIZE | STATX_TYPE`, not
followed through a link, and a directory is opened `O_NOFOLLOW` and
walked, depth first.

## The numbers

Seconds, the median of each run's median of five rounds:

| Tree | GNU find | base, `reopened` | block, `reopened` | block, `owned` |
| --- | --- | --- | --- | --- |
| `/usr` | 0.6099 | 0.5410 (1.127x) | 0.5373 (1.135x) | 0.4874 (1.251x) |
| `/usr/share/doc` | 0.1012 | 0.0840 (1.205x) | 0.0832 (1.216x) | 0.0709 (1.427x) |
| `/usr/lib/x86_64-linux-gnu` | 0.0388 | 0.0310 (1.253x) | 0.0298 (1.304x) | 0.0272 (1.428x) |

The factor is GNU find's time over the way's. Each run's medians, in the
order they ran:

| Tree, binary, way | Five runs |
| --- | --- |
| `/usr`, base, find | 0.6131 0.6132 0.6096 0.6051 0.6456 |
| `/usr`, base, `reopened` | 0.5350 0.5270 0.5410 0.5415 0.6216 |
| `/usr`, block, find | 0.6095 0.6014 0.6059 0.6102 0.6272 |
| `/usr`, block, `reopened` | 0.5341 0.5373 0.5310 0.5374 0.5695 |
| `/usr`, block, `owned` | 0.4946 0.4874 0.4801 0.4839 0.5117 |
| `/usr/share/doc`, base, find | 0.0983 0.0982 0.1022 0.1013 0.1011 |
| `/usr/share/doc`, base, `reopened` | 0.0840 0.0783 0.0803 0.0840 0.0857 |
| `/usr/share/doc`, block, find | 0.1025 0.0959 0.0977 0.1028 0.1118 |
| `/usr/share/doc`, block, `reopened` | 0.0835 0.0832 0.0801 0.0850 0.0806 |
| `/usr/share/doc`, block, `owned` | 0.0700 0.0718 0.0701 0.0709 0.0709 |
| `/usr/lib/x86_64-linux-gnu`, base, find | 0.0407 0.0371 0.0411 0.0368 0.0406 |
| `/usr/lib/x86_64-linux-gnu`, base, `reopened` | 0.0310 0.0298 0.0339 0.0316 0.0307 |
| `/usr/lib/x86_64-linux-gnu`, block, find | 0.0378 0.0387 0.0375 0.0398 0.0390 |
| `/usr/lib/x86_64-linux-gnu`, block, `reopened` | 0.0298 0.0289 0.0316 0.0298 0.0308 |
| `/usr/lib/x86_64-linux-gnu`, block, `owned` | 0.0272 0.0248 0.0279 0.0274 0.0269 |

## The conclusion

A command that walks a tree reads each directory through the descriptor
it opened it by (`Dir::from_owned`) and asks relative to the reading; the
one buffer is kept for what it costs nothing to keep, not for speed. A
later measurement of a command's own walk (the commands' blocks) checks
the 1.25 to 1.43 against the command, not this harness.

## The program

Not a target of the tree: an example of `atomos-syscall` laid for the
measurement and removed after it. To run it again, lay it as
`crates/atomos-syscall/examples/walk.rs` and, on a build VM (never on the
workstation), in the tree's copy there:

```text
cargo build --locked --release -p atomos-syscall --example walk
cp "$CARGO_TARGET_DIR/release/examples/walk" "$CARGO_TARGET_DIR/walk-new"
git show 1d476e3421d:crates/atomos-syscall/src/fs/directory.rs > crates/atomos-syscall/src/fs/directory.rs
sed -i '/BEGIN-OWNED/,/END-OWNED/d' crates/atomos-syscall/examples/walk.rs
cargo build --locked --release -p atomos-syscall --example walk
cp "$CARGO_TARGET_DIR/release/examples/walk" "$CARGO_TARGET_DIR/walk-base"
"$CARGO_TARGET_DIR/walk-new" <tree> 5 reopened owned
"$CARGO_TARGET_DIR/walk-base" <tree> 5 reopened
```

the last two in turn, five times each, per tree.

```rust
//! Measurement 0470: a walk of a tree that asks every entry's size, as
//! `find <tree> -size +1` does, timed in turn with GNU find itself.
//!
//! `walk <tree> <rounds> <way>...`, each way `reopened` (each directory
//! read through `Dir::read_from`, a descriptor of its own) or `owned`
//! (`Dir::from_owned`; the base's build drops it between its markers).

#![expect(clippy::print_stdout, reason = "a measurement's harness")]
#![expect(
    clippy::disallowed_methods,
    reason = "a measurement's harness runs GNU find"
)]

use std::ffi::CStr;
use std::os::fd::{AsFd, OwnedFd};
use std::time::Instant;

use atomos_syscall::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, StatxFlags};

fn visited(at: impl AsFd, name: &CStr, stack: &mut Vec<OwnedFd>) -> u64 {
    let status = fs::statx(
        &at,
        name,
        AtFlags::SYMLINK_NOFOLLOW,
        StatxFlags::SIZE | StatxFlags::TYPE,
    )
    .expect("asked");
    if FileType::from_raw_mode(u32::from(status.stx_mode)) == FileType::Directory
        && let Ok(inner) = fs::openat(
            &at,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )
    {
        stack.push(inner);
    }
    u64::from(status.stx_size > 512)
}

/// Whether `name` is `.` or `..`.
fn dots(name: &CStr) -> bool {
    name.to_bytes() == b"." || name.to_bytes() == b".."
}

/// The entries above 512 bytes, as `find -size +1` counts them.
fn walked(tree: &str, owned: bool) -> u64 {
    let root = fs::open(tree, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).expect("the tree");
    let mut stack: Vec<OwnedFd> = vec![root];
    let mut counted = u64::from(fs::stat(tree).expect("asked").st_size > 512);
    while let Some(directory) = stack.pop() {
        // BEGIN-OWNED
        if owned {
            let mut reading = Dir::from_owned(directory);
            while let Some(entry) = reading.next() {
                let Ok(entry) = entry else { break };
                let name = entry.file_name().to_owned();
                if !dots(&name) {
                    counted += visited(&reading, &name, &mut stack);
                }
            }
            continue;
        }
        // END-OWNED
        let _ = owned;
        let mut reading = Dir::read_from(&directory).expect("read");
        while let Some(entry) = reading.next() {
            let Ok(entry) = entry else { break };
            let name = entry.file_name().to_owned();
            if !dots(&name) {
                counted += visited(&directory, &name, &mut stack);
            }
        }
    }
    counted
}

/// GNU find's count of the same entries.
fn found(tree: &str) -> u64 {
    let output = std::process::Command::new("find")
        .args([tree, "-size", "+1"])
        .output()
        .expect("find ran");
    String::from_utf8_lossy(&output.stdout).lines().count() as u64
}

/// GNU find asked the same, its names written to `/dev/null`: what it
/// costs to walk and ask, as the walk above writes nothing either.
fn found_silently(tree: &str) {
    let status = std::process::Command::new("find")
        .args([tree, "-size", "+1", "-fprint", "/dev/null"])
        .status()
        .expect("find ran");
    assert!(status.success());
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let tree = &arguments[1];
    let rounds: usize = arguments[2].parse().expect("rounds");
    let ways = &arguments[3..];
    // Warm: one pass of each.
    let expected = found(tree);
    for way in ways {
        assert_eq!(walked(tree, way == "owned"), expected, "{way}");
    }
    let mut times: Vec<(String, Vec<f64>)> = std::iter::once("find".to_owned())
        .chain(ways.iter().cloned())
        .map(|way| (way, Vec::new()))
        .collect();
    for _ in 0..rounds {
        for (way, measured) in &mut times {
            let start = Instant::now();
            if way == "find" {
                found_silently(tree);
                measured.push(start.elapsed().as_secs_f64());
            } else {
                let count = walked(tree, way == "owned");
                measured.push(start.elapsed().as_secs_f64());
                assert_eq!(count, expected);
            }
        }
    }
    let median = |values: &[f64]| {
        let mut sorted = values.to_vec();
        sorted.sort_by(f64::total_cmp);
        sorted[sorted.len() / 2]
    };
    let find = median(&times[0].1);
    println!("tree {tree}: {expected} entries above 512 bytes, {rounds} rounds");
    for (way, measured) in &times {
        let at = median(measured);
        println!(
            "{way}: median {at:.4} s, min {:.4} s, speed {:.3}x of find's",
            measured.iter().copied().fold(f64::INFINITY, f64::min),
            find / at
        );
    }
}
```

# 0206 -- The sandbox's tree taken away through descriptors, on every core

**Date:** 2026-12-22
**Question:** Since roadmap M15.84 one way removes a sandbox's tree, whether
the build dropped it or was killed: the warden's, which must follow no link a
program still ending may put into the tree. Its first form was the standard
library's `remove_dir_all`, one path after another, and the review of that
block asked what it costs against the removal on every core that
[measurement 0020](0020-the-tree-on-every-core.md) had made it -- a figure
then inferred from 0020's, not measured. What does the removal through
descriptors on every core (`openat2` beneath the tree's own descriptor with
no link on the way, `unlinkat`, a level at a time) cost against both?
**Answer:** **As much as the path-based removal on every core, and a fifth to
a quarter of one path after another.** On a tree of 18 423 paths, 15 135 of
them files, on a build machine's XFS: median 148, 170 and 126 ms through
descriptors, against 181, 174 and 156 ms path by path on every core and
703, 706 and 702 ms one path after another (three runs; of the second, its
quiet rounds; the raw figures below). Round by round, the removal through
descriptors took 0.84, 0.88 and 0.82 times as long as the path-based one on
every core, in the median of the same rounds. The third run is of the code
as it landed but for one change made after it, which spares a call: after
the first two, the removal came to refuse a mount in the tree, to read a
directory's names whole before removing them, and to walk a path too long
for the kernel a name at a time; after the third, it takes a name whose
entry says it is a directory for one, rather than asking the kernel to
remove it as a file first.

---

## Input

No image's tree: the build machines build none in their working directory,
so a tree of a finished image's size was copied out of the build machine's
own Debian 13 -- `/usr/sbin`, `/usr/lib/python3`, `/usr/share/locale`,
`/etc`, `/usr/share/perl`, `/usr/lib/systemd`, `/usr/share/i18n` and
`/usr/share/zoneinfo`, each `cp -a` into a directory of its own (what the
measuring account could not read left out) -- 18 423 paths, 15 135 of them
files, against 0020's 18 701 and 16 446. The copy was made anew before every
removal and `sync`ed, so every removal met a tree on the disk, not in the
page cache only.

## Hardware

`atomos-build5`: an Azure VM on an AMD EPYC 9V45, 64 vCPUs, 251 GiB of
memory; the working directory `/srv/work` on XFS over a RAID 0 of four local
NVMe disks; Debian 13, Linux 6.12.122+deb13-cloud-amd64; Rust 1.100.1, the
release profile.

## Method

A throwaway test in `sandbox::warden`'s tests (its source below), built in
release mode and removed after the runs, timed three removals of the same tree in turn, each
round starting with the next one, so that no variant always ran first or
after the same one:

| Variant | What it is |
| --- | --- |
| One path after another | `std::fs::remove_dir_all`: each directory opened without following a link, its files removed through it, one after another -- M15.84's first form |
| Path by path on every core | `tree::empty` as it was before M15.84 (0020): the tree walked by path, every file removed by its path on every core, the directories a level at a time, deepest first |
| Through descriptors on every core | `warden::removed` since this measurement: a level at a time, each directory opened beneath the tree's descriptor (`openat2`, `RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS`, `O_NOFOLLOW`) on every core, each name in it removed through that descriptor, the directories after, deepest first |

```text
ATOMOS_MEASURE_SOURCES=/usr/sbin:/usr/lib/python3:/usr/share/locale:/etc:/usr/share/perl:/usr/lib/systemd:/usr/share/i18n:/usr/share/zoneinfo \
ATOMOS_MEASURE_SCRATCH="$PWD/wr-measure" \
ATOMOS_MEASURE_ROUNDS=7 \
  bash -c 'mkdir -p wr-measure && cargo test --release \
    -p atomos-engine --lib -- --ignored --exact \
    sandbox::warden::tests::measure_removal --nocapture'
```

Run on the build machine from the root of a checkout of the block's tree.
The second run was the same with `ATOMOS_MEASURE_ROUNDS=15`, the third, of
the code as it landed, with `ATOMOS_MEASURE_ROUNDS=9` on atomos-build5.

## Results

Milliseconds per removal, in round order.

Run 1, seven rounds, the machine's load about 0.5 per core:

| Variant | Rounds 0-6 | Median |
| --- | --- | --- |
| One path after another | 718.6, 702.9, 699.4, 756.8, 765.3, 685.7, 678.4 | 703 |
| Path by path on every core | 200.4, 181.3, 150.2, 200.5, 147.0, 125.8, 280.0 | 181 |
| Through descriptors on every core | 336.2, 147.6, 325.0, 129.3, 327.0, 105.7, 148.0 | 148 |

Run 2, fifteen rounds. Other lanes' work started on the machine during round
9: its load average was 38.8 when the run began and 120.2 on 64 vCPUs when it
ended, and every variant took about twice as long from then on.

| Variant | Rounds 0-8 | Rounds 9-14 | Median of 0-8 |
| --- | --- | --- | --- |
| One path after another | 747.1, 706.0, 714.4, 755.3, 699.0, 689.1, 636.0, 685.7, 761.0 | 1042.1, 1255.0, 1358.2, 1134.2, 1259.0, 1112.3 | 706 |
| Path by path on every core | 146.0, 128.4, 219.3, 159.3, 360.1, 145.5, 173.7, 174.9, 233.0 | 441.6, 460.1, 533.0, 476.6, 489.7, 563.9 | 174 |
| Through descriptors on every core | 129.9, 113.1, 122.8, 119.8, 270.3, 356.9, 173.4, 169.6, 182.6 | 585.7, 888.8, 625.5, 478.4, 502.6, 618.8 | 170 |

Run 3, nine rounds, the code as it landed; the machine's load average
81.6 on 64 vCPUs when the run began and 54.1 when it ended:

| Variant | Rounds 0-8 | Median |
| --- | --- | --- |
| One path after another | 1034.0, 858.6, 797.3, 670.7, 786.5, 700.1, 694.7, 667.9, 701.6 | 702 |
| Path by path on every core | 451.3, 571.1, 362.7, 124.1, 106.8, 100.7, 156.4, 164.3, 143.4 | 156 |
| Through descriptors on every core | 383.8, 295.3, 129.8, 125.7, 175.6, 109.8, 118.8, 110.0, 117.0 | 126 |

The removal through descriptors against the path-based one on every core,
round by round: 0.53 to 2.22 in run 1, median 0.84; 0.56 to 2.45 in run 2's
quiet rounds 0-8, median 0.88 (1.00 over all fifteen); 0.36 to 1.64 in
run 3, median 0.82. Both removals on every core spread far more than the one that
goes path after path -- the files of one large directory are one core's
work in the level-by-level removal, and the path-based one's are spread over
all of them, but the path-based one walks the tree on one core first.

## Conclusion

The removal through descriptors keeps 0020's gain: it costs what the
path-based removal on every core cost, within the spread of either, and
takes a fifth to a quarter of the time the standard library's removal takes
one path after another. On this machine that is about 0.5 s saved at the end
of every build against M15.84's first form, and nothing given up of what that
form bought: no removal follows a link a program left in the tree. The
inference the M15.84 block wrote down -- "about 0.1 s more", from 0020's
btrfs figures -- understated the cost here, where one path after another on
XFS took 0.7 s.

## The throwaway test

Put into the `tests` module of `crates/atomos-engine/src/sandbox/warden.rs`
to run the commands above again; `removed` is the module's own. The old
removal is `tree::empty` as it was before M15.84.

```rust
#[test]
#[ignore = "measurement"]
fn measure_removal() {
    use std::fs;
    use std::path::PathBuf;
    fn old_empty(directory: &Path) -> std::io::Result<()> {
        let mut files = Vec::new();
        let mut directories: Vec<(usize, PathBuf)> = Vec::new();
        let mut pending = vec![(1, directory.to_path_buf())];
        while let Some((depth, here)) = pending.pop() {
            for child in fs::read_dir(&here)? {
                let child = child?;
                if child.file_type()?.is_dir() {
                    pending.push((depth + 1, child.path()));
                    directories.push((depth, child.path()));
                } else {
                    files.push(child.path());
                }
            }
        }
        crate::sandbox::tree::on_every_core(&files, |file| fs::remove_file(file))
            .into_iter()
            .collect::<std::io::Result<()>>()?;
        directories.sort_by_key(|(depth, _)| std::cmp::Reverse(*depth));
        for level in directories.chunk_by(|(one, _), (other, _)| one == other) {
            crate::sandbox::tree::on_every_core(level, |(_, directory)| fs::remove_dir(directory))
                .into_iter()
                .collect::<std::io::Result<()>>()?;
        }
        fs::remove_dir(directory)
    }
    let sources: Vec<String> = std::env::var("ATOMOS_MEASURE_SOURCES")
        .expect("sources")
        .split(':')
        .map(str::to_owned)
        .collect();
    let scratch = PathBuf::from(std::env::var("ATOMOS_MEASURE_SCRATCH").expect("scratch"));
    let rounds: usize =
        std::env::var("ATOMOS_MEASURE_ROUNDS").map_or(7, |r| r.parse().expect("n"));
    let tree = scratch.join("tree");
    let made = || {
        let _ = fs::remove_dir_all(&tree);
        fs::create_dir_all(&tree).expect("tree");
        for (index, source) in sources.iter().enumerate() {
            let _ = std::process::Command::new("cp")
                .arg("-a")
                .arg(source)
                .arg(tree.join(index.to_string()))
                .stderr(std::process::Stdio::null())
                .status()
                .expect("cp");
        }
        let _ = std::process::Command::new("sync").status();
        let count = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!("find {0} | wc -l; find {0} -type f | wc -l", tree.display()))
            .output()
            .expect("find");
        String::from_utf8_lossy(&count.stdout).replace('\n', " ")
    };
    type Remover = fn(&Path) -> std::io::Result<()>;
    let variants: [(&str, Remover); 3] = [
        ("serial-std", |path| fs::remove_dir_all(path)),
        ("old-empty-every-core", old_empty),
        ("descriptors-every-core", removed),
    ];
    for round in 0..rounds {
        for offset in 0..variants.len() {
            let (name, remover) = variants[(round + offset) % variants.len()];
            let counted = made();
            let started = std::time::Instant::now();
            remover(&tree).expect(name);
            let took = started.elapsed();
            assert!(!tree.exists());
            println!(
                "MEASURE round={round} variant={name} ms={:.1} paths/files={counted}",
                took.as_secs_f64() * 1000.0
            );
        }
    }
}
```

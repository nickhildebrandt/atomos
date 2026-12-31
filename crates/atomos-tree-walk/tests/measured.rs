// SPDX-License-Identifier: Apache-2.0

//! The time a walk of 100,000 files takes with each directory opened name
//! by name from the directories a thread's descent keeps on the way down --
//! the walk's one way -- and from the root, against the two others a walk
//! could take (measurement 0538): the path from the root opened whole
//! by `openat2(2)` beneath it and through no link, the way the walk took
//! before it had to run in a unit with `RestrictSUIDSGID=`; and each
//! directory opened by its name from its parent's descriptor, held, the
//! least a walk can open -- a floor, not a way the walk may take, as it
//! holds a descriptor for every directory waiting to be read, 4,096 in this
//! tree's widest level, beyond the 1,024 a unit's soft limit grants by
//! default.
//!
//! Warm, the tree's directories in the kernel's caches: each round walks it
//! once in each way, in an order that turns each round, by the caller's
//! thread alone (Files' way, timed by the thread's own time,
//! `atomos_testkit::own_time`) and by eight threads (the index's way, timed
//! by the clock). Cold: before each walk the caches of the test's own
//! control group are emptied through its `memory.reclaim` (cgroup v2, Linux
//! 5.19), the directories' and inodes' among them, so that the walk reads
//! them from the disk again; the group's `slab_reclaimable` and `file`
//! before and after are said. The test is ignored, a measurement (§5d rule
//! 33), run alone in a release build in a group delegated to its user;
//! its rows are the lines that begin with `measured`.

use std::fs;
use std::hint::black_box;
use std::ops::ControlFlow;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_syscall::fs::{Mode, OFlags, ResolveFlags};
use atomos_syscall::malformed::Unreadable;
use atomos_syscall_process::Errno;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_testkit::own_time::own_time;
use atomos_tree_walk::{Descent, Root, entries, mount_of, walk};

/// The files of the tree.
const FILES: usize = 100_000;

/// The directories each directory above the deepest holds.
const BRANCHES: usize = 4;

/// The depth of the deepest directories, the root's own at 0.
const DEPTH: u32 = 7;

/// The warm rounds, each walking the tree once in each way.
const WARM_ROUNDS: usize = 15;

/// The cold rounds, each walking the tree once in each way, the caches
/// emptied before each walk.
const COLD_ROUNDS: usize = 7;

/// The threads of a walk as the index walks.
const THREADS: usize = 8;

/// A way to open a directory of the walk.
#[derive(Debug, Clone, Copy)]
enum Way {
    /// [`atomos_tree_walk::Descent::opened`]: name by name from the
    /// directories the thread's descent keeps on the way down.
    Descent,
    /// [`Root::opened`]: name by name from the root.
    Named,
    /// The path from the root by `openat2(2)`, beneath it and through no
    /// link, and the mount judged as [`Root::opened`] judges it.
    Whole,
    /// By its name from its parent's descriptor, held.
    Held,
}

const WAYS: [Way; 4] = [Way::Descent, Way::Named, Way::Whole, Way::Held];

/// A directory to read: its path from the root, and its parent's
/// descriptor with its own name, which [`Way::Held`] opens it by.
struct Directory {
    path: Vec<u8>,
    parent: Option<(Arc<OwnedFd>, Vec<u8>)>,
}

/// The tree laid in `root`: [`BRANCHES`] directories in each directory
/// above [`DEPTH`], and [`FILES`] files dealt among all directories in
/// turn. Its directories, the root's own among them.
fn tree_of_files_laid(root: &Path) -> usize {
    let mut directories = vec![root.to_path_buf()];
    let mut level = vec![root.to_path_buf()];
    for _ in 0..DEPTH {
        let mut next = Vec::new();
        for parent in &level {
            for branch in 0..BRANCHES {
                let directory = parent.join(format!("folder-{branch}"));
                fs::create_dir(&directory).expect("a directory laid");
                next.push(directory);
            }
        }
        directories.extend(next.iter().cloned());
        level = next;
    }
    for file in 0..FILES {
        let directory = &directories[file % directories.len()];
        fs::write(directory.join(format!("file-{file:06}.txt")), b"").expect("a file laid");
    }
    directories.len()
}

/// The directory of `directory` opened in `way` beneath `root`, whose own
/// mount is `own`.
fn opened_in_a_way(
    root: &Root,
    own: u64,
    descent: &mut Descent<'_>,
    way: Way,
    directory: &Directory,
) -> Result<OwnedFd, Errno> {
    match (way, &directory.parent) {
        (Way::Descent, _) => descent.opened(&directory.path),
        (Way::Whole, _) if !directory.path.is_empty() => {
            let opened = atomos_syscall::fs::openat2(
                root.directory(),
                directory.path.as_slice(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
            )?;
            if mount_of(&opened)?.id != own {
                return Err(Errno::XDEV);
            }
            Ok(opened)
        }
        (Way::Held, Some((parent, name))) => atomos_syscall::fs::openat(
            &**parent,
            name.as_slice(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        ),
        _ => root.opened(&directory.path),
    }
}

/// The tree beneath `root` walked in `way` by `threads` threads: the
/// entries seen.
fn walked_in_a_way(root: &Root, way: Way, threads: usize) -> usize {
    let own = mount_of(root.directory()).expect("the root's mount").id;
    let mut seen = 0_usize;
    let ended = walk(
        threads,
        Directory {
            path: Vec::new(),
            parent: None,
        },
        || root.descent(),
        |descent, directory: &Directory| {
            let opened =
                opened_in_a_way(root, own, descent, way, directory).map_err(Unreadable::from)?;
            let read = entries(&opened)?;
            Ok::<_, Unreadable>((Arc::new(opened), read))
        },
        |directory, reading| {
            let (opened, read) = reading.expect("every directory read");
            let mut next = Vec::new();
            for entry in read {
                seen += 1;
                if entry.is_directory() {
                    let mut path = directory.path.clone();
                    if !path.is_empty() {
                        path.push(b'/');
                    }
                    path.extend_from_slice(&entry.name);
                    // Only the floor holds a parent's descriptor until its
                    // directories are opened: as many as the walk's widest
                    // level has directories.
                    let parent =
                        matches!(way, Way::Held).then(|| (Arc::clone(&opened), entry.name.clone()));
                    next.push(Directory { path, parent });
                }
            }
            ControlFlow::Continue(next)
        },
    );
    assert!(ended.is_continue());
    seen
}

/// The test's own control group's file `name`, by `/proc/self/cgroup`'s
/// line of the unified hierarchy.
fn own_group_file(name: &str) -> String {
    let lines = fs::read_to_string("/proc/self/cgroup").expect("the process's groups");
    let group = lines
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .expect("a group of the unified hierarchy");
    format!("/sys/fs/cgroup{group}/{name}")
}

/// The group's `slab_reclaimable` and `file`, in bytes, from its
/// `memory.stat`.
fn cached() -> (u64, u64) {
    let stat = fs::read_to_string(own_group_file("memory.stat")).expect("the group's memory");
    let field = |name: &str| {
        stat.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
            .and_then(|value| value.parse().ok())
            .expect("a field of memory.stat")
    };
    (field("slab_reclaimable"), field("file"))
}

/// The group's caches emptied as far as the kernel can: a reclaim of far
/// more than it holds, which ends `EAGAIN` once nothing more is freed.
fn emptied() {
    if let Err(error) = fs::write(own_group_file("memory.reclaim"), "64G") {
        assert_eq!(
            error.raw_os_error(),
            Some(Errno::AGAIN.raw_os_error()),
            "the group's caches not emptied"
        );
    }
}

/// The median, the fastest and the slowest of `samples`, in nanoseconds.
fn spread(samples: &mut [Duration]) -> (u128, u128, u128) {
    samples.sort();
    (
        samples[samples.len() / 2].as_nanos(),
        samples[0].as_nanos(),
        samples[samples.len() - 1].as_nanos(),
    )
}

/// Verifies: R18.2. Technique: boundary. Oracle: observation.
///
/// A walk of 100,000 files in 21,845 directories, seven deep, timed warm and
/// cold in each of the three ways (measurement 0538). Judged by: every walk
/// sees every entry; the figures are the measurement's.
#[test]
#[ignore = "a measurement: run it with --ignored when the walk's way of opening a directory is measured again, alone, in a release build"]
fn a_walk_of_100000_files_timed_in_each_way() {
    // The floor holds a descriptor for each directory of the widest level
    // waiting to be read: the soft limit raised to the hard one.
    let limit = getrlimit(Resource::Nofile).expect("the limit");
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: limit.maximum,
            ..limit
        },
    )
    .expect("raised");
    let tree = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a tree on the disk");
    let directories = tree_of_files_laid(tree.path());
    let expected = FILES + directories - 1;
    let root = Root::new(OwnedFd::from(
        fs::File::open(tree.path()).expect("the root"),
    ))
    .expect("a root");
    println!(
        "measured tree files={FILES} directories={directories} depth={DEPTH} \
         filesystem_magic={:#x}",
        atomos_syscall::fs::fstatfs(root.directory())
            .expect("its file system")
            .f_type
    );
    for way in WAYS {
        assert_eq!(walked_in_a_way(&root, way, 0), expected, "{way:?}");
    }
    for threads in [0, THREADS] {
        let mut samples: Vec<Vec<Duration>> = vec![Vec::new(); WAYS.len()];
        for round in 0..WARM_ROUNDS {
            for turn in 0..WAYS.len() {
                let index = (round + turn) % WAYS.len();
                let way = WAYS[index];
                let took = if threads == 0 {
                    own_time(|| black_box(walked_in_a_way(&root, way, 0))).1
                } else {
                    let started = Instant::now();
                    black_box(walked_in_a_way(&root, way, threads));
                    started.elapsed()
                };
                samples[index].push(took);
            }
        }
        for (way, samples) in WAYS.iter().zip(&mut samples) {
            let (median, fastest, slowest) = spread(samples);
            println!(
                "measured warm threads={threads} way={way:?} median_ns={median} \
                 fastest_ns={fastest} slowest_ns={slowest}"
            );
        }
    }
    for threads in [0, THREADS] {
        let mut samples: Vec<Vec<Duration>> = vec![Vec::new(); WAYS.len()];
        for round in 0..COLD_ROUNDS {
            for turn in 0..WAYS.len() {
                let index = (round + turn) % WAYS.len();
                let before = cached();
                emptied();
                let after = cached();
                let started = Instant::now();
                assert_eq!(walked_in_a_way(&root, WAYS[index], threads), expected);
                samples[index].push(started.elapsed());
                println!(
                    "measured emptied slab_reclaimable={}->{} file={}->{}",
                    before.0, after.0, before.1, after.1
                );
            }
        }
        for (way, samples) in WAYS.iter().zip(&mut samples) {
            let (median, fastest, slowest) = spread(samples);
            println!(
                "measured cold threads={threads} way={way:?} median_ns={median} \
                 fastest_ns={fastest} slowest_ns={slowest}"
            );
        }
    }
}

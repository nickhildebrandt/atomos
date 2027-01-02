// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix starts no program (decision 0139).
//!
//! A program started as a child with exactly the descriptors it is given:
//! the C library's `pidfd_spawn(3)` with an explicit map of descriptors
//! (decision 0139).
//!
//! The child's table of descriptors is the map and nothing else: each
//! descriptor given is at the number the map says, close-on-exec cleared,
//! and every other number is closed before the program runs, whether the
//! parent marked it close-on-exec or not -- a descriptor a library of the
//! parent's left open does not reach it. It starts with the environment it
//! is given, no signal blocked and every signal's action the default, in
//! the process group it is given, and the parent holds a pidfd of it,
//! which names it for as long as it is open. No `PATH` is searched: the
//! program is the file at its path.
//!
//! A job of a shell starts so: its first process in a group of its own,
//! each next one in that group, the terminal's foreground given to it
//! where it runs in the foreground -- each set in the child before it
//! executes the program, so that the parent finds it so the moment the
//! call returns, and no signal the job's group is sent can come first.

use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd, RawFd};

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use crate::raw::spawn::FileAction;
use crate::signal::SignalSet;

/// One descriptor the child is given: the parent's `source`, borrowed for
/// the call, at `number` in the child.
#[derive(Debug, Clone, Copy)]
pub struct Descriptor<'a> {
    /// The parent's descriptor.
    pub source: BorrowedFd<'a>,
    /// The number the child holds it at.
    pub number: RawFd,
}

/// The process group a child starts in, set in it before it executes the
/// program (`POSIX_SPAWN_SETPGROUP`), and whether it is given its
/// terminal's foreground (`posix_spawn_file_actions_addtcsetpgrp_np(3)`).
#[derive(Debug, Clone, Copy, Default)]
pub enum ProcessGroup<'a> {
    /// This process's own: nothing changed.
    #[default]
    Inherited,
    /// A group of its own, which it leads: its ID is the child's
    /// ([`crate::process::pidfd_getpid`]).
    Own {
        /// The terminal -- this process's controlling terminal -- whose
        /// foreground the group is made, where it runs in the foreground.
        foreground: Option<BorrowedFd<'a>>,
    },
    /// The group of this ID, of this process's session: a job's next
    /// process, in the group its first leads.
    Joined {
        /// The group's ID.
        group: Pid,
        /// The terminal whose foreground the group is made, where it runs in
        /// the foreground.
        foreground: Option<BorrowedFd<'a>>,
    },
}

/// `pidfd_spawn(3)`: the program at `path` started as a child with
/// `arguments` -- the first its name -- `environment` and `descriptors`
/// alone, in the process group `group` says; a pidfd of it, close-on-exec.
///
/// The child starts with no signal blocked and every signal at its default,
/// but those of `kept_ignored` that this process ignores, which stay
/// ignored in it: POSIX's shell keeps the signals it was started with
/// ignored ignored in the commands it runs (XCU 2.12; `nohup sh -c ...`).
/// Every other caller names none ([`SignalSet::empty`]), so that its child
/// starts clean (decision 0139 item 3, amended 2026-12-30).
///
/// # Errors
///
/// [`Errno::INVAL`] for a number given twice or below nought, before any
/// child is started; what the C library answered: [`Errno::NOENT`] or
/// [`Errno::ACCESS`] for a program that is not there or may not be
/// executed -- the child's `execve` failed, and the child is gone --
/// [`Errno::PERM`] for a group of another session, [`Errno::NOTTY`] for a
/// terminal that is not this process's controlling terminal --
/// [`Errno::BADF`] where a number the map needs is beyond the process's
/// limit of descriptors: the copies are staged in the numbers just above
/// the highest the child is given, passing over the sources, so a source
/// near the parent's soft limit costs nothing, and a map of small numbers
/// needs small numbers alone. The actions grow with the highest number the
/// map names, one close for each number below it the map leaves out.
pub fn pidfd_spawn(
    path: &CStr,
    arguments: &[&CStr],
    environment: &[&CStr],
    descriptors: &[Descriptor<'_>],
    group: ProcessGroup<'_>,
    kept_ignored: SignalSet,
) -> Result<OwnedFd, Errno> {
    let map: Vec<(RawFd, RawFd)> = descriptors
        .iter()
        .map(|descriptor| (descriptor.source.as_raw_fd(), descriptor.number))
        .collect();
    let (leader, foreground) = match group {
        ProcessGroup::Inherited => (None, None),
        ProcessGroup::Own { foreground } => (Some(0), foreground),
        ProcessGroup::Joined { group, foreground } => {
            (Some(group.as_raw_nonzero().get()), foreground)
        }
    };
    // The foreground given first, while the terminal's number is still the
    // parent's: the descriptors' actions after it may close it.
    let actions: Vec<FileAction> = foreground
        .map(|terminal| FileAction::Foreground(terminal.as_raw_fd()))
        .into_iter()
        .chain(actions(&map)?)
        .collect();
    // Every signal at its default in the child but those kept: an ignored
    // signal left out of the set stays ignored across the `execve`, a
    // caught one is reset to its default by it all the same.
    let defaulted = SignalSet::every().without(kept_ignored).raw()?;
    crate::raw::spawn::spawn(path, arguments, environment, &actions, leader, &defaulted)
}

/// The actions that leave the child's table exactly `map` -- each
/// `(source, number)` the source's file at the number -- whatever else was
/// open: every source copied first to a place of its own, a free number
/// above the highest the child is given that is no source, so that no
/// copy overwrites a source another copy still needs; then each to its
/// number; then every number below the highest that is not one of them
/// closed, and every number above it, the places among them.
fn actions(map: &[(RawFd, RawFd)]) -> Result<Vec<FileAction>, Errno> {
    let mut numbers: Vec<RawFd> = map.iter().map(|&(_, number)| number).collect();
    numbers.sort_unstable();
    let given_twice = numbers
        .iter()
        .zip(numbers.iter().skip(1))
        .any(|(number, next)| number == next);
    let negative = map.iter().any(|&(source, number)| source < 0 || number < 0);
    if given_twice || negative {
        return Err(Errno::INVAL);
    }
    let mut sources: Vec<RawFd> = map.iter().map(|&(source, _)| source).collect();
    sources.sort_unstable();
    let top = numbers
        .last()
        .map_or(Some(0), |&number| number.checked_add(1));
    let places: Vec<RawFd> = (top.ok_or(Errno::INVAL)?..=RawFd::MAX)
        .filter(|place| sources.binary_search(place).is_err())
        .take(map.len())
        .collect();
    if places.len() < map.len() {
        return Err(Errno::INVAL);
    }
    let mut actions = Vec::new();
    for (&place, &(source, _)) in places.iter().zip(map) {
        actions.push(FileAction::Duplicate {
            from: source,
            to: place,
        });
    }
    for (&place, &(_, number)) in places.iter().zip(map) {
        actions.push(FileAction::Duplicate {
            from: place,
            to: number,
        });
    }
    let top = top.ok_or(Errno::INVAL)?;
    for number in (0..top).filter(|number| numbers.binary_search(number).is_err()) {
        actions.push(FileAction::Close(number));
    }
    actions.push(FileAction::CloseFrom(top));
    Ok(actions)
}

#[expect(
    clippy::disallowed_methods,
    reason = "the tests start the children whose descriptors and ends they read (ci/owners.tsv)"
)]
#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Read as _;
    use std::os::fd::{AsFd as _, AsRawFd as _, RawFd};

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::WaitIdOptions;
    use proptest::prelude::{Just, Strategy as _, any, prop, proptest};

    use super::{Descriptor, ProcessGroup, SignalSet, actions, pidfd_spawn};
    use crate::process::{ChildStatus, waitid_pidfd};
    use crate::raw::spawn::FileAction;

    /// A table of descriptors after `actions`, as the kernel keeps one:
    /// each number open on a file, `dup2` copying, closing what is open.
    fn applied(mut table: BTreeMap<RawFd, u32>, actions: &[FileAction]) -> BTreeMap<RawFd, u32> {
        for action in actions {
            match *action {
                // The terminal's foreground is no descriptor's.
                FileAction::Foreground(_) => {}
                FileAction::Duplicate { from, to } => {
                    let file = *table
                        .get(&from)
                        .expect("a copy is made only of an open number");
                    table.insert(to, file);
                }
                FileAction::Close(number) => {
                    table.remove(&number);
                }
                FileAction::CloseFrom(number) => {
                    table.retain(|&open, _| open < number);
                }
            }
        }
        table
    }

    #[test]
    fn a_map_that_swaps_two_numbers_swaps_their_files() {
        let table = BTreeMap::from([(0, 10), (1, 11), (2, 12), (3, 13), (4, 14), (9, 19)]);
        let actions = actions(&[(4, 3), (3, 4), (2, 2)]).expect("a map");
        let after = applied(table, &actions);
        assert_eq!(after, BTreeMap::from([(2, 12), (3, 14), (4, 13)]));
        assert_eq!(actions.last(), Some(&FileAction::CloseFrom(5)));
    }

    #[test]
    fn an_empty_map_closes_every_number() {
        let table = BTreeMap::from([(0, 10), (1, 11), (7, 17)]);
        let actions = actions(&[]).expect("a map");
        assert_eq!(actions, [FileAction::CloseFrom(0)]);
        assert!(applied(table, &actions).is_empty());
    }

    #[test]
    fn a_number_given_twice_or_below_nought_is_refused() {
        assert_eq!(actions(&[(3, 0), (4, 0)]), Err(Errno::INVAL));
        assert_eq!(actions(&[(3, -1)]), Err(Errno::INVAL));
        assert_eq!(actions(&[(-3, 0)]), Err(Errno::INVAL));
        // The places above every number the child is given must exist.
        assert_eq!(actions(&[(3, RawFd::MAX)]), Err(Errno::INVAL));
        assert_eq!(actions(&[(3, RawFd::MAX - 1), (4, 0)]), Err(Errno::INVAL));
    }

    #[test]
    fn a_source_near_the_limit_is_staged_low_passing_over_the_sources() {
        // A parent holding a descriptor near its soft limit, as an app with
        // many buffers does: its copy is staged just above the child's
        // numbers, never above the source.
        let high = 1_000_000;
        let actions = actions(&[(high, 0), (2, 1)]).expect("a map");
        assert_eq!(
            actions[..2],
            [
                FileAction::Duplicate { from: high, to: 3 },
                FileAction::Duplicate { from: 2, to: 4 },
            ]
        );
        let table = BTreeMap::from([(2, 12), (high, 19)]);
        assert_eq!(
            applied(table.clone(), &actions),
            BTreeMap::from([(0, 19), (1, 12)])
        );
        // The terminal's foreground given first, as `pidfd_spawn` puts it,
        // moves no descriptor.
        let foreground: Vec<FileAction> = std::iter::once(FileAction::Foreground(2))
            .chain(actions.iter().copied())
            .collect();
        assert_eq!(
            applied(table, &foreground),
            BTreeMap::from([(0, 19), (1, 12)])
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_child_s_table_is_the_map_and_nothing_else(
            (open, map) in prop::collection::btree_set(0..40_i32, 1..12).prop_flat_map(|open| {
                let sources: Vec<i32> = open.iter().copied().collect();
                let count = sources.len();
                (
                    Just(open),
                    prop::collection::vec(
                        (prop::sample::select(sources), 0..20_i32),
                        0..count.min(6),
                    ),
                )
            }),
            extra in prop::collection::btree_set(0..60_i32, 0..8),
            _seed in any::<u8>(),
        ) {
            let mut map = map;
            map.sort_by_key(|&(_, number)| number);
            map.dedup_by_key(|&mut (_, number)| number);
            let mut table: BTreeMap<RawFd, u32> = BTreeMap::new();
            for (file, number) in (100_u32..).zip(open.iter().chain(&extra)) {
                table.entry(*number).or_insert(file);
            }
            let wanted: BTreeMap<RawFd, u32> =
                map.iter().map(|&(source, number)| (number, table[&source])).collect();
            let actions = actions(&map).expect("a valid map");
            // No place is higher than the child's numbers and one for each
            // copy and each source passed over.
            let bound = map.iter().map(|&(_, number)| number).max().unwrap_or(-1)
                + 2 * i32::try_from(map.len()).expect("small");
            let low = actions.iter().all(|action| match *action {
                FileAction::Duplicate { to, .. } => to <= bound,
                FileAction::Foreground(_) | FileAction::Close(_) | FileAction::CloseFrom(_) => true,
            });
            proptest::prop_assert!(low, "{actions:?}");
            proptest::prop_assert_eq!(applied(table, &actions), wanted);
        }
    }

    /// The status of a child that ends on its own, waited for.
    fn ended(child: &std::os::fd::OwnedFd) -> ChildStatus {
        waitid_pidfd(child, WaitIdOptions::EXITED)
            .expect("waited")
            .expect("ended")
    }

    #[test]
    fn a_child_holds_what_it_is_given_where_it_is_told_and_nothing_else() {
        use crate::fs::{Mode, OFlags};
        use crate::io::{FdFlags, fcntl_getfd};
        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        // A descriptor the parent left open across `exec`, as a C library
        // may: not close-on-exec, and not given.
        let leaked = crate::fs::open("/dev/null", OFlags::RDONLY, Mode::from_raw_mode(0))
            .expect("a descriptor of the parent's");
        crate::io::fcntl_setfd(&leaked, FdFlags::empty()).expect("left open across exec");
        assert!(
            !fcntl_getfd(&leaked)
                .expect("its flags")
                .contains(FdFlags::CLOEXEC)
        );
        let null = std::fs::File::open("/dev/null").expect("opened");
        // The child's own view of its table, written to its descriptor 1,
        // the pair's other end; while it lists the directory, the
        // directory's descriptor is the lowest free number, 2.
        let child = pidfd_spawn(
            c"/bin/sh",
            &[c"sh", c"-c", c"cd /proc/self/fd && echo *"],
            &[],
            &[
                Descriptor {
                    source: theirs.as_fd(),
                    number: 1,
                },
                Descriptor {
                    source: null.as_fd(),
                    number: 0,
                },
            ],
            ProcessGroup::Inherited,
            SignalSet::empty(),
        )
        .expect("started");
        drop(theirs);
        let mut said = String::new();
        ours.read_to_string(&mut said).expect("read");
        assert_eq!(ended(&child), ChildStatus::Exited(0));
        let numbers: Vec<&str> = said.split_whitespace().collect();
        assert_eq!(numbers, ["0", "1", "2"], "{said}");
        assert!(leaked.as_raw_fd() > 2);
    }

    /// A child starts with no signal blocked, though the thread that spawns
    /// it blocks one, as a program holding the event loop's `Signals` does.
    ///
    /// Verifies: decision 0149's amendment of 2026-12-23 (a program that
    /// holds the source starts its children by `pidfd_spawn`, which
    /// empties the mask). Technique: state transition, the parent's mask
    /// set before the spawn. Oracle: observation, the child's own
    /// `SigBlk:` line.
    #[test]
    fn a_child_starts_with_no_signal_blocked_though_its_parent_blocks_one() {
        use atomos_syscall_process::process::Signal;

        use crate::signal::{Masking, SignalSet, pthread_sigmask};
        let term = SignalSet::empty().with(Signal::TERM).expect("a set");
        let before = pthread_sigmask(Masking::Block, term).expect("blocked");
        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let started = pidfd_spawn(
            c"/bin/cat",
            &[c"cat", c"/proc/self/status"],
            &[],
            &[Descriptor {
                source: theirs.as_fd(),
                number: 1,
            }],
            ProcessGroup::Inherited,
            SignalSet::empty(),
        );
        // The thread's mask as it was, before anything is asserted.
        pthread_sigmask(Masking::Unblock, term.without(before)).expect("restored");
        let child = started.expect("started");
        drop(theirs);
        let mut said = String::new();
        ours.read_to_string(&mut said).expect("read");
        assert_eq!(ended(&child), ChildStatus::Exited(0));
        let blocked = said
            .lines()
            .find_map(|line| line.strip_prefix("SigBlk:"))
            .expect("the child's mask");
        assert_eq!(u64::from_str_radix(blocked.trim(), 16), Ok(0), "{said}");
    }

    /// The child `pidfd_spawn` starts, through its hand-written declaration,
    /// has exactly the environment and arguments it was handed.
    ///
    /// Verifies: SC-17
    #[test]
    fn the_environment_and_arguments_are_the_child_s_whole() {
        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let child = pidfd_spawn(
            c"/bin/sh",
            &[
                c"sh",
                c"-c",
                c"echo \"$0 $1 [$HOME] $ATOMOS\"",
                c"first",
                c"second",
            ],
            &[c"ATOMOS=given"],
            &[Descriptor {
                source: theirs.as_fd(),
                number: 1,
            }],
            ProcessGroup::Inherited,
            SignalSet::empty(),
        )
        .expect("started");
        drop(theirs);
        let mut said = String::new();
        ours.read_to_string(&mut said).expect("read");
        assert_eq!(said, "first second [] given\n");
        assert_eq!(ended(&child), ChildStatus::Exited(0));
    }

    /// A spawn of a program that is not there, made after its file actions and
    /// attributes, says so and leaves no child, and a map that gives a number
    /// twice is refused.
    ///
    /// Verifies: SC-13
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test hands the child a standard stream's descriptor, writing nothing (CONTRIBUTING.md §6b)"
    )]
    fn a_program_that_is_not_there_is_said_and_no_child_is_left() {
        assert_eq!(
            pidfd_spawn(
                c"/nonexistent/atomos",
                &[c"atomos"],
                &[],
                &[],
                ProcessGroup::Inherited,
                SignalSet::empty()
            )
            .map(drop),
            Err(Errno::NOENT)
        );
        assert_eq!(
            pidfd_spawn(
                c"/bin/true",
                &[c"true"],
                &[],
                &[
                    Descriptor {
                        source: std::io::stdin().as_fd(),
                        number: 0,
                    },
                    Descriptor {
                        source: std::io::stdout().as_fd(),
                        number: 0,
                    },
                ],
                ProcessGroup::Inherited,
                SignalSet::empty()
            )
            .map(drop),
            Err(Errno::INVAL)
        );
    }
}

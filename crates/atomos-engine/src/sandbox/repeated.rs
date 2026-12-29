// SPDX-License-Identifier: Apache-2.0

//! The variations harness (roadmap M24.72, REQ-BUILD-725): a recipe's plan
//! realised twice on one build machine, the second build varied where a
//! build that is not repeatable would show it, and the two compared by the
//! one comparison of two builds' results (`atomos_diff::first_unlike`,
//! `release compare`'s) -- no difference allowed (the owner's
//! D-20261225-0413-5: the same build twice on the same machine, nothing
//! beyond that; D-20261224-0010: builds stay bit for bit repeatable).
//!
//! The second build differs from the first by:
//!
//! - **another directory**: it is another sandbox's, in its own work
//!   directory -- a build that reaches past its places to where it is laid
//!   on disk differs;
//! - **another time**: it starts at a later second of the wall clock than
//!   the first ended in, which the sandbox cannot hide (the vDSO's clock,
//!   docs/build/sandbox.md) -- a build that writes the time differs;
//! - **another number of jobs**: one, where the first is given the
//!   realisation's own, and two where that is one ([`other_jobs`]) -- a
//!   build whose output follows its parallelism differs;
//! - **another order of what it is handed**: its releases, crates and trees
//!   in the other order, and each tree laid and each carried place laid
//!   with every directory's entries the other way round
//!   ([`super::Laying::Reversed`]) -- a build that reads the order of a
//!   directory where a file system lists its entries as they were made
//!   differs. A handed tree lies on the build machine's disk, and a file
//!   system that lists a directory by its names' hashes (ZFS, a large
//!   directory of ext4) lists it the same way round however it was made:
//!   there the order is the file system's, the same for both builds;
//!   the carried places lie in the build's own file system in memory, which
//!   lists as they were made, always.
//!
//! What is compared is every place the plan reads back -- the destination,
//! the debug information, the record of the effective switches, each
//! carried place -- path by path, each path's entry whole: what it is and
//! holds, its mode, its owner and its attributes; and what the two builds'
//! programs saw, which is one machine or the variation is no proof.

use std::collections::BTreeMap;

use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

use super::{Description, Error, Laying, Realisation, Realised, Release, Sandbox};

/// Why a recipe's plan realised twice is not one build.
#[derive(Debug, thiserror::Error)]
pub enum Unrepeated {
    /// Both builds were asked of one sandbox, in one directory.
    #[error("the two builds were asked of one sandbox: the second is built in another directory")]
    OneSandbox,
    /// The wall clock could not be waited for past the first build's second.
    #[error("the second build could not be started at another second than the first")]
    Clock(#[source] std::io::Error),
    /// The first build failed.
    #[error("its first build failed")]
    First(#[source] Error),
    /// The second build failed.
    #[error("its second build, varied, failed")]
    Second(#[source] Error),
    /// The two builds' programs saw two machines.
    #[error("its two builds saw two machines: {difference}")]
    Seen {
        /// The first line of what the second saw that differs.
        difference: String,
    },
    /// A path both builds made, made otherwise.
    #[error("{path} differs between its two builds, in {what}: the build is not repeatable")]
    Differs {
        /// The path, below the place it was read back from.
        path: String,
        /// What of it differs.
        what: &'static str,
    },
    /// A path one build made and the other did not.
    #[error("{path} was made by its {side} build alone: the build is not repeatable")]
    Alone {
        /// The path, below the place it was read back from.
        path: String,
        /// The build that made it.
        side: &'static str,
    },
}

impl Sandbox {
    /// `realisation` realised here, and again in `beside`, varied as the
    /// harness varies a second build (the module's list), and the two
    /// compared: what the first made and what it saw, where both are one.
    ///
    /// # Errors
    ///
    /// [`Unrepeated`]: either build that failed, two machines seen, or the
    /// first path, place by place in the order the module lists them and
    /// in the order of the paths in each, where the two builds differ.
    pub fn repeated(
        &self,
        beside: &Self,
        realisation: &Realisation<'_>,
    ) -> Result<(Realised, Description), Unrepeated> {
        if self.work == beside.work {
            return Err(Unrepeated::OneSandbox);
        }
        let (first, seen) = self.realise(realisation).map_err(Unrepeated::First)?;
        let ended = atomos_syscall::time::clock_gettime(atomos_syscall::time::ClockId::Realtime)
            .map_err(std::io::Error::from)
            .map_err(Unrepeated::Clock)?;
        a_second_past(ended).map_err(Unrepeated::Clock)?;
        let releases: Vec<Release<'_>> = realisation.releases.iter().rev().copied().collect();
        let crates: Vec<atomos_recipe_runner::Crate> =
            realisation.crates.iter().rev().cloned().collect();
        let laid: Vec<super::Laid<'_>> = realisation.laid.iter().rev().copied().collect();
        let varied = Realisation {
            releases: &releases,
            crates: &crates,
            laid: &laid,
            jobs: other_jobs(realisation.jobs),
            laying: Laying::Reversed,
            ..*realisation
        };
        let (second, saw) = beside.realise(&varied).map_err(Unrepeated::Second)?;
        if saw != seen {
            return Err(Unrepeated::Seen {
                difference: seen.first_difference(&saw),
            });
        }
        compared(&first, &second)?;
        Ok((first, seen))
    }
}

/// The jobs the second build is given beside the first's `jobs`: one, and
/// two where the first had one, so that the count always differs -- a
/// harness that gave one to both would claim a variation it never made.
fn other_jobs(jobs: u32) -> u32 {
    if jobs == 1 { 2 } else { 1 }
}

/// Returns once the wall clock has passed the second `ended` -- the first
/// build's end -- falls in: waited for by a timer of that clock set to the
/// next whole second, so that every second the first build read of the
/// clock is before every one the second reads.
fn a_second_past(ended: atomos_syscall::time::Timespec) -> Result<(), std::io::Error> {
    use atomos_syscall::time::{
        Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
    };
    let timer =
        atomos_syscall::time::timerfd_create(TimerfdClockId::Realtime, TimerfdFlags::empty())?;
    atomos_syscall::time::timerfd_settime(
        &timer,
        TimerfdTimerFlags::ABSTIME,
        &Itimerspec {
            it_interval: Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: Timespec {
                tv_sec: ended.tv_sec.saturating_add(1),
                tv_nsec: 0,
            },
        },
    )?;
    let mut expired = [0_u8; 8];
    std::io::Read::read_exact(&mut std::fs::File::from(timer), &mut expired)
}

/// The places `first` and `second` read back compared, in the module's
/// order: the destination, the debug information, the record of the
/// effective switches, and each carried place by its path.
fn compared(first: &Realised, second: &Realised) -> Result<(), Unrepeated> {
    trees(
        atomos_recipe::plan::DESTINATION,
        &first.destination,
        &second.destination,
    )?;
    trees(atomos_recipe_runner::DEBUG, &first.debug, &second.debug)?;
    let record = |effective: &Option<Vec<u8>>| -> BTreeMap<&'static str, Entry> {
        effective
            .iter()
            .map(|bytes| {
                (
                    atomos_recipe::plan::SWITCHES,
                    Entry::file(bytes.clone(), 0o644),
                )
            })
            .collect()
    };
    listed("", &record(&first.effective), &record(&second.effective))?;
    let places = |realised: &Realised| -> BTreeMap<String, Entry> {
        (realised.carried.keys())
            .map(|path| (path.clone(), Entry::directory(0o755)))
            .collect()
    };
    listed("", &places(first), &places(second))?;
    for (path, tree) in &first.carried {
        if let Some(other) = second.carried.get(path) {
            trees(path, tree, other)?;
        }
    }
    Ok(())
}

/// The trees of the place `place` compared, path by path.
fn trees(place: &str, first: &Rootfs, second: &Rootfs) -> Result<(), Unrepeated> {
    listed(&format!("{place}/"), first.entries(), second.entries())
}

/// Two lists of paths and their entries, each in the order of the paths,
/// compared by the one comparison of two builds' results: the first path
/// where they part, below `above`.
fn listed<N: Ord + std::fmt::Display>(
    above: &str,
    first: &BTreeMap<N, Entry>,
    second: &BTreeMap<N, Entry>,
) -> Result<(), Unrepeated> {
    match atomos_diff::first_unlike(first, second) {
        None => Ok(()),
        Some(atomos_diff::Unlike::Differs {
            name,
            first,
            second,
        }) => Err(Unrepeated::Differs {
            path: format!("{above}{name}"),
            what: what_differs(first, second),
        }),
        Some(atomos_diff::Unlike::Alone { name, side, .. }) => Err(Unrepeated::Alone {
            path: format!("{above}{name}"),
            side: match side {
                atomos_diff::Side::First => "first",
                atomos_diff::Side::Second => "second",
            },
        }),
    }
}

/// What of two entries of one path differs, the first of: what it is,
/// what it holds, its mode, its owner, its attributes.
fn what_differs(first: &Entry, second: &Entry) -> &'static str {
    let kind = |entry: &Entry| match entry.content {
        Content::Directory => 0,
        Content::File(_) => 1,
        Content::Symlink(_) => 2,
        Content::HardLink(_) => 3,
    };
    if kind(first) != kind(second) {
        "what it is"
    } else if first.content != second.content {
        "what it holds"
    } else if first.mode != second.mode {
        "its mode"
    } else if first.owner != second.owner {
        "its owner"
    } else {
        "its attributes"
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_modulekit::rootfs::{Entry, Owner, Rootfs};

    use super::{Unrepeated, compared, other_jobs, what_differs};
    use crate::sandbox::Realised;

    /// What a plan made: `destination` holding each file, nothing else but
    /// `carried`'s places.
    fn made(files: &[(&str, &[u8])], carried: &[&str], effective: Option<&[u8]>) -> Realised {
        let mut destination = Rootfs::new();
        for (path, bytes) in files {
            destination.write(path, bytes, 0o644).expect("a file");
        }
        Realised {
            destination,
            debug: Rootfs::new(),
            effective: effective.map(<[u8]>::to_vec),
            carried: carried
                .iter()
                .map(|path| ((*path).to_owned(), Rootfs::new()))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    /// Verifies: REQ-BUILD-725. Technique: partition -- two builds the
    /// same; a file of other bytes; a file one build made alone; a record
    /// of the switches one build kept alone; a carried place one build
    /// carried alone; a carried place's file differing. Oracle: the
    /// harness's rule: the first path, place by place, where the builds
    /// part, named below its place, with the build that made it alone.
    #[test]
    fn two_builds_are_compared_place_by_place_and_the_first_difference_named() {
        let one = made(&[("/usr/bin/a", b"a")], &["/tools"], Some(b"x"));
        assert!(compared(&one, &one).is_ok());
        let said = |first: &Realised, second: &Realised| {
            atomos_error::said(&compared(first, second).expect_err("they differ"))
        };
        assert_eq!(
            said(
                &one,
                &made(&[("/usr/bin/a", b"b")], &["/tools"], Some(b"x"))
            ),
            "/destination/usr/bin/a differs between its two builds, in what it holds: the build \
             is not repeatable"
        );
        assert_eq!(
            said(
                &one,
                &made(
                    &[("/usr/bin/a", b"a"), ("/usr/bin/b", b"b")],
                    &["/tools"],
                    Some(b"x")
                )
            ),
            "/destination/usr/bin/b was made by its second build alone: the build is not \
             repeatable"
        );
        assert_eq!(
            said(&one, &made(&[("/usr/bin/a", b"a")], &["/tools"], None)),
            "/effective/switches was made by its first build alone: the build is not repeatable"
        );
        assert_eq!(
            said(&one, &made(&[("/usr/bin/a", b"a")], &[], Some(b"x"))),
            "/tools was made by its first build alone: the build is not repeatable"
        );
        let mut carried_more = made(&[("/usr/bin/a", b"a")], &["/tools"], Some(b"x"));
        carried_more
            .carried
            .get_mut("/tools")
            .expect("carried")
            .write("/bin/cc", b"cc", 0o755)
            .expect("a file");
        assert!(
            matches!(
                compared(&one, &carried_more),
                Err(Unrepeated::Alone { path, side: "second" }) if path == "/tools/bin"
            ),
            "{:?}",
            compared(&one, &carried_more)
        );
    }

    /// Verifies: REQ-BUILD-725. Technique: boundary -- one job, the
    /// count where "one for the second" varies nothing, and the counts
    /// beside it. Oracle: the harness's documentation: the second build's
    /// jobs always differ from the first's.
    #[test]
    fn the_second_build_s_jobs_always_differ_from_the_first_s() {
        for jobs in [1, 2, 4, 64] {
            assert_ne!(other_jobs(jobs), jobs, "{jobs}");
        }
        assert_eq!(other_jobs(1), 2);
        assert_eq!(other_jobs(16), 1);
    }

    /// Verifies: REQ-BUILD-725. Technique: decision-table -- an entry of
    /// another kind, other bytes, another mode, another owner, another
    /// attribute. Oracle: the entry's own parts, the first that differs
    /// named.
    #[test]
    fn what_differs_of_a_path_is_its_first_part_that_does() {
        let file = Entry::file(b"a".to_vec(), 0o644);
        assert_eq!(what_differs(&file, &Entry::directory(0o644)), "what it is");
        assert_eq!(
            what_differs(&file, &Entry::file(b"b".to_vec(), 0o644)),
            "what it holds"
        );
        assert_eq!(
            what_differs(&file, &Entry::file(b"a".to_vec(), 0o755)),
            "its mode"
        );
        let mut owned = file.clone();
        owned.owner = Owner { uid: 1, gid: 1 };
        assert_eq!(what_differs(&file, &owned), "its owner");
        let mut attributed = file.clone();
        attributed.xattrs.insert("user.a".to_owned(), b"1".to_vec());
        assert_eq!(what_differs(&file, &attributed), "its attributes");
        let link = |target: &str| Entry {
            content: atomos_modulekit::rootfs::Content::Symlink(target.to_owned()),
            ..Entry::directory(0o777)
        };
        assert_eq!(what_differs(&link("a"), &link("b")), "what it holds");
        let hard = Entry {
            content: atomos_modulekit::rootfs::Content::HardLink("a".to_owned()),
            ..Entry::directory(0o644)
        };
        assert_eq!(what_differs(&hard, &file), "what it is");
    }
}

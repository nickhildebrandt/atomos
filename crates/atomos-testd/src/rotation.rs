// SPDX-License-Identifier: Apache-2.0

//! A journal read's wait for the rotation that made it leave a file out
//! ([`crate::journal::read_whole`]): journald announces a rotation nowhere, but the
//! journal's directories do -- the rotation renames the file and makes the
//! new one under its name, and inotify(7) tells both, as `sd_journal_wait`
//! waits for them -- through atomos-event-loop's one owner of inotify
//! ([`atomos_event_loop::FileWatch`]).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The journal's directories watched for a rotation
/// ([`crate::journal::read_whole`]),
/// through atomos-event-loop's watch of a directory's names
/// ([`atomos_event_loop::FileWatch`]).
pub(crate) struct Rotations {
    /// The loop the watches are sources of: its state, whether one told a
    /// change since the last wait.
    watching: atomos_event_loop::EventLoop<bool>,
}

impl Rotations {
    /// Each of `directories` that can be watched, watched -- one not there
    /// is one `journalctl` reads nothing from either -- or why none could
    /// be, each's reason named.
    pub(crate) fn of(directories: &[PathBuf]) -> Result<Self, String> {
        use atomos_event_loop::{EventLoop, FileWatch};

        let watching = EventLoop::<bool>::new().map_err(crate::answer::failed(
            "the journal's directories could not be watched",
        ))?;
        let mut unwatched = Vec::new();
        for directory in directories {
            let watched = FileWatch::directory(directory).and_then(|watch| {
                watching
                    .handle()
                    .insert_source(watch, |_, changed: &mut bool| *changed = true)
            });
            if let Err(error) = watched {
                unwatched.push(crate::answer::failed(directory.display())(error));
            }
        }
        if directories.is_empty() {
            Err("no directory of the journal was known to watch".to_owned())
        } else if unwatched.len() == directories.len() {
            Err(format!(
                "none of the journal's directories could be watched: {}",
                unwatched.join("; ")
            ))
        } else {
            Ok(Self { watching })
        }
    }

    /// Waited until a watched directory has told a change since the last
    /// wait, or `pause` has passed: at once where one did meanwhile.
    pub(crate) fn within(&mut self, pause: Duration) -> Result<(), String> {
        let deadline = Instant::now() + pause;
        let mut changed = false;
        while !changed {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            self.watching
                .dispatch(Some(left), &mut changed)
                .map_err(crate::answer::failed(
                    "the journal's directories were not waited for",
                ))?;
        }
        Ok(())
    }
}

/// The directories `journalctl` with `argv` reads, as journalctl(1) names
/// them, where journald rotates this machine's files, `machine_id`'s: the
/// one `--directory=`/`-D` names, the last given, and its subdirectory of
/// the machine's, which journalctl reads too; otherwise the machine's
/// journal, volatile and persistent -- none where the machine's ID is not
/// known and no directory named. Another source it may be given
/// (`--file=`, `--root=`, `--namespace=`) is not among them: a read of it
/// that left a file out waits its pause out.
pub(crate) fn kept_in(argv: &[&str], machine_id: Option<&str>) -> Vec<PathBuf> {
    let mut named = None;
    let mut arguments = argv.iter().skip(1);
    while let Some(argument) = arguments.next() {
        if let Some(directory) = argument.strip_prefix("--directory=") {
            named = Some(directory);
        } else if *argument == "--directory" || *argument == "-D" {
            named = arguments.next().copied();
        } else if let Some(directory) = argument.strip_prefix("-D") {
            named = Some(directory);
        } else if *argument == "--" {
            break;
        }
    }
    let journals = match named {
        Some(directory) => vec![directory],
        None => vec!["/run/log/journal", "/var/log/journal"],
    };
    let mut kept: Vec<PathBuf> = named.map(PathBuf::from).into_iter().collect();
    if let Some(id) = machine_id {
        kept.extend(journals.iter().map(|journal| Path::new(journal).join(id)));
    }
    kept
}

/// The machine's ID, by which journald names its journal's directories
/// (machine-id(5)): none where it cannot be read or is no ID.
pub(crate) fn machine_id() -> Option<String> {
    std::fs::read_to_string("/etc/machine-id")
        .ok()
        .map(|id| id.trim().to_owned())
        .filter(|id| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;

    use crate::journal::read_whole;
    use crate::journal::tests::{counting, kept, runs};

    /// State transition, oracle inotify(7) through the event loop's watch:
    /// the first read meets a file rotated under it -- the file renamed to
    /// an archive and a new one made under its name while journalctl reads,
    /// after the watch was made -- and the second reads it whole, at once
    /// on the rotation the directory told, long before the pause is over.
    #[test]
    fn a_read_that_left_a_file_out_is_read_again_once_its_directory_tells_the_rotation() {
        let (journal, directory_option) = kept();
        let (directory, journalctl) = counting(
            "journalctl",
            &format!(
                "if [ $n = 1 ]; then mv {at}/system.journal {at}/system@1.journal; \
                 : > {at}/system.journal; echo 'Journal file {at}/system.journal is \
                 truncated, ignoring file.' >&2; else echo 'iommu: DMA domain TLB invalidation \
                 policy: strict mode'; fi",
                at = journal.path().display()
            ),
        );
        std::fs::write(journal.path().join("system.journal"), "").expect("written");
        let pause = Timeout::Answer.duration();
        let began = Instant::now();
        let ran = read_whole(
            &[&journalctl, "--dmesg", &directory_option],
            Timeout::Start.duration(),
            pause,
        )
        .expect("it ran");
        assert!(began.elapsed() < pause, "{:?}", began.elapsed());
        assert_eq!(runs(&directory), "2");
        assert!(ran.worked && ran.whole);
        assert_eq!(
            ran.printed,
            "iommu: DMA domain TLB invalidation policy: strict mode\n"
        );
        assert!(!ran.said.contains("ignoring file"), "{}", ran.said);
    }

    /// Failure: a read that left a file out where none of the journal's
    /// directories can be watched is not read again after a pause, but
    /// fails at once, naming each directory and why.
    #[test]
    fn a_read_that_left_a_file_out_with_no_directory_to_watch_fails_at_once_saying_so() {
        let (directory, journalctl) = counting(
            "journalctl",
            "echo 'Journal file x is truncated, ignoring file.' >&2",
        );
        let pause = Timeout::Answer.duration();
        let began = Instant::now();
        let why = read_whole(
            &[&journalctl, "-D", "/nonexistent-atomos/journal"],
            Timeout::Start.duration(),
            pause,
        )
        .expect_err("nowhere to watch");
        assert!(began.elapsed() < pause, "{:?}", began.elapsed());
        assert_eq!(runs(&directory), "1");
        assert!(
            why.starts_with(&format!(
                "{journalctl} -D /nonexistent-atomos/journal left a journal file out, and none \
                 of the journal's directories could be watched: /nonexistent-atomos/journal: "
            )),
            "{why}"
        );
        assert!(
            why.ends_with(
                ", so it was not read again: Journal file x is truncated, ignoring file."
            ),
            "{why}"
        );
        assert_eq!(
            super::Rotations::of(&[]).err().as_deref(),
            Some("no directory of the journal was known to watch")
        );
        // One of them not there is one journalctl reads nothing from.
        let (journal, _option) = kept();
        assert!(
            super::Rotations::of(&[
                "/nonexistent-atomos/journal".into(),
                journal.path().to_path_buf()
            ])
            .is_ok()
        );
    }

    /// Equivalence partitions of where journalctl(1) reads: a directory
    /// named in each of its option's forms, the last one taken and none
    /// after `--`; otherwise the machine's, volatile and persistent, by
    /// its ID -- and none where that is not known.
    #[test]
    fn the_directories_watched_are_those_journalctl_reads() {
        use std::path::PathBuf;

        let id = "0123456789abcdef0123456789abcdef";
        let machine = vec![
            PathBuf::from("/run/log/journal").join(id),
            PathBuf::from("/var/log/journal").join(id),
        ];
        let a = vec![PathBuf::from("/a"), PathBuf::from("/a").join(id)];
        for (argv, read) in [
            (&["journalctl", "--directory=/a"][..], a.clone()),
            (&["journalctl", "--directory", "/a", "--boot"], a),
            (
                &["journalctl", "-D", "/a", "-D/b"],
                vec!["/b".into(), PathBuf::from("/b").join(id)],
            ),
            (&["journalctl", "--boot"], machine.clone()),
            (&["journalctl", "--", "--directory=/a"], machine),
        ] {
            assert_eq!(super::kept_in(argv, Some(id)), read, "{argv:?}");
        }
        assert_eq!(
            super::kept_in(&["journalctl", "-D", "/a"], None),
            [PathBuf::from("/a")]
        );
        assert_eq!(
            super::kept_in(&["journalctl", "--boot"], None),
            Vec::<PathBuf>::new()
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! `writes-declared <declared>...` (docs/boot/testd.md, STD-STRUCT-27): what
//! this start wrote beside the image lies where the state model says a start
//! writes -- below `/var`, at or below a path the claim declares, or among a
//! test image's own parts.
//!
//! What a start wrote is what the root's writable layer holds: `atomos-init`
//! stacks a file system in memory over the image and shows it, read-only, at
//! [`WRITABLE_LAYER`], its `upper` directory holding each file written,
//! linked or made, each directory changed, and each removal as overlayfs
//! marks one (a character device of numbers 0, 0). Every such entry counts,
//! and a directory only where it holds nothing: one that holds something is
//! there for what it holds.
//!
//! Judged of the layer as it was when the daemon started in this boot --
//! the start over, the machine's targets reached -- recorded then at
//! [`RECORD`], one path a line ([`record_the_start`]), before it asked
//! anything: what the test does afterwards -- a login a claim opens, a
//! breaker that copied a file of the image up and put its content back --
//! is the test's, not the start's. The record's lines are written and read
//! by their one owner, [`atomos_testd::start_written`]. The layer is read
//! then and never again:
//! a boot whose record was not made fails the claim, with why where the
//! daemon that tried says it, rather than judge a later layer as the
//! start's. The test's own parts, laid over the root before systemd starts,
//! are said by the image at [`TEST_PARTS`].

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use atomos_image_names::{TEST_PARTS, WRITABLE_LAYER};
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_testd::start_written::{self, Entry};

use crate::answer::Answer;

/// The kind it answers.
pub(crate) const KIND: &str = "writes-declared";

/// Where the daemon records what the layer held as it started in this
/// boot: on `/run`, which the layer does not hold, and gone with the boot.
pub(crate) const RECORD: &str = "/run/atomos-start-written";

/// Where a start writes whatever it writes: the state model's
/// (`atomos_config::state::WRITTEN`, which the tests hold it to; the
/// daemon in the image carries no configuration's model).
const WRITTEN: &str = "/var";

/// How this daemon's record of the start was made, where it tried: why
/// not, where it could not, is what a claim asked of it says.
static RECORDED: OnceLock<Result<(), String>> = OnceLock::new();

/// What the start wrote, recorded as the daemon starts, before it asks
/// anything ([`RECORD`]); where it cannot be, why, for the claim to say.
pub(crate) fn record_the_start() {
    let layer = Path::new(WRITABLE_LAYER).join("upper");
    let _ = RECORDED.set(record(Path::new(RECORD), &layer, &into_the_start(&layer)));
}

/// Why this daemon could not record the start, where it tried and could
/// not ([`RECORDED`]).
fn unrecorded() -> Option<&'static str> {
    RECORDED.get()?.as_ref().err().map(String::as_str)
}

/// `writes-declared` asked with `fields`, the paths declared beside `/var`.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    (kind == KIND).then(|| {
        answered(
            Path::new(RECORD),
            Path::new(TEST_PARTS),
            fields,
            unrecorded(),
        )
    })
}

/// The answer of the start's record at `record`, the test's parts said at
/// `parts`, to `declared`: a record not there fails, with `unrecorded`,
/// why it was not made, where that is known -- the layer is never read in
/// its place, as it is now.
fn answered(record: &Path, parts: &Path, declared: &[&str], unrecorded: Option<&str>) -> Answer {
    let parts = std::fs::read_to_string(parts).unwrap_or_default();
    match std::fs::read_to_string(record) {
        Ok(written) => judged(&written, declared, &parts),
        Err(error) => Answer::Failed(format!(
            "{} could not be read, so what the start wrote is not known: {}{}",
            record.display(),
            atomos_error::said(&error),
            unrecorded.map_or_else(String::new, |why| format!("; as the daemon started, {why}"))
        )),
    }
}

/// The layer whose `upper` directory is `layer`, read and written to
/// `record` as [`start_written::written`] writes it -- a path a line,
/// escaped as the test world's fields are, so that each is one line and no
/// two paths are written alike, and after a tab, where `when` knows it, how
/// far into the start it came into the layer ([`into_the_start`]).
fn record(record: &Path, layer: &Path, when: &dyn Fn(&str) -> Option<u64>) -> Result<(), String> {
    let entries: Vec<Entry> = held(layer)?
        .into_iter()
        .map(|path| Entry {
            seconds: when(&path),
            path,
        })
        .collect();
    std::fs::write(record, start_written::written(&entries)).map_err(|error| {
        format!(
            "{} could not be written: {}",
            record.display(),
            atomos_error::said(&error)
        )
    })
}

/// Every path the layer under `upper` holds as written: every entry but a
/// directory, and a directory that holds nothing -- each as the root's path,
/// in order.
fn held(upper: &Path) -> Result<Vec<String>, String> {
    let unreadable = |path: &Path, error: std::io::Error| {
        format!(
            "{} could not be read: {}",
            path.display(),
            atomos_error::said(&error)
        )
    };
    let mut found = Vec::new();
    let mut left: Vec<PathBuf> = vec![upper.to_path_buf()];
    while let Some(directory) = left.pop() {
        let mut empty = true;
        for entry in std::fs::read_dir(&directory).map_err(|error| unreadable(&directory, error))? {
            let entry = entry.map_err(|error| unreadable(&directory, error))?;
            empty = false;
            let path = entry.path();
            // An entry whose kind cannot be read is no directory: said as
            // written, for the claim to judge.
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                left.push(path);
            } else {
                found.push(path);
            }
        }
        if empty && directory != upper {
            found.push(directory);
        }
    }
    let mut paths: Vec<String> = found
        .iter()
        .filter_map(|path| path.strip_prefix(upper).ok())
        .map(|path| format!("/{}", path.display()))
        .collect();
    paths.sort();
    Ok(paths)
}

/// When the root's path `path` came into the layer under `upper`, in
/// seconds into this start -- what finds what wrote it, beside the start's
/// journal: its entry's change time, which the layer's own inode took as it
/// was made -- a file the start made, or one of the image's it copied up
/// to open it for writing, whose modification time stays the image's --
/// less the start's time, the wall clock less the time since the boot
/// (`CLOCK_BOOTTIME`), both by the clock now. A help to find the writer in
/// the journal, which nothing judges by: the daemon starts after the time
/// service's wait, and where the clock was stepped between an entry's
/// making and its reading, the figure is off by the step. None where
/// either clock cannot be read, or the entry is older than the start.
fn into_the_start(upper: &Path) -> impl Fn(&str) -> Option<u64> + '_ {
    use std::os::unix::fs::MetadataExt as _;
    let booted = clock_gettime(ClockId::Realtime)
        .ok()
        .zip(clock_gettime(ClockId::Boottime).ok())
        .and_then(|(now, since)| now.tv_sec.checked_sub(since.tv_sec));
    move |path| {
        let made = std::fs::symlink_metadata(upper.join(path.trim_start_matches('/')))
            .ok()?
            .ctime();
        u64::try_from(made.checked_sub(booted?)?).ok()
    }
}

/// Whether every path of the record `written` ([`start_written::read`]) --
/// with how far into the start it came into the layer, where that is
/// known -- lies below [`WRITTEN`], at or below one of `declared`, or is
/// one of the test's `parts`, one a line -- each a file, a link or the
/// empty directory the test laid, never a directory whose contents it
/// excuses; said with every path that does not, as recorded, where any
/// does not, and when. A record that does not read fails, with why: what
/// the start wrote is not known.
fn judged(written: &str, declared: &[&str], parts: &str) -> Answer {
    let at_or_below = |path: &str, place: &str| {
        path == place
            || path
                .strip_prefix(place)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    let entries = match start_written::read(written) {
        Ok(entries) => entries,
        Err(refused) => {
            return Answer::Failed(format!(
                "the start's record does not read, so what the start wrote is not known: {}",
                atomos_error::said(&refused)
            ));
        }
    };
    let undeclared: Vec<&Entry> = entries
        .iter()
        .filter(|entry| {
            let path = entry.path.as_str();
            !at_or_below(path, WRITTEN)
                && !declared.iter().any(|place| at_or_below(path, place))
                && !parts.lines().any(|part| path == part)
        })
        .collect();
    if undeclared.is_empty() {
        Answer::Ok(crate::answer::content(written))
    } else {
        let said: Vec<String> = undeclared
            .iter()
            .map(|entry| {
                let path = atomos_tsv::escape(&entry.path);
                entry.seconds.map_or_else(
                    || path.to_string(),
                    |seconds| format!("{path} (made in the layer {seconds} s into the start)"),
                )
            })
            .collect();
        Answer::Failed(format!(
            "the start wrote {} beside /var and its declared paths: {}",
            undeclared.len(),
            said.join(" ")
        ))
    }
}

#[cfg(test)]
mod tests {
    //! What a start wrote, read from a layer of the test's own and judged.

    use std::os::unix::fs::symlink;
    use std::path::Path;

    use super::{
        Answer, KIND, RECORD, about, answered, held, into_the_start, judged, record, unrecorded,
    };

    /// Requirement: STD-STRUCT-27 -- what a start wrote is every entry of
    /// the writable layer but a directory that holds something. Technique:
    /// equivalence partitioning over the kinds of entry -- a file, a link,
    /// an empty directory, a directory holding something, a nested file --
    /// and the layer's own directory, which is no path. Oracle: overlayfs's
    /// upper layer (Documentation/filesystems/overlayfs.rst): what was
    /// written is there, a directory above it copied up for it alone.
    #[test]
    fn every_entry_of_the_layer_but_a_directory_holding_one_is_written() {
        let layer = tempfile::tempdir().expect("a layer");
        let upper = layer.path();
        std::fs::create_dir_all(upper.join("etc/ssh")).expect("made");
        std::fs::write(upper.join("etc/machine-id"), "id\n").expect("written");
        std::fs::write(upper.join("etc/ssh/key"), "key\n").expect("written");
        symlink("/run/resolv", upper.join("etc/resolv.conf")).expect("linked");
        std::fs::create_dir_all(upper.join("efi")).expect("made");
        std::fs::create_dir_all(upper.join("var/lib/kea")).expect("made");
        assert_eq!(
            held(upper).expect("read"),
            [
                "/efi",
                "/etc/machine-id",
                "/etc/resolv.conf",
                "/etc/ssh/key",
                "/var/lib/kea"
            ]
        );
        let empty = tempfile::tempdir().expect("a layer");
        assert_eq!(
            super::held(empty.path()).expect("read"),
            Vec::<String>::new()
        );
        let gone = empty.path().join("gone");
        let why = super::held(&gone).expect_err("no layer");
        assert!(why.contains("could not be read"), "{why}");
    }

    /// Requirement: STD-STRUCT-27 -- a start writes below `/var`, at or
    /// below a declared path, and a test image's own parts beside, and
    /// nowhere else. Technique: equivalence partitioning and boundary
    /// values -- `/var` itself and below it, a path that only begins with
    /// `/var` (`/variable`), a declared file and below a declared
    /// directory, a name that only begins with a declared one, a test's
    /// part and a path below one, which the part does not excuse -- and
    /// every undeclared path said. Oracle: the state model's
    /// [`atomos_config::state::WRITTEN`] and `BESIDE_VAR`.
    #[test]
    fn a_start_writes_below_var_its_declared_paths_and_the_test_s_parts_alone() {
        assert_eq!(super::WRITTEN, atomos_config::state::WRITTEN);
        let declared = ["/etc/machine-id", "/efi"];
        let parts = "/usr/lib/atomos/expectations\n/etc/systemd/system/atomos-testd.service\n";
        assert!(matches!(
            judged(
                "/var\n/var/lib/kea/leases\n/etc/machine-id\n/efi/EFI/x\n\
                 /usr/lib/atomos/expectations\n/etc/systemd/system/atomos-testd.service\n",
                &declared,
                parts
            ),
            Answer::Ok(_)
        ));
        assert_eq!(
            judged(
                // When known for one path alone: the others said without it.
                "/variable\n/etc/machine-id.old\n/etc/ld.so.cache\t32\n/var/x\t4\n\
                 /usr/lib/atomos/expectations/x\n",
                &declared,
                parts
            ),
            Answer::Failed(
                "the start wrote 4 beside /var and its declared paths: /variable \
                 /etc/machine-id.old /etc/ld.so.cache (made in the layer 32 s into the start) \
                 /usr/lib/atomos/expectations/x"
                    .to_owned()
            )
        );
        assert_eq!(judged("", &[], ""), Answer::Ok(crate::answer::content("")));
        // Paths as the record escapes them: a tab, never cut there nor
        // taken for its seconds, and a backslash, each judged as the path
        // it is, and said as recorded.
        assert_eq!(
            judged(
                "/etc/machine-id\\tx\n/etc/a\\\\tb\t7\n/efi/a\\\\x\n",
                &declared,
                ""
            ),
            Answer::Failed(
                "the start wrote 2 beside /var and its declared paths: /etc/machine-id\\tx \
                 /etc/a\\\\tb (made in the layer 7 s into the start)"
                    .to_owned()
            )
        );
        assert!(matches!(
            judged("/etc/back\\\\slash\n", &["/etc/back\\slash"], ""),
            Answer::Ok(_)
        ));
        // A record cut short, or not as its writer writes it -- seconds
        // that are no number, a path whose escape is none of the one
        // escape's four -- fails with why: never judged as fewer paths, nor
        // read as some other path that might be declared.
        for (record, why) in [
            ("/var/x\n/etc/mach", "line 2 is not ended by a line feed"),
            (
                "/var/x\t\n",
                "line 1 says how far into the start in no number the record writes",
            ),
            ("/var/a\\qb\n", "line 1 is no path as the record writes one"),
        ] {
            assert_eq!(
                judged(record, &["/var/a"], ""),
                Answer::Failed(format!(
                    "the start's record does not read, so what the start wrote is not known: {why}"
                )),
                "{record:?}"
            );
        }
    }

    /// Requirement: STD-STRUCT-27 -- the record holds each path the layer
    /// holds as one line, and no two paths alike: a tab, a line break and a
    /// backslash in a name each escaped as the test world's fields are.
    /// Technique: equivalence partitioning of the name -- a tab, a line
    /// break, a backslash before `t`, and a plain name beside them. Oracle:
    /// `atomos_tsv::escape`, and the record read back unescaped.
    #[test]
    fn the_record_writes_every_name_on_one_line_and_no_two_alike() {
        let place = tempfile::tempdir().expect("a place");
        let upper = place.path().join("upper");
        std::fs::create_dir_all(upper.join("etc")).expect("made");
        for name in ["machine-id\tx", "machine-id\\tx", "hostid\n1", "plain"] {
            std::fs::write(upper.join("etc").join(name), "").expect("written");
        }
        let at = place.path().join("record");
        record(&at, &upper, &|_| None).expect("recorded");
        let written = std::fs::read_to_string(&at).expect("written");
        assert_eq!(
            written,
            "/etc/hostid\\n1\n/etc/machine-id\\tx\n/etc/machine-id\\\\tx\n/etc/plain\n"
        );
        let read: Vec<String> = written
            .lines()
            .map(|line| atomos_tsv::unescape(line).map(std::borrow::Cow::into_owned))
            .collect::<Result<_, _>>()
            .expect("the one escape");
        assert_eq!(
            read,
            [
                "/etc/hostid\n1",
                "/etc/machine-id\tx",
                "/etc/machine-id\\tx",
                "/etc/plain"
            ]
        );
    }

    /// Requirement: a failed answer says how far into the start each path
    /// came into the layer, to find its writer by. Technique: equivalence
    /// partitioning -- a file written now, a path the layer does not hold.
    /// Oracle: `/proc/uptime`, the system's time since the start, which a
    /// file written now was written that far into it.
    #[test]
    fn a_path_is_said_with_how_far_into_the_start_it_was_written() {
        let layer = tempfile::tempdir().expect("a layer");
        std::fs::create_dir_all(layer.path().join("etc")).expect("made");
        std::fs::write(layer.path().join("etc/.pwd.lock"), "").expect("written");
        let when = into_the_start(layer.path());
        let uptime: u64 = std::fs::read_to_string("/proc/uptime")
            .expect("uptime")
            .split('.')
            .next()
            .and_then(|seconds| seconds.parse().ok())
            .expect("whole seconds");
        let seconds = when("/etc/.pwd.lock").expect("known");
        // Whole seconds of two clocks, each cut: within two of the time
        // since the start.
        assert!(
            seconds.abs_diff(uptime) <= 2,
            "{seconds} s against {uptime} s"
        );
        assert_eq!(when("/etc/gone"), None);
    }

    /// Requirement: STD-STRUCT-27 -- the start is recorded once, as the
    /// daemon starts, and every asking reads that record, never the layer
    /// as it is later: what a test does after is not the start's; a record
    /// not made fails the claim, with why where that is known. Technique:
    /// state transition -- recorded (each path, when known for it), the
    /// layer written after (the record stands), a record that cannot be
    /// written, a layer that is not there, and no record asked with and
    /// without why. Oracle: the definition of the claim (docs/boot/testd.md).
    #[test]
    fn the_start_is_recorded_once_and_a_record_not_made_fails_with_why() {
        let place = tempfile::tempdir().expect("a place");
        let upper = place.path().join("upper");
        std::fs::create_dir_all(upper.join("etc")).expect("made");
        std::fs::write(upper.join("etc/machine-id"), "id\n").expect("written");
        std::fs::write(upper.join("etc/hostid"), "id\n").expect("written");
        let at = place.path().join("record");
        // When known for one path alone: the other recorded without it.
        let when = |path: &str| (path == "/etc/hostid").then_some(3);
        record(&at, &upper, &when).expect("recorded");
        let first = "/etc/hostid\t3\n/etc/machine-id\n";
        assert_eq!(std::fs::read_to_string(&at).expect("written"), first);
        // A test's write afterwards is not judged: the record stands.
        std::fs::write(upper.join("etc/copied"), "x\n").expect("written");
        let parts = place.path().join("parts");
        assert_eq!(
            answered(&at, &parts, &["/etc/machine-id", "/etc/hostid"], None),
            Answer::Ok(crate::answer::content(first))
        );
        let nowhere = place.path().join("no-directory/record");
        let why = record(&nowhere, &upper, &when).expect_err("not written");
        assert!(why.contains("could not be written"), "{why}");
        let why = record(
            &place.path().join("other"),
            &place.path().join("gone"),
            &when,
        )
        .expect_err("no layer");
        assert!(why.contains("could not be read"), "{why}");
        // No record: failed, never the layer read in its place.
        let missing = place.path().join("missing");
        let Answer::Failed(said) = answered(&missing, &parts, &[], None) else {
            panic!("no record");
        };
        assert!(
            said.starts_with(&format!(
                "{} could not be read, so what the start wrote is not known: ",
                missing.display()
            )),
            "{said}"
        );
        let Answer::Failed(said) = answered(&missing, &parts, &[], Some("/run is full")) else {
            panic!("no record");
        };
        assert!(
            said.ends_with("; as the daemon started, /run is full"),
            "{said}"
        );
    }

    /// Requirement: the daemon answers its kind and no other, of the
    /// machine's layer, and of a layer the test lays: judged against what
    /// the claim declares and the test's parts, recorded once. Technique:
    /// equivalence partitioning of the kind, and of the layer -- one beside
    /// its declared paths, one holding a test's part, one not there.
    /// Oracle: docs/boot/testd.md.
    #[test]
    fn it_answers_its_own_kind_alone_of_the_layer_given() {
        assert!(about("no-log-files", &[]).is_none());
        assert_eq!(KIND, "writes-declared");
        // The machine's: the record and the parts at their places, and
        // why this daemon did not record the start, whatever this host
        // holds there.
        assert_eq!(
            about(KIND, &["/etc/hostname"]),
            Some(answered(
                Path::new(RECORD),
                Path::new(atomos_image_names::TEST_PARTS),
                &["/etc/hostname"],
                unrecorded()
            ))
        );
        let place = tempfile::tempdir().expect("a place");
        let upper = place.path().join("upper");
        std::fs::create_dir_all(upper.join("etc")).expect("made");
        std::fs::write(upper.join("etc/hostname"), "x\n").expect("written");
        std::fs::write(upper.join("etc/part"), "x\n").expect("written");
        let parts = place.path().join("parts");
        std::fs::write(&parts, "/etc/part\n").expect("written");
        let at = place.path().join("record");
        record(&at, &upper, &|_| None).expect("recorded");
        // Held, the record's content said, as every file answered by.
        let recorded = std::fs::read_to_string(&at).expect("the record");
        assert_eq!(
            answered(&at, &parts, &["/etc/hostname"], None),
            Answer::Ok(crate::answer::content(recorded))
        );
        let said = "the start wrote 1 beside /var and its declared paths: /etc/hostname";
        match answered(&at, &parts, &[], None) {
            Answer::Failed(why) => assert!(why.starts_with(said), "{why}"),
            other => panic!("{other:?}"),
        }
    }
}

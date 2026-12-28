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
//! A directory of the image's that a start wrote below is copied up into the
//! layer for that write, and stays there once what was written below it is
//! taken away again -- the SSH host key's directory, its key kept by the
//! keyring and its public half removed. Such a directory, empty, is no write
//! of the start's where a declared path lies below it: overlayfs marks every
//! directory it copied up from the image ([`ORIGIN`]), and one the start
//! made where the image has none it does not, so that a directory made is
//! still a finding. Its owner, mode and extended attributes are not judged
//! against the image's, as no directory's are: the layer shows what was
//! written, not what it was before (roadmap M15.143).
//!
//! Judged of the layer as it was when the daemon started in this boot --
//! the start over, the machine's targets reached -- recorded then at
//! [`RECORD`], one path a line ([`record_the_start`]), before it asked
//! anything: what the test does afterwards -- a login a claim opens, a
//! breaker that copied a file of the image up and put its content back --
//! is the test's, not the start's. The layer is read then and never again:
//! a boot whose record was not made fails the claim, with why where the
//! daemon that tried says it, rather than judge a later layer as the
//! start's. The test's own parts, laid over the root before systemd starts,
//! are said by the image at [`TEST_PARTS`].

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use atomos_image_names::{TEST_PARTS, WRITABLE_LAYER};
use atomos_syscall::time::{ClockId, clock_gettime};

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

/// The extended attribute overlayfs gives every directory it copies up
/// from the lower layer, whether the lower file system can name the
/// directory by a file handle or not (its value then empty), and never one
/// it makes new in the upper layer (Linux 6.12, `fs/overlayfs/copy_up.c`,
/// `ovl_do_copy_up` and `ovl_set_origin_fh`; `dir.c`, `ovl_create_upper`):
/// what tells a directory of the image's from one a start made.
const ORIGIN: &str = "trusted.overlay.origin";

/// What the record says of an entry of the layer beside its path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    /// Anything but an empty directory of the image's: written by the start.
    Written,
    /// An empty directory overlayfs copied up from the image ([`ORIGIN`]).
    Copied,
    /// An empty directory whose mark could not be read: why.
    Unread(String),
}

impl Kind {
    /// The record's third field, escaped as the paths are: empty for
    /// [`Kind::Written`].
    fn field(&self) -> String {
        match self {
            Self::Written => String::new(),
            Self::Copied => "copied".to_owned(),
            Self::Unread(why) => format!("unread: {}", atomos_tsv::escape(why)),
        }
    }

    /// The kind its record's third field `field` says.
    fn read(field: &str) -> Self {
        match field {
            "" => Self::Written,
            "copied" => Self::Copied,
            other => {
                let why = other.strip_prefix("unread: ").unwrap_or(other);
                Self::Unread(atomos_tsv::unescape(why).map_or_else(
                    |unknown| {
                        format!(
                            "a reason {why:?} the record holds, which {}",
                            atomos_error::said(&unknown)
                        )
                    },
                    Cow::into_owned,
                ))
            }
        }
    }
}

/// Whether the empty directory `path` is one overlayfs copied up from the
/// image: its [`ORIGIN`] there, whatever its value ([`kind_of`]).
fn copied_up(path: &Path) -> Kind {
    kind_of(atomos_syscall::fs::lgetxattr(path, ORIGIN).map(drop))
}

/// The kind of an empty directory whose [`ORIGIN`] was read as `read`:
/// copied up where it is there, whatever its value; made where it is not
/// (`ENODATA`); unread, with why, where the read failed otherwise.
fn kind_of(read: Result<(), atomos_syscall_process::Errno>) -> Kind {
    match read {
        Ok(()) => Kind::Copied,
        Err(atomos_syscall_process::Errno::NODATA) => Kind::Written,
        Err(error) => Kind::Unread(format!(
            "its {ORIGIN} could not be read: {}",
            atomos_error::said(&std::io::Error::from(error))
        )),
    }
}

/// How this daemon's record of the start was made, where it tried: why
/// not, where it could not, is what a claim asked of it says.
static RECORDED: OnceLock<Result<(), String>> = OnceLock::new();

/// What the start wrote, recorded as the daemon starts, before it asks
/// anything ([`RECORD`]); where it cannot be, why, for the claim to say.
pub(crate) fn record_the_start() {
    let layer = Path::new(WRITABLE_LAYER).join("upper");
    let _ = RECORDED.set(record(
        Path::new(RECORD),
        &layer,
        &into_the_start(&layer),
        &copied_up,
    ));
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
/// `record` -- a path a line, escaped as the test world's fields are
/// ([`atomos_tsv::escape`]: a backslash, a tab, a line feed and a
/// carriage return), so that each is one line and no two paths are
/// written alike; after a tab, where `when` knows it, how far into the
/// start it came into the layer ([`into_the_start`]); and after another,
/// for an empty directory, whether it is the image's as `copied` says
/// ([`copied_up`], [`Kind`]).
fn record(
    record: &Path,
    layer: &Path,
    when: &dyn Fn(&str) -> Option<u64>,
    copied: &dyn Fn(&Path) -> Kind,
) -> Result<(), String> {
    use std::fmt::Write as _;
    let mut written = String::new();
    for (path, kind) in held(layer, copied)? {
        let line = atomos_tsv::escape(&path);
        let seconds = when(&path).map_or_else(String::new, |seconds| seconds.to_string());
        let _ = match kind {
            Kind::Written if seconds.is_empty() => writeln!(written, "{line}"),
            Kind::Written => writeln!(written, "{line}\t{seconds}"),
            kind => writeln!(written, "{line}\t{seconds}\t{}", kind.field()),
        };
    }
    std::fs::write(record, &written).map_err(|error| {
        format!(
            "{} could not be written: {}",
            record.display(),
            atomos_error::said(&error)
        )
    })
}

/// Every path the layer under `upper` holds as written: every entry but a
/// directory, and a directory that holds nothing, with what `copied` says
/// of it -- each as the root's path, in order.
fn held(upper: &Path, copied: &dyn Fn(&Path) -> Kind) -> Result<Vec<(String, Kind)>, String> {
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
                found.push((path, Kind::Written));
            }
        }
        if empty && directory != upper {
            let kind = copied(&directory);
            found.push((directory, kind));
        }
    }
    let mut paths: Vec<(String, Kind)> = found
        .into_iter()
        .filter_map(|(path, kind)| {
            let path = path.strip_prefix(upper).ok()?;
            Some((format!("/{}", path.display()), kind))
        })
        .collect();
    paths.sort_by(|one, other| one.0.cmp(&other.0));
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

/// Whether every path of `written`, one a line -- after a tab how far into
/// the start it came into the layer, where that is known, and after another
/// what kind of entry it is ([`Kind`]) -- lies below [`WRITTEN`], at or
/// below one of `declared`, is one of the test's `parts`, one a line --
/// each a file, a link or the empty directory the test laid, never a
/// directory whose contents it excuses -- or is an empty directory of the
/// image's with one of `declared` below it, left by a write there that was
/// taken away; said with every path that does not where any does not, and
/// when.
fn judged(written: &str, declared: &[&str], parts: &str) -> Answer {
    let at_or_below = |path: &str, place: &str| {
        path == place
            || path
                .strip_prefix(place)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    let above = |path: &str, place: &str| {
        place
            .strip_prefix(path)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    let undeclared: Vec<(&str, Option<&str>, Kind)> = written
        .lines()
        .map(|line| {
            let mut fields = line.split('\t');
            let path = fields.next().unwrap_or_default();
            let seconds = fields.next().filter(|seconds| {
                !seconds.is_empty() && seconds.bytes().all(|b| b.is_ascii_digit())
            });
            (path, seconds, Kind::read(fields.next().unwrap_or_default()))
        })
        .filter(|(escaped, _, kind)| {
            // A path whose escape does not read is none foreseen: said.
            let Ok(path) = atomos_tsv::unescape(escaped) else {
                return true;
            };
            let foreseen = at_or_below(&path, WRITTEN)
                || declared.iter().any(|place| at_or_below(&path, place))
                || parts.lines().any(|part| path == part);
            let copied_for_declared =
                *kind == Kind::Copied && declared.iter().any(|place| above(&path, place));
            !foreseen && !copied_for_declared
        })
        .collect();
    if undeclared.is_empty() {
        Answer::Ok(crate::answer::content(written))
    } else {
        let said: Vec<String> = undeclared
            .iter()
            .map(|(path, seconds, kind)| {
                let mut about = Vec::new();
                if let Some(seconds) = seconds {
                    about.push(format!("made in the layer {seconds} s into the start"));
                }
                if let Kind::Unread(why) = kind {
                    about.push(why.clone());
                }
                if about.is_empty() {
                    (*path).to_owned()
                } else {
                    format!("{path} ({})", about.join("; "))
                }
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
        Answer, KIND, Kind, RECORD, about, answered, copied_up, held, into_the_start, judged,
        kind_of, record, unrecorded,
    };

    /// What a layer of the test's own says of each empty directory: none
    /// copied up, as no overlayfs made it.
    fn made(_: &Path) -> Kind {
        Kind::Written
    }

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
        // What is said of an empty directory, and of it alone.
        let marked = |path: &Path| {
            if path.ends_with("efi") {
                Kind::Copied
            } else {
                Kind::Written
            }
        };
        assert_eq!(
            held(upper, &marked).expect("read"),
            [
                ("/efi".to_owned(), Kind::Copied),
                ("/etc/machine-id".to_owned(), Kind::Written),
                ("/etc/resolv.conf".to_owned(), Kind::Written),
                ("/etc/ssh/key".to_owned(), Kind::Written),
                ("/var/lib/kea".to_owned(), Kind::Written),
            ]
        );
        let empty = tempfile::tempdir().expect("a layer");
        assert_eq!(
            super::held(empty.path(), &made).expect("read"),
            Vec::<(String, Kind)>::new()
        );
        let gone = empty.path().join("gone");
        let why = super::held(&gone, &made).expect_err("no layer");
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
        // A path, or a reason, whose escape is none of the one escape's
        // four: no path foreseen, said as recorded, the reason's fault with
        // it -- never read as some other path that might be declared.
        let unknown = atomos_error::said(&atomos_tsv::unescape("\\q").expect_err("no such escape"));
        assert_eq!(
            judged("/var/a\\qb\n/etc/x\t\tunread: \\q\n", &declared, ""),
            Answer::Failed(format!(
                "the start wrote 2 beside /var and its declared paths: /var/a\\qb \
                 /etc/x (a reason \"\\\\q\" the record holds, which {unknown})"
            ))
        );
    }

    /// Requirement: STD-STRUCT-27 -- a directory of the image's that a
    /// start wrote below, copied up for that write and left empty once it
    /// was taken away, is no write of the start's where a declared path
    /// lies below it; any other name below it is judged as its own, and a
    /// directory the start made, or one whose mark could not be read, is
    /// said. Technique: equivalence partitioning of the empty directory --
    /// the image's above declared paths (the SSH host key's, its key kept
    /// and its public half removed), the same beside a name no one declared
    /// and beside an image's file removed (overlayfs's mark of a removal,
    /// recorded as a written entry), one the start made there, one of the
    /// image's with nothing declared below it, a name that only begins as a
    /// declared path's directory does, one whose mark was unread -- and the
    /// record written and read back. Oracle: overlayfs's upper layer
    /// (Documentation/filesystems/overlayfs.rst; Linux 6.12's
    /// `ovl_do_copy_up`, `ovl_create_upper`): a copied-up directory carries
    /// its origin, a made one none.
    #[test]
    fn an_image_s_directory_left_empty_above_a_declared_path_is_no_write() {
        let declared = [
            "/etc/ssh/ssh_host_ed25519_key",
            "/etc/ssh/ssh_host_ed25519_key.pub",
        ];
        assert_eq!(
            judged("/etc/ssh\t28\tcopied\n", &declared, ""),
            Answer::Ok(crate::answer::content("/etc/ssh\t28\tcopied\n"))
        );
        assert_eq!(
            judged("/etc/ssh\t\tcopied\n", &declared, ""),
            Answer::Ok(crate::answer::content("/etc/ssh\t\tcopied\n"))
        );
        assert_eq!(
            judged("/etc/ssh/moduli.new\t30\n", &declared, ""),
            Answer::Failed(
                "the start wrote 1 beside /var and its declared paths: /etc/ssh/moduli.new \
                 (made in the layer 30 s into the start)"
                    .to_owned()
            )
        );
        assert_eq!(
            judged("/etc/ssh/sshd_config\t31\n", &declared, ""),
            Answer::Failed(
                "the start wrote 1 beside /var and its declared paths: /etc/ssh/sshd_config \
                 (made in the layer 31 s into the start)"
                    .to_owned()
            )
        );
        assert_eq!(
            judged("/etc/ssh\t28\n", &declared, ""),
            Answer::Failed(
                "the start wrote 1 beside /var and its declared paths: /etc/ssh (made in the \
                 layer 28 s into the start)"
                    .to_owned()
            )
        );
        assert_eq!(
            judged("/etc/empty\t\tcopied\n/etc/ss\t\tcopied\n", &declared, ""),
            Answer::Failed(
                "the start wrote 2 beside /var and its declared paths: /etc/empty /etc/ss"
                    .to_owned()
            )
        );
        assert_eq!(
            judged(
                "/etc/ssh\t28\tunread: its trusted.overlay.origin could not be read: denied\n",
                &declared,
                ""
            ),
            Answer::Failed(
                "the start wrote 1 beside /var and its declared paths: /etc/ssh (made in the \
                 layer 28 s into the start; its trusted.overlay.origin could not be read: \
                 denied)"
                    .to_owned()
            )
        );

        // Recorded as the layer holds it, and judged as read back.
        let place = tempfile::tempdir().expect("a place");
        let upper = place.path().join("upper");
        std::fs::create_dir_all(upper.join("etc/ssh")).expect("made");
        std::fs::create_dir_all(upper.join("etc/made")).expect("made");
        let marked = |path: &Path| {
            if path.ends_with("ssh") {
                Kind::Copied
            } else {
                Kind::Unread("a reason\twith a tab".to_owned())
            }
        };
        let at = place.path().join("record");
        record(&at, &upper, &|_| None, &marked).expect("recorded");
        assert_eq!(
            std::fs::read_to_string(&at).expect("written"),
            "/etc/made\t\tunread: a reason\\twith a tab\n/etc/ssh\t\tcopied\n"
        );
        let parts = place.path().join("parts");
        assert_eq!(
            answered(&at, &parts, &declared, None),
            Answer::Failed(
                "the start wrote 1 beside /var and its declared paths: /etc/made (a reason\twith \
                 a tab)"
                    .to_owned()
            )
        );
    }

    /// Requirement: STD-STRUCT-27 -- a directory is the image's only where
    /// overlayfs marked it so. Technique: equivalence partitioning -- a
    /// directory no overlayfs copied up, which has no mark, and the
    /// kernel's answers to the read: the mark there, there empty, not
    /// there, refused. Oracle:
    /// getxattr(2): a name a file does not have is `ENODATA`, and a
    /// `trusted.` name one cannot read is said so too.
    #[test]
    fn a_directory_no_overlay_copied_up_is_not_the_image_s() {
        let place = tempfile::tempdir().expect("a place");
        assert_eq!(copied_up(place.path()), Kind::Written);
        // Its record says nothing of it, and reads back as written.
        assert_eq!(Kind::Written.field(), "");
        assert_eq!(Kind::read(&Kind::Written.field()), Kind::Written);
        let Kind::Unread(why) = copied_up(&place.path().join("gone")) else {
            panic!("a directory that is not there is read");
        };
        assert!(
            why.starts_with("its trusted.overlay.origin could not be read: "),
            "{why}"
        );
        // As the kernel answers in a layer: there, empty where the image's
        // file system names no file handle; not there; refused.
        assert_eq!(kind_of(Ok(())), Kind::Copied);
        assert_eq!(
            kind_of(Err(atomos_syscall_process::Errno::NODATA)),
            Kind::Written
        );
        let Kind::Unread(why) = kind_of(Err(atomos_syscall_process::Errno::PERM)) else {
            panic!("a refused read is unread");
        };
        assert!(
            why.starts_with("its trusted.overlay.origin could not be read: "),
            "{why}"
        );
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
        record(&at, &upper, &|_| None, &made).expect("recorded");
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
        record(&at, &upper, &when, &made).expect("recorded");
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
        let why = record(&nowhere, &upper, &when, &made).expect_err("not written");
        assert!(why.contains("could not be written"), "{why}");
        let why = record(
            &place.path().join("other"),
            &place.path().join("gone"),
            &when,
            &made,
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
        record(&at, &upper, &|_| None, &made).expect("recorded");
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

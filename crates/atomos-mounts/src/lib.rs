// SPDX-License-Identifier: Apache-2.0

//! The kernel's mount table, `/proc/self/mountinfo` (`proc_pid_mountinfo(5)`),
//! read by one pure parser: each mount's device, where it is mounted, its
//! options, its file system's type, its source and its file system's own
//! options.
//!
//! ## Why it is a crate of its own
//!
//! Both sides of §5 read the table: the installer to refuse a disk that is
//! mounted, the build sandbox to make every mount under a place read-only,
//! and the test daemon inside an image to find the places it fills. Three
//! parsers with three rules -- one unescaped a path, one split at the dash,
//! one did neither -- were one too many, and no crate both sides may reach
//! held the responsibility (§5d rule 28). It depends on nothing of this
//! project.
//!
//! A path is bytes, and the kernel escapes only a space, a tab, a newline and
//! a backslash in it, as three octal digits after a backslash: so the table is
//! read as bytes, and a place is a [`PathBuf`] made of them, unescaped.

#![forbid(unsafe_code)]

use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

/// Where the kernel writes the calling process's mount table.
pub const MOUNTINFO: &str = "/proc/self/mountinfo";

/// Where the kernel writes the calling thread's mount table: its process's
/// but where the thread took a mount namespace of its own
/// (`unshare(CLONE_NEWNS)`, which unshares the thread's file system
/// context alone), whose table `/proc/self`, its process's first
/// thread's, does not show.
pub const THREAD_MOUNTINFO: &str = "/proc/thread-self/mountinfo";

/// One mount, as a line of the table says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// Its identifier, unique among the mounts of the table while it is
    /// mounted: what `statx(2)` says of a file as `stx_mnt_id`.
    pub id: u64,
    /// Its device's numbers, `major:minor`, as the kernel writes them here
    /// and in `/sys/dev/block/*/dev`.
    pub device: String,
    /// The directory of its file system it shows, unescaped: `/` where it
    /// shows the whole file system, another where it is a bind mount of a
    /// part.
    pub root: PathBuf,
    /// Where it is mounted, unescaped.
    pub point: PathBuf,
    /// Its own options, the mount's rather than its file system's: `rw`,
    /// `nosuid`, `relatime`.
    pub options: Vec<String>,
    /// Its file system's type: `btrfs`, `overlay`, `vfat`.
    pub kind: String,
    /// Its source, unescaped, as its file system names it: a device's path
    /// (`/dev/nvme0n1p2`), a ZFS dataset (`tank/atomos-homes/ada`), or a
    /// word of the file system's own (`tmpfs`, `none`) -- empty where the
    /// mount was given none. Bytes, as a place is: whoever mounts a FUSE
    /// file system chooses it (`fsname=`), so a user's odd bytes in it keep
    /// the table from no other reader, a reader that shows it makes it text
    /// lossily, and one that acts on it -- the central search's feed, which
    /// grants a home dataset by its name -- compares it byte for byte.
    pub source: std::ffi::OsString,
    /// Its file system's own options, its superblock's rather than the
    /// mount's, as the file system shows them: `rw`, and for the control
    /// group hierarchy `nsdelegate`, `favordynmods`,
    /// `memory_recursiveprot` -- what every mount of the same file system
    /// shares, whoever mounted it. Empty where the line ends before them,
    /// which no kernel writes.
    pub file_system_options: Vec<String>,
}

atomos_error::error! {
    /// Why the mount table was not read.
    #[derive(Debug)]
    pub enum Error {
        /// The file could not be read.
        #[error("{} cannot be read", path.display())]
        Unreadable {
            /// The file.
            path: PathBuf,
            /// Why not.
            #[source]
            source: std::io::Error,
        },

        /// A line that is not a mount as `proc_pid_mountinfo(5)` writes one.
        #[error("line {line} of the mount table is not a mount: {why}")]
        Malformed {
            /// Its number, from one.
            line: usize,
            /// What is wrong with it.
            why: &'static str,
        },
    }
}

/// The mount table of the calling process, as the kernel says it now.
///
/// # Errors
///
/// [`Error::Unreadable`] where there is no `/proc` to read it from, and
/// [`Error::Malformed`] where the kernel wrote what no kernel writes.
pub fn table() -> Result<Vec<Mount>, Error> {
    table_at(Path::new(MOUNTINFO))
}

/// The mount table of the calling thread's mount namespace, as the kernel
/// says it now: the one in which the thread's own paths are resolved --
/// what a reader that opens a mount's point by the table's path compares
/// it against.
///
/// # Errors
///
/// [`Error::Unreadable`] where there is no `/proc` to read it from, and
/// [`Error::Malformed`] where the kernel wrote what no kernel writes.
pub fn thread_table() -> Result<Vec<Mount>, Error> {
    table_at(Path::new(THREAD_MOUNTINFO))
}

/// [`table`], read from `path`: [`MOUNTINFO`] on a running system, a
/// table of a test's own in a test.
///
/// # Errors
///
/// [`Error::Unreadable`] where `path` cannot be read, and
/// [`Error::Malformed`] where it holds no mount table.
pub fn table_at(path: &Path) -> Result<Vec<Mount>, Error> {
    let written = std::fs::read(path).map_err(|source| Error::Unreadable {
        path: path.to_path_buf(),
        source,
    })?;
    read(&written)
}

/// Reads a mount table as the kernel writes `mountinfo`: one mount a line,
/// an empty line passed over.
///
/// # Errors
///
/// [`Error::Malformed`], naming the first line that is not a mount.
pub fn read(written: &[u8]) -> Result<Vec<Mount>, Error> {
    written
        .split(|byte| *byte == b'\n')
        .enumerate()
        .filter(|(_, line)| !line.is_empty())
        .map(|(at, line)| mount(line, at + 1))
        .collect()
}

/// Line `number`: the mount's id, its parent's, its device, the root within
/// its file system, its mount point and its options; optional fields up to a
/// dash; then its file system's type, its source and the file system's own
/// options.
fn mount(line: &[u8], number: usize) -> Result<Mount, Error> {
    let malformed = |why| Error::Malformed { line: number, why };
    let text = |field: &[u8], why| String::from_utf8(field.to_vec()).map_err(|_| malformed(why));
    let mut fields = line.split(|byte| *byte == b' ');
    let mut field = |what| fields.next().ok_or_else(|| malformed(what));
    let id = std::str::from_utf8(field("it ends before its device")?)
        .ok()
        .and_then(|id| id.parse::<u64>().ok())
        .ok_or_else(|| malformed("its identifier is no number"))?;
    let _parent = field("it ends before its device")?;
    let device = text(
        field("it ends before its device")?,
        "its device is not text",
    )?;
    let root = PathBuf::from(std::ffi::OsString::from_vec(unescaped(field(
        "it ends before its mount point",
    )?)));
    let point = PathBuf::from(std::ffi::OsString::from_vec(unescaped(field(
        "it ends before its mount point",
    )?)));
    let options = text(
        field("it ends before its options")?,
        "its options are not text",
    )?;
    while field("it has no dash before its file system's type")? != b"-" {}
    let kind = text(
        &unescaped(field("it ends before its file system's type")?),
        "its file system's type is not text",
    )?;
    let source = std::ffi::OsString::from_vec(unescaped(field("it ends before its source")?));
    let file_system_options = match fields.next() {
        Some(written) => text(written, "its file system's options are not text")?
            .split(',')
            .filter(|option| !option.is_empty())
            .map(str::to_owned)
            .collect(),
        None => Vec::new(),
    };
    if device.is_empty()
        || root.as_os_str().is_empty()
        || point.as_os_str().is_empty()
        || kind.is_empty()
    {
        return Err(malformed("a field the kernel always fills is empty"));
    }
    Ok(Mount {
        id,
        device,
        root,
        point,
        options: options.split(',').map(str::to_owned).collect(),
        kind,
        source,
        file_system_options,
    })
}

/// The file system's own options of the mount of `kind` that is seen at
/// `point`: the last one the table names there, the one mounted over every
/// other -- or none where nothing of `kind` is mounted there.
#[must_use]
pub fn file_system_options<'a>(
    table: &'a [Mount],
    point: &Path,
    kind: &str,
) -> Option<&'a [String]> {
    table
        .iter()
        .rev()
        .find(|mount| mount.point == point)
        .filter(|mount| mount.kind == kind)
        .map(|mount| mount.file_system_options.as_slice())
}

/// How far a place reaches over the mounts of a table: the mount at the
/// place itself, or that one and every mount below it -- `/home` reaching
/// `/home/ada`, never `/homestead`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// The mount at the place alone.
    At,
    /// The mount at the place and every mount below it.
    Beneath,
}

impl Reach {
    /// Every reach, in the order a table names them.
    pub const ALL: [Self; 2] = [Self::At, Self::Beneath];

    /// The word a line of text says it by: `at`, `beneath`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::At => "at",
            Self::Beneath => "beneath",
        }
    }

    /// The reach `word` says, where it says one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|reach| reach.word() == word)
    }
}

impl Mount {
    /// Whether this mount is within `reach` of `place`: mounted there, or
    /// -- [`Reach::Beneath`] -- below it, compared by whole names.
    #[must_use]
    pub fn within(&self, place: &Path, reach: Reach) -> bool {
        match reach {
            Reach::At => self.point == place,
            Reach::Beneath => self.point.starts_with(place),
        }
    }

    /// Whether a row of a table of mounts holds for this mount: within
    /// `reach` of `place`, and of `kind` where the row names one -- the one
    /// rule by which a mount is held to its row.
    #[must_use]
    pub fn held_by(&self, place: &Path, reach: Reach, kind: Option<&str>) -> bool {
        self.within(place, reach) && kind.is_none_or(|kind| kind == self.kind)
    }

    /// Whether this mount has `option` among its own options, the mount's
    /// rather than its file system's, the word whole: `nosuid`.
    #[must_use]
    pub fn has(&self, option: &str) -> bool {
        self.options.iter().any(|own| own == option)
    }
}

/// The mount `path` is on, as the table says: the last mount whose place
/// is `path` or a directory above it, the one mounted over every other --
/// what a file made at `path` is written to, where no link on the way
/// leads elsewhere.
#[must_use]
pub fn holding<'a>(table: &'a [Mount], path: &Path) -> Option<&'a Mount> {
    // Of the deepest place, the last: `max_by_key` keeps the last of
    // equals, and the table names a mount after the one it covers.
    table
        .iter()
        .filter(|mount| path.starts_with(&mount.point))
        .max_by_key(|mount| mount.point.components().count())
}

/// A field as the kernel writes it: a space, a tab, a newline and a
/// backslash as three octal digits after a backslash. A backslash before
/// anything else is itself.
fn unescaped(written: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(written.len());
    let mut at = 0;
    while let Some(&byte) = written.get(at) {
        if byte == b'\\'
            && let Some(code) = octal(written.get(at + 1..at + 4))
        {
            out.push(code);
            at += 4;
        } else {
            out.push(byte);
            at += 1;
        }
    }
    out
}

/// Three octal digits as the byte they say, if they are three and say one.
fn octal(digits: Option<&[u8]>) -> Option<u8> {
    let value = digits?.iter().try_fold(0_u32, |value, digit| {
        matches!(digit, b'0'..=b'7').then(|| value * 8 + u32::from(digit - b'0'))
    })?;
    u8::try_from(value).ok()
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};

    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Error, Mount, Reach, file_system_options, read, table, table_at};

    #[test]
    fn a_table_is_read_mount_by_mount_with_its_optional_fields_passed_over() {
        let written = b"22 1 259:2 / / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw\n\
                        \n\
                        30 22 8:17 / /media/stick rw,nosuid master:2 propagate_from:1 - vfat /dev/sdb1 rw\n";
        assert_eq!(
            read(written).expect("a table"),
            [
                Mount {
                    id: 22,
                    device: "259:2".to_owned(),
                    root: PathBuf::from("/"),
                    point: PathBuf::from("/"),
                    options: vec!["rw".to_owned(), "relatime".to_owned()],
                    kind: "btrfs".to_owned(),
                    source: "/dev/nvme0n1p2".into(),
                    file_system_options: vec!["rw".to_owned()],
                },
                Mount {
                    id: 30,
                    device: "8:17".to_owned(),
                    root: PathBuf::from("/"),
                    point: PathBuf::from("/media/stick"),
                    options: vec!["rw".to_owned(), "nosuid".to_owned()],
                    kind: "vfat".to_owned(),
                    source: "/dev/sdb1".into(),
                    file_system_options: vec!["rw".to_owned()],
                },
            ]
        );
    }

    #[test]
    fn the_file_system_s_options_are_the_last_field_and_the_mount_s_kept_apart() {
        let written = b"29 22 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:4 - \
                        cgroup2 cgroup2 rw,nsdelegate,favordynmods,memory_recursiveprot\n";
        let mounts = read(written).expect("a table");
        assert_eq!(
            mounts[0].file_system_options,
            ["rw", "nsdelegate", "favordynmods", "memory_recursiveprot"]
        );
        assert_eq!(
            mounts[0].options,
            ["rw", "nosuid", "nodev", "noexec", "relatime"]
        );
        let unended = read(b"22 1 0:5 / / rw - btrfs x\n").expect("a table");
        assert_eq!(unended[0].file_system_options, Vec::<String>::new());
    }

    #[test]
    fn the_options_at_a_place_are_those_of_the_mount_seen_there_of_its_kind() {
        // A volume whose source and place both name the option is not the
        // hierarchy; a mount over the hierarchy hides it.
        let written = b"29 22 0:26 / /sys/fs/cgroup rw shared:4 - cgroup2 cgroup2 rw,nsdelegate\n\
                        40 22 8:17 / /media/,favordynmods rw - vfat ,favordynmods rw,favordynmods\n";
        let table = read(written).expect("a table");
        let hierarchy = Path::new("/sys/fs/cgroup");
        assert_eq!(
            file_system_options(&table, hierarchy, "cgroup2"),
            Some(["rw".to_owned(), "nsdelegate".to_owned()].as_slice())
        );
        assert_eq!(file_system_options(&table, hierarchy, "tmpfs"), None);
        assert_eq!(
            file_system_options(&table, Path::new("/sys/fs"), "cgroup2"),
            None
        );
        let covered = [
            written.as_slice(),
            b"41 29 0:27 / /sys/fs/cgroup rw - tmpfs tmpfs rw,favordynmods\n",
        ]
        .concat();
        let table = read(&covered).expect("a table");
        assert_eq!(file_system_options(&table, hierarchy, "cgroup2"), None);
    }

    #[test]
    fn a_place_is_unescaped_and_a_backslash_before_anything_else_kept() {
        let written =
            b"31 22 0:5 / /srv/a\\040b\\011c\\134d\\x\\9\\777\\04 rw - fuse\\040x s\\040rc rw\n";
        let mounts = read(written).expect("a table");
        assert_eq!(
            mounts[0].point.as_os_str().as_bytes(),
            b"/srv/a b\tc\\d\\x\\9\\777\\04"
        );
        assert_eq!(mounts[0].kind, "fuse x");
        assert_eq!(mounts[0].source, "s rc");
        let mounts = read(b"31 22 0:5 / /srv rw - fuse.portal a\\040b\\134 rw\n").expect("a table");
        assert_eq!(mounts[0].source, "a b\\");
        // A source that is no text is its bytes, as a place is, written as
        // they are or escaped.
        let mounts = read(b"31 22 0:5 / /srv rw - fuse.sshfs \xffme rw\n").expect("a table");
        assert_eq!(mounts[0].source.as_bytes(), b"\xffme");
        let mounts = read(b"33 22 0:7 / /srv/d rw - fuse.x \\377 rw\n").expect("a table");
        assert_eq!(mounts[0].source.as_bytes(), b"\xff");
    }

    #[test]
    fn a_mount_given_no_source_is_read_with_an_empty_one() {
        // `mount -t tmpfs '' /srv/c` writes two spaces where the source is.
        let mounts = read(b"32 22 0:6 / /srv/c rw - tmpfs  rw\n").expect("a table");
        assert_eq!(mounts[0].source, "");
        assert_eq!(mounts[0].kind, "tmpfs");
    }

    #[test]
    fn a_bind_mount_of_a_part_says_the_part_it_shows() {
        let mounts = read(b"40 22 0:5 /home/a\\040b /srv/b rw - btrfs x rw\n").expect("a table");
        assert_eq!(mounts[0].id, 40);
        assert_eq!(mounts[0].root, Path::new("/home/a b"));
        assert_eq!(mounts[0].point, Path::new("/srv/b"));
    }

    #[test]
    fn a_line_that_is_no_mount_is_refused_with_its_number() {
        let refusals: [(&[u8], &str); 10] = [
            (
                b"x 1 0:5 / / rw - btrfs x rw",
                "its identifier is no number",
            ),
            (b"22 1", "it ends before its device"),
            (b"22 1 0:5 /", "it ends before its mount point"),
            (b"22 1 0:5 / /", "it ends before its options"),
            (b"22 1 0:5 / / rw shared:1", "it has no dash"),
            (
                b"22 1 0:5 / / rw -",
                "it ends before its file system's type",
            ),
            (b"22 1 0:5 / / rw - btrfs", "it ends before its source"),
            (b"22 1 \xff / / rw - btrfs x rw", "its device is not text"),
            (
                b"22 1  / / rw - btrfs x rw",
                "a field the kernel always fills is empty",
            ),
            (
                b"22 1 0:5  / rw - btrfs x rw",
                "a field the kernel always fills is empty",
            ),
        ];
        for (line, why) in refusals {
            let written = [b"22 1 0:5 / / rw - btrfs x rw\n".as_slice(), line].concat();
            let refused = read(&written).expect_err("not a mount");
            assert!(
                matches!(refused, Error::Malformed { line: 2, .. }),
                "{refused:?}"
            );
            assert!(
                refused.to_string().contains(why),
                "{}",
                atomos_error::said(&refused)
            );
        }
        for (line, why) in [
            (
                b"22 1 0:5 / / \xff - btrfs x rw".as_slice(),
                "its options are not text",
            ),
            (
                b"22 1 0:5 / / rw - \xff x rw",
                "its file system's type is not text",
            ),
        ] {
            assert!(read(line).expect_err("not text").to_string().contains(why));
        }
    }

    /// Verifies: REQ-STORAGE-350. Technique: partition. Oracle: specification.
    /// A place reaches the mount at it and, beneath, every mount below it by
    /// whole names (at, below, a name that only begins the same, above);
    /// a row holds for a mount of its type, or of any where it names none.
    #[test]
    fn a_place_reaches_its_own_mount_and_beneath_the_mounts_below_it() {
        let table = read(
            b"22 1 0:5 / / rw - overlay overlay rw\n\
              23 22 0:6 / /home rw,nosuid - zfs tank/home rw\n\
              24 23 0:7 / /home/ada rw,nosuid,nodev - zfs tank/home/ada rw\n\
              25 22 0:8 / /homestead rw - tmpfs tmpfs rw\n",
        )
        .expect("a table");
        let home = Path::new("/home");
        let reached = |reach| {
            table
                .iter()
                .filter(|mount| mount.within(home, reach))
                .map(|mount| mount.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(reached(Reach::At), [23]);
        assert_eq!(reached(Reach::Beneath), [23, 24]);
        for reach in Reach::ALL {
            assert_eq!(Reach::read(reach.word()), Some(reach));
        }
        assert_eq!(Reach::read("below"), None);
        assert!(table[1].held_by(home, Reach::At, Some("zfs")));
        assert!(table[1].held_by(home, Reach::At, None));
        assert!(!table[1].held_by(home, Reach::At, Some("tmpfs")));
        assert!(!table[3].held_by(home, Reach::Beneath, None));
        assert!(table[2].has("nodev") && !table[1].has("nodev"));
        // An option of the file system's is none of the mount's.
        assert!(!table[0].has("overlay"));
    }

    /// Verifies: REQ-STORAGE-350. Technique: partition. Oracle: reference.
    /// A path is on the deepest mount above it, the last of two at one
    /// place, as `findmnt --target` answers.
    #[test]
    fn a_path_is_on_the_deepest_mount_above_it_and_the_last_mounted_there() {
        let table = read(
            b"22 1 0:5 / / rw - overlay overlay rw\n\
              23 22 0:6 / /home rw - zfs tank/home rw\n\
              24 23 0:7 / /home rw,nosuid - tmpfs tmpfs rw\n\
              25 22 0:8 / /homestead rw - tmpfs tmpfs rw\n",
        )
        .expect("a table");
        let on = |path: &str| super::holding(&table, Path::new(path)).map(|mount| mount.id);
        assert_eq!(on("/home/ada/.profile"), Some(24));
        assert_eq!(on("/home"), Some(24));
        assert_eq!(on("/homes"), Some(22));
        assert_eq!(on("/homestead/x"), Some(25));
        assert_eq!(super::holding(&table[1..], Path::new("/srv")), None);
    }

    #[test]
    fn the_table_of_this_process_holds_its_root() {
        let mounts = table().expect("the mount table");
        assert!(mounts.iter().any(|mount| mount.point == Path::new("/")));
    }

    /// Requirement: the calling thread's table is its process's where the
    /// thread took no mount namespace of its own (one that did is the
    /// namespaced test of atomos-search's). Technique: equivalence of the
    /// two readings on a thread that shares its process's namespace.
    /// Oracle: the process's table.
    #[test]
    fn the_table_of_a_thread_in_its_process_s_namespace_is_its_process_s() {
        assert_eq!(
            super::thread_table().expect("the thread's table"),
            table().expect("the process's table")
        );
    }

    #[test]
    fn a_table_that_cannot_be_read_says_where_it_was_looked_for() {
        let refused = table_at(Path::new("/proc/self/no-such-table")).expect_err("unreadable");
        assert!(matches!(refused, Error::Unreadable { .. }), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "/proc/self/no-such-table cannot be read"
        );
    }

    /// `bytes` as the kernel writes a field of the table.
    fn escaped(bytes: &[u8]) -> Vec<u8> {
        let mut written = Vec::new();
        for byte in bytes {
            match byte {
                b' ' | b'\t' | b'\n' | b'\\' => written.extend(format!("\\{byte:03o}").bytes()),
                other => written.push(*other),
            }
        }
        written
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_place_and_a_source_escaped_as_the_kernel_escapes_them_read_back_whole(
            place in proptest::collection::vec(any::<u8>(), 1..64),
            source in proptest::collection::vec(any::<u8>(), 0..32),
        ) {
            let line = [
                b"22 1 0:5 / ".as_slice(),
                &escaped(&place),
                b" rw - zfs ",
                &escaped(&source),
                b" rw\n",
            ]
            .concat();
            let mounts = read(&line).expect("a table");
            prop_assert_eq!(mounts[0].point.as_os_str().as_bytes(), place.as_slice());
            prop_assert_eq!(mounts[0].source.as_bytes(), source.as_slice());
        }
    }
}

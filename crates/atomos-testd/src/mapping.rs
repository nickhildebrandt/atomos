// SPDX-License-Identifier: Apache-2.0

//! `mapping <directory> <partition>` (decision 0393): the machine's own
//! files are mapped as the user interface library maps them, and the same
//! files reached another way are read instead -- what the claim
//! `desktop:fonts/mapped` runs, as root, on a machine with a desktop
//! session (`atomos_syscall_process::mapping`, SC-20, SC-21, decision 0061's note of
//! 2026-12-27).
//!
//! Four halves, all run, each said on standard output:
//!
//! 1. **Recorded:** the record of the verified layer's device,
//!    [`mapping::VERIFIED_LAYER`], is a regular file in a directory, each owned
//!    by root and written by no one else -- only root can change what a
//!    program maps by.
//! 2. **Mapped:** the first regular file under `<directory>` -- the
//!    machine's fonts, on the verified layer -- opened as a
//!    [`ReadOnlyFile`], mapped, and its mapping the bytes a read of it
//!    gives.
//! 3. **Copied up:** the last regular file under `<directory>`, its times
//!    set to their own values by root -- which copies it up into the
//!    root's layer in memory, as any change to a file of the image does,
//!    keeping the layer's device -- is mapped still, the bytes it held
//!    before, as a file only root may write; then given to another user, it
//!    is refused as [`Writable`](mapping::Error::Writable) and read; and it is
//!    given back to root, whatever happened (the coordinator's ruling
//!    D-20261227-1526-33).
//! 4. **Read:** the partition the system was read from,
//!    `/run/systemd/volatile-root` on every machine, mounted read-only as
//!    squashfs through a loop device with `mount`, as a person's image file
//!    or stick is -- the image's own squashfs, but not under dm-verity: on
//!    another device, whose blocks nothing checks. The first file under it
//!    is on squashfs, as `statfs(2)` says, and holds the same bytes, but is
//!    refused as [`Unverified`](mapping::Error::Unverified), and read. Unmounted
//!    again, and its directories taken away, whatever happened.
//!
//! A machine whose record another could change, that cannot map the first
//! file or the one root copied up, or maps one another user may write or
//! the foreign one, fails; where one half fails, what the others found is
//! said with it.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_syscall_process::mapping::{self, ReadOnly, ReadOnlyFile};

use crate::answer::output_within;

/// The magic number squashfs's file system is known by to `statfs(2)`
/// (`SQUASHFS_MAGIC`, Linux's include/uapi/linux/magic.h): its
/// superblock's first four bytes, `hsqs`, read as a little-endian number.
const SQUASHFS: i64 = 0x7371_7368;

/// Where the partition is mounted: the machine's runtime directory, a file
/// system in memory every image has.
const RUN: &str = "/run";

/// The user id of root, who alone may change the record and a file that is
/// mapped.
const ROOT: u32 = 0;

/// The user the copied-up file is given to for a while: the overflow user,
/// `nobody`, who owns no file of the image.
const NOBODY: u32 = 65_534;

/// The mode bits by which a file's group or every other user may write
/// it.
const WRITTEN_BY_OTHERS: u32 = 0o022;

/// How long a mount or an unmount may take: a loop device set up and a
/// few blocks of the partition read.
const PATIENCE: Duration = Duration::from_secs(60);

/// How a mount is made: `mount` and `umount` run, each with its words --
/// whether it ended well, and what it said.
type Mounting<'a> = &'a dyn Fn(&[&str]) -> Result<(bool, String), String>;

/// What the halves are run on and by: the machine's own in [`asked`], a
/// test's stand-ins otherwise.
struct Halves<'a> {
    /// The record of the verified layer's device, and the user who alone
    /// may change it.
    record: (&'a Path, u32),
    /// How a file is opened and mapped, as the user interface library
    /// opens and maps one ([`of_the_root`]).
    map: &'a dyn Fn(&Path) -> Result<ReadOnly, mapping::Error>,
    /// How a file is given to a user, by the user's id (`chown(2)`).
    give: &'a dyn Fn(&Path, u32) -> Result<(), std::io::Error>,
    /// How a file is touched by root, which copies it up ([`copy_up`]).
    touch: &'a dyn Fn(&Path) -> Result<(), std::io::Error>,
    /// The read half's directory the partition is mounted under, the kind
    /// of file system it is mounted as, and how it is mounted.
    mount: (&'a Path, i64, Mounting<'a>),
}

atomos_error::error! {
    /// Why a half did not hold.
    #[derive(Debug)]
    enum Error {
        #[error("mapping <directory> <partition>")]
        Usage,
        #[error("{0} could not be listed", .0.display())]
        Unlisted(PathBuf, #[source] std::io::Error),
        #[error("{0} holds no regular file", .0.display())]
        Empty(PathBuf),
        #[error("{0} holds one regular file, none left to copy up", .0.display())]
        Lone(PathBuf),
        #[error("{0} could not be read", .0.display())]
        Unread(PathBuf, #[source] std::io::Error),
        #[error("{0} was not mapped", .0.display())]
        Unmapped(PathBuf, #[source] mapping::Error),
        #[error("{0} is not the bytes it was to be: {1} wanted, {2} found", .0.display(), .1, .2)]
        Unequal(PathBuf, usize, usize),
        #[error("{0} could not be copied up", .0.display())]
        Uncopied(PathBuf, #[source] std::io::Error),
        #[error("{0} could not be given to another user, or back to root", .0.display())]
        Ungiven(PathBuf, #[source] std::io::Error),
        #[error("{0}'s owner and mode could not be read", .0.display())]
        Unstated(PathBuf, #[source] std::io::Error),
        #[error("{0} could be changed by another than root: owned by {1}, of the mode {2:o}", .0.display(), .1, .2)]
        Unguarded(PathBuf, u32, u32),
        #[error("{0} could not be made", .0.display())]
        Unmade(PathBuf, #[source] std::io::Error),
        #[error("{0}")]
        Unrun(String),
        #[error("the partition was not mounted: {0}")]
        Unmounted(String),
        #[error("{0} could not be unmounted: {1}", .0.display(), .1)]
        Stuck(PathBuf, String),
        #[error("{0} was mapped, though it was to be read: it says {1}", .0.display(), .1)]
        Mapped(PathBuf, String),
        #[error("{0} was refused, but for another reason than the one it was to be", .0.display())]
        Otherwise(PathBuf, #[source] mapping::Error),
        #[error("{0}'s file system could not be asked", .0.display())]
        Unasked(PathBuf, #[source] atomos_syscall_process::Errno),
        #[error("{0} is on a file system of the kind {1:#x}, not the squashfs mounted", .0.display(), .1)]
        Elsewhere(PathBuf, i64),
        #[error("{0} could not be taken away", .0.display())]
        Kept(PathBuf, #[source] std::io::Error),
        #[error("{}; the other halves held: {held}", atomos_error::said(failed.as_ref()))]
        Half {
            /// The first half that failed: said first, so that a line cut
            /// short keeps it.
            failed: Box<Error>,
            /// What the halves that held said.
            held: String,
        },
        #[error("what was found could not be written")]
        Unsaid(#[source] std::io::Error),
    }
}

/// `mapping <directory> <partition>`, run: what each half found, written
/// to `out` -- the daemon's standard output -- or why one did not hold.
pub(crate) fn asked(arguments: &[String], out: impl std::io::Write) -> Result<(), String> {
    let halves = Halves {
        record: (Path::new(mapping::VERIFIED_LAYER), ROOT),
        map: &of_the_root,
        give: &given,
        touch: &copy_up,
        mount: (Path::new(RUN), SQUASHFS, &mount),
    };
    done(arguments, &halves, out).map_err(|error| atomos_error::said(&error))
}

/// The machine's own `mount` and `umount`, by their words, in the C
/// locale: what they said is util-linux's own words, which a machine's
/// language would translate.
fn mount(argv: &[&str]) -> Result<(bool, String), String> {
    let argv: Vec<&str> = ["env", "LC_ALL=C"].iter().chain(argv).copied().collect();
    output_within(&argv, PATIENCE)
        .map(|ran| (ran.worked, ran.said.trim().to_owned()))
        .map_err(String::from)
}

/// A file given to the user `owner`, its group as it was.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's breaker: testd gives a file to the user a test names, on the test's order"
)]
fn given(path: &Path, owner: u32) -> Result<(), std::io::Error> {
    std::os::unix::fs::chown(path, Some(owner), None)
}

/// [`asked`]: the record half on `halves`' record, the mapped half on the
/// first regular file under the directory given, the copied-up half on
/// the last, and the read half on the first file of the partition given
/// -- all run, what each found written to `out`, or the first failure
/// with what the halves that held found.
fn done(
    arguments: &[String],
    halves: &Halves<'_>,
    mut out: impl std::io::Write,
) -> Result<(), Error> {
    let [directory, partition] = arguments else {
        return Err(Error::Usage);
    };
    let directory = Path::new(directory);
    let files = files(directory)?;
    let Some(first) = files.first() else {
        return Err(Error::Empty(directory.to_owned()));
    };
    let (record, owner) = halves.record;
    let found = [
        guarded(record, owner),
        held(first, (halves.map)(first)),
        match files.as_slice() {
            [_, .., last] => copied(last, halves),
            _ => Err(Error::Lone(directory.to_owned())),
        },
        foreign(Path::new(partition), first, halves.mount),
    ];
    let mut held = Vec::new();
    let mut failed = None;
    for half in found {
        match half {
            Ok(said) => held.push(said),
            Err(error) => {
                failed.get_or_insert(error);
            }
        }
    }
    match failed {
        None => writeln!(out, "{}", held.join("\n")).map_err(Error::Unsaid),
        Some(error) if held.is_empty() => Err(error),
        Some(error) => Err(Error::Half {
            failed: Box::new(error),
            held: held.join("; "),
        }),
    }
}

/// Every regular file under `directory`, by name, depth first, links
/// passed over: the file a link names is reached by its own name.
fn files(directory: &Path) -> Result<Vec<PathBuf>, Error> {
    let unlisted = |error| Error::Unlisted(directory.to_owned(), error);
    let mut entries: Vec<(PathBuf, std::fs::FileType)> = std::fs::read_dir(directory)
        .map_err(unlisted)?
        .map(|entry| entry.and_then(|entry| Ok((entry.path(), entry.file_type()?))))
        .collect::<Result<_, _>>()
        .map_err(unlisted)?;
    entries.sort_by(|one, other| one.0.cmp(&other.0));
    let mut found = Vec::new();
    for (path, kind) in entries {
        if kind.is_file() {
            found.push(path);
        } else if kind.is_dir() {
            found.extend(files(&path)?);
        }
    }
    Ok(found)
}

/// The record half: `record` a regular file and its directory a
/// directory, each owned by `owner` and written by no one else -- so that
/// only `owner` can change the device a program maps by, or put another
/// record in its place.
fn guarded(record: &Path, owner: u32) -> Result<String, Error> {
    let directory = record.parent().unwrap_or(record);
    for (path, is_kind) in [
        (
            directory,
            std::fs::Metadata::is_dir as fn(&std::fs::Metadata) -> bool,
        ),
        (record, std::fs::Metadata::is_file),
    ] {
        let status = std::fs::symlink_metadata(path)
            .map_err(|error| Error::Unstated(path.to_owned(), error))?;
        if !is_kind(&status) || status.uid() != owner || status.mode() & WRITTEN_BY_OTHERS != 0 {
            return Err(Error::Unguarded(
                path.to_owned(),
                status.uid(),
                status.mode(),
            ));
        }
    }
    let said =
        std::fs::read_to_string(record).map_err(|error| Error::Unread(record.to_owned(), error))?;
    Ok(format!(
        "recorded {}: the device {}, which only {owner} can change",
        record.display(),
        said.trim_end()
    ))
}

/// `path` mapped as the user interface library maps a file of the image:
/// opened as a [`ReadOnlyFile`], then mapped.
fn of_the_root(path: &Path) -> Result<ReadOnly, mapping::Error> {
    ReadOnlyFile::open(path).and_then(|file| ReadOnly::of_file(&file))
}

/// What mapping `path` gave, `mapping`, held to the bytes a read of it
/// gives.
fn held(path: &Path, mapping: Result<ReadOnly, mapping::Error>) -> Result<String, Error> {
    let mapping = mapping.map_err(|error| Error::Unmapped(path.to_owned(), error))?;
    let read = std::fs::read(path).map_err(|error| Error::Unread(path.to_owned(), error))?;
    if *mapping != *read {
        return Err(Error::Unequal(path.to_owned(), read.len(), mapping.len()));
    }
    Ok(format!(
        "mapped {}: {} bytes of the verified layer, as a read gives them",
        path.display(),
        read.len()
    ))
}

/// The copied-up half: `path` copied up by root's own touch, `halves`'
/// `touch` ([`copy_up`]), and mapped by `halves`' `map`, its mapping the bytes it
/// held before; then given to [`NOBODY`] by `halves`' `give`, refused as a
/// file another than root may write, and read whole; and given back to
/// root, whatever happened.
fn copied(path: &Path, halves: &Halves<'_>) -> Result<String, Error> {
    let before = std::fs::read(path).map_err(|error| Error::Unread(path.to_owned(), error))?;
    (halves.touch)(path).map_err(|error| Error::Uncopied(path.to_owned(), error))?;
    let mapping = (halves.map)(path).map_err(|error| Error::Unmapped(path.to_owned(), error))?;
    if *mapping != *before {
        return Err(Error::Unequal(path.to_owned(), before.len(), mapping.len()));
    }
    drop(mapping);
    let ungiven = |error| Error::Ungiven(path.to_owned(), error);
    (halves.give)(path, NOBODY).map_err(ungiven)?;
    let read = refused_as(path, (halves.map)(path).map(drop), writable)
        .and_then(|()| std::fs::read(path).map_err(|error| Error::Unread(path.to_owned(), error)));
    let back = (halves.give)(path, ROOT).map_err(ungiven);
    let read = read?;
    back?;
    Ok(format!(
        "mapped {}: {} bytes copied up by root, as they were; read once the file was user \
         {NOBODY}'s, refused a mapping",
        path.display(),
        read.len()
    ))
}

/// `path`'s times set to their own values: a change that leaves the file
/// as it was, but that the root's overlay makes by first copying a file of
/// the verified layer whole into its layer in memory, where it stays.
fn copy_up(path: &Path) -> Result<(), std::io::Error> {
    let status = std::fs::metadata(path)?;
    let times = std::fs::FileTimes::new()
        .set_accessed(status.accessed()?)
        .set_modified(status.modified()?);
    std::fs::File::open(path)?.set_times(times)
}

/// The read half: `partition` mounted read-only under a directory of the
/// daemon's own under `run` by `mounting`, and `file` under it refused as
/// a file of the kind `kind` off the verified layer and read whole, its
/// bytes those of `file` itself -- and the directories taken away,
/// whatever happened, a failure to take them away said where the half
/// held.
fn foreign(
    partition: &Path,
    file: &Path,
    (run, kind, mounting): (&Path, i64, Mounting<'_>),
) -> Result<String, Error> {
    let place = run.join(format!("atomos-testd-mapping-{}", std::process::id()));
    let at = place.join("mounted");
    let found = std::fs::create_dir_all(&at)
        .map_err(|error| Error::Unmade(at.clone(), error))
        .and_then(|()| mounted(partition, &at, (file, kind), mounting));
    // A directory never made is no leftover.
    let kept = [
        (&at, std::fs::remove_dir(&at)),
        (&place, std::fs::remove_dir(&place)),
    ]
    .into_iter()
    .find_map(|(path, removed)| match removed {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Some(Error::Kept(path.clone(), error))
        }
        _ => None,
    });
    match (found, kept) {
        (Ok(_), Some(kept)) => Err(kept),
        (found, _) => found,
    }
}

/// `partition` mounted read-only at `at` by `mounting`, `file`'s name
/// under it judged ([`refused`]), and unmounted again whatever the
/// judgement.
fn mounted(
    partition: &Path,
    at: &Path,
    (file, kind): (&Path, i64),
    mounting: Mounting<'_>,
) -> Result<String, Error> {
    let (partition_shown, at_shown) = (partition.to_string_lossy(), at.to_string_lossy());
    let (worked, said) = mounting(&[
        "mount",
        "--read-only",
        "-t",
        "squashfs",
        "-o",
        "loop",
        &partition_shown,
        &at_shown,
    ])
    .map_err(Error::Unrun)?;
    if !worked {
        return Err(Error::Unmounted(said));
    }
    let found = refused(&at.join(file.strip_prefix("/").unwrap_or(file)), file, kind);
    let (worked, said) = mounting(&["umount", &at_shown]).map_err(Error::Unrun)?;
    if !worked {
        return Err(Error::Stuck(at.to_owned(), said));
    }
    found
}

/// `path`, `file` reached on a device of its own, on a file system of the
/// kind `kind`, as `statfs(2)` says: refused as a file off the verified
/// layer, and read whole, its bytes those of `file`.
fn refused(path: &Path, file: &Path, kind: i64) -> Result<String, Error> {
    let found = atomos_syscall::fs::statfs(path)
        .map_err(|errno| Error::Unasked(path.to_owned(), errno))?
        .f_type;
    if found != kind {
        return Err(Error::Elsewhere(path.to_owned(), found));
    }
    judged(path, ReadOnlyFile::open(path).map(drop))?;
    let read = std::fs::read(path).map_err(|error| Error::Unread(path.to_owned(), error))?;
    let wanted = std::fs::read(file).map_err(|error| Error::Unread(file.to_owned(), error))?;
    if read != wanted {
        return Err(Error::Unequal(path.to_owned(), wanted.len(), read.len()));
    }
    Ok(format!(
        "read {}: {} bytes of a squashfs on another device, refused a mapping",
        path.display(),
        read.len()
    ))
}

/// What `path` says it is, as `stat(2)` answers: its device and its
/// inode, which the overlay `/` keeps or changes as a file is copied up --
/// or why it says nothing.
fn identity(path: &Path) -> String {
    std::fs::metadata(path).map_or_else(
        |error| atomos_error::said(&error),
        |status| {
            format!(
                "the device {}:{} and the inode {}",
                atomos_syscall::fs::major(status.dev()),
                atomos_syscall::fs::minor(status.dev()),
                status.ino()
            )
        },
    )
}

/// What opening `path` as a read-only file gave, `opened`, held to a
/// refusal as a file off the verified layer.
fn judged(path: &Path, opened: Result<(), mapping::Error>) -> Result<(), Error> {
    refused_as(path, opened, unverified)
}

/// What opening `path` as a read-only file gave, `opened`, held to a
/// refusal of the kind `wanted` says.
fn refused_as(
    path: &Path,
    opened: Result<(), mapping::Error>,
    wanted: fn(&mapping::Error) -> bool,
) -> Result<(), Error> {
    match opened {
        Ok(()) => Err(Error::Mapped(path.to_owned(), identity(path))),
        Err(error) if wanted(&error) => Ok(()),
        Err(error) => Err(Error::Otherwise(path.to_owned(), error)),
    }
}

/// Whether `refused` refuses a file off the verified layer.
fn unverified(refused: &mapping::Error) -> bool {
    matches!(refused, mapping::Error::Unverified { .. })
}

/// Whether `refused` refuses a file another than root may write.
fn writable(refused: &mapping::Error) -> bool {
    matches!(refused, mapping::Error::Writable { .. })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};

    use atomos_syscall::fs;
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::mapping;

    use super::{Error, Halves, Mounting, NOBODY, SQUASHFS};

    fn arguments(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// The kind of file system a test's directory is on: what the stand-in
    /// of the partition's file is refused as.
    fn kind_of(path: &Path) -> i64 {
        fs::statfs(path).expect("its file system").f_type
    }

    /// A kernel that mounts by writing `file`'s name where it is mounted,
    /// holding `bytes`, and unmounts by taking all it wrote away, its calls
    /// kept -- unless told to refuse a mount or an unmount.
    struct Kernel {
        calls: RefCell<Vec<String>>,
        refusing: Option<&'static str>,
        file: PathBuf,
        bytes: &'static [u8],
    }

    impl Kernel {
        fn new(refusing: Option<&'static str>, file: &Path, bytes: &'static [u8]) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                refusing,
                file: file.to_owned(),
                bytes,
            }
        }

        fn run(&self, argv: &[&str]) -> Result<(bool, String), String> {
            self.calls.borrow_mut().push(argv.join(" "));
            let program = argv.first().copied().unwrap_or_default();
            if self.refusing == Some(program) {
                return Ok((false, format!("{program}: refused")));
            }
            let at = Path::new(argv.last().copied().unwrap_or_default());
            let laid = at.join(self.file.strip_prefix("/").expect("absolute"));
            let done = if program == "mount" {
                std::fs::create_dir_all(laid.parent().expect("a parent"))
                    .and_then(|()| std::fs::write(&laid, self.bytes))
            } else {
                std::fs::read_dir(at).and_then(|mut entries| {
                    entries.try_for_each(|entry| std::fs::remove_dir_all(entry?.path()))
                })
            };
            done.map_err(|error| atomos_error::said(&error))?;
            Ok((true, String::new()))
        }
    }

    /// A test's fonts: a directory holding two faces, `glyphs` and
    /// `later glyphs`; the directory the partition is mounted under; and a
    /// record of the verified layer's device in a directory of its own,
    /// both owned by the test's user and written by no one else.
    struct Given {
        _directory: tempfile::TempDir,
        fonts: PathBuf,
        face: PathBuf,
        later: PathBuf,
        run: PathBuf,
        record: PathBuf,
        owner: u32,
    }

    fn given() -> Given {
        let directory = tempfile::tempdir().expect("a test's directory");
        let fonts = directory.path().join("fonts");
        let face = fonts.join("face.ttf");
        let later = fonts.join("later.ttf");
        std::fs::create_dir(&fonts).expect("a directory");
        std::fs::write(&face, b"glyphs").expect("a file");
        std::fs::write(&later, b"later glyphs").expect("a file");
        let run = directory.path().join("run");
        std::fs::create_dir(&run).expect("a directory");
        let recorded = directory.path().join("atomos");
        let record = recorded.join("verified-layer");
        std::fs::create_dir(&recorded).expect("a directory");
        std::fs::write(&record, b"0:27\n").expect("a file");
        moded(&recorded, 0o755);
        moded(&record, 0o644);
        let owner = std::fs::metadata(&record).expect("its status").uid();
        Given {
            _directory: directory,
            fonts,
            face,
            later,
            run,
            record,
            owner,
        }
    }

    /// `path` given the mode `mode`, whatever the test's mask.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn moded(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("its mode");
    }

    /// A machine's owners of files, as a test stands in for them: a file
    /// is root's until it is given to another, which it notes -- unless it
    /// refuses to give a file to the user `refusing` -- and a file is
    /// mapped, as a sealed memory file of its bytes, only while it is
    /// root's, and refused as one another may write otherwise, as `mapping`
    /// judges a file of the verified layer.
    struct Owners {
        owners: RefCell<BTreeMap<PathBuf, u32>>,
        refusing: Option<u32>,
    }

    impl Owners {
        fn new(refusing: Option<u32>) -> Self {
            Self {
                owners: RefCell::new(BTreeMap::new()),
                refusing,
            }
        }

        fn owner(&self, path: &Path) -> u32 {
            self.owners.borrow().get(path).copied().unwrap_or(0)
        }

        fn map(&self, path: &Path) -> Result<mapping::ReadOnly, mapping::Error> {
            let owner = self.owner(path);
            if owner != 0 {
                return Err(mapping::Error::Writable {
                    owner,
                    mode: 0o100_644,
                });
            }
            let bytes = std::fs::read(path).map_err(|_| mapping::Error::Unopened(Errno::NOENT))?;
            Ok(a_mapping_of(&bytes))
        }

        fn give(&self, path: &Path, owner: u32) -> Result<(), std::io::Error> {
            if self.refusing == Some(owner) {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
            self.owners.borrow_mut().insert(path.to_owned(), owner);
            Ok(())
        }
    }

    /// How a test's file is opened and mapped.
    type Map<'a> = &'a dyn Fn(&Path) -> Result<mapping::ReadOnly, mapping::Error>;

    /// How a test's file is given to a user.
    type Give<'a> = &'a dyn Fn(&Path, u32) -> Result<(), std::io::Error>;

    /// The halves run on `given`, a file mapped by `map` and given by
    /// `give`, a copy-up the times set to their own values, and the
    /// partition mounted by `mounting` on the run directory's own kind.
    fn halves<'a>(
        given: &'a Given,
        (map, give): (Map<'a>, Give<'a>),
        mounting: Mounting<'a>,
    ) -> Halves<'a> {
        Halves {
            record: (&given.record, given.owner),
            map,
            give,
            touch: &super::copy_up,
            mount: (&given.run, kind_of(&given.run), mounting),
        }
    }

    /// Verifies: SC-20. Technique: partition. Oracle: specification.
    ///
    /// Every regular file is found by name, depth first, a link and an
    /// empty directory passed over; a directory with none holds none, and
    /// one that is not there could not be listed.
    #[test]
    fn every_regular_file_is_found_by_name_past_links_and_empty_directories() {
        let directory = tempfile::tempdir().expect("a test's directory");
        let at = directory.path();
        std::fs::create_dir_all(at.join("a/empty")).expect("directories");
        std::fs::create_dir(at.join("b")).expect("a directory");
        std::fs::write(at.join("b/face.ttf"), b"glyphs").expect("a file");
        std::fs::write(at.join("c.ttf"), b"later").expect("a file");
        std::os::unix::fs::symlink(at.join("c.ttf"), at.join("a/link")).expect("a link");
        assert_eq!(
            super::files(at).expect("found"),
            [at.join("b/face.ttf"), at.join("c.ttf")]
        );
        assert_eq!(
            super::files(&at.join("a")).expect("listed"),
            [] as [PathBuf; 0]
        );
        assert!(matches!(
            super::files(&at.join("missing")),
            Err(Error::Unlisted(..))
        ));
    }

    /// Verifies: SC-20. Technique: decision-table. Oracle: specification.
    ///
    /// The record half holds only where the record is a regular file and
    /// its directory a directory, each owned by the user given and written
    /// by no one else: its device is said. A record the group or everyone
    /// may write, one in a directory they may write, one of another owner,
    /// a directory or a link in its place fail and say which and how; a
    /// record that is not there could not be stated.
    #[test]
    fn the_record_holds_only_where_none_but_its_owner_can_change_it() {
        let given = given();
        let recorded = given.record.parent().expect("its directory");
        assert_eq!(
            super::guarded(&given.record, given.owner).expect("guarded"),
            format!(
                "recorded {}: the device 0:27, which only {} can change",
                given.record.display(),
                given.owner
            )
        );
        assert!(matches!(
            super::guarded(&given.record, given.owner + 1),
            Err(Error::Unguarded(path, found, _)) if path == recorded && found == given.owner
        ));
        for (path, mode, kept) in [
            (recorded, 0o775, 0o755),
            (recorded, 0o757, 0o755),
            (given.record.as_path(), 0o664, 0o644),
            (given.record.as_path(), 0o646, 0o644),
        ] {
            moded(path, mode);
            assert!(matches!(
                super::guarded(&given.record, given.owner),
                Err(Error::Unguarded(failed, _, found)) if failed == path && found & 0o777 == mode
            ));
            moded(path, kept);
        }
        assert!(super::guarded(&given.record, given.owner).is_ok());
        std::fs::remove_file(&given.record).expect("removed");
        assert!(matches!(
            super::guarded(&given.record, given.owner),
            Err(Error::Unstated(path, _)) if path == given.record
        ));
        std::os::unix::fs::symlink(&given.face, &given.record).expect("a link");
        assert!(matches!(
            super::guarded(&given.record, given.owner),
            Err(Error::Unguarded(path, ..)) if path == given.record
        ));
        std::fs::remove_file(&given.record).expect("removed");
        std::fs::create_dir(&given.record).expect("a directory");
        moded(&given.record, 0o755);
        assert!(matches!(
            super::guarded(&given.record, given.owner),
            Err(Error::Unguarded(path, ..)) if path == given.record
        ));
        assert!(matches!(
            super::guarded(Path::new("/"), 0),
            Err(Error::Unguarded(path, ..)) if path == Path::new("/")
        ));
    }

    /// Verifies: SC-20. Technique: partition. Oracle: specification.
    ///
    /// A file off the verified layer -- the host's, in a test's directory
    /// -- fails the mapped half, which says which file and why; a file
    /// that is not there could not be opened.
    #[test]
    fn a_file_off_the_verified_layer_fails_the_mapped_half_and_says_why() {
        let given = given();
        assert!(matches!(
            super::held(&given.face, super::of_the_root(&given.face)),
            Err(Error::Unmapped(failed, mapping::Error::Unverified { .. })) if failed == given.face
        ));
        let missing = given.fonts.join("missing");
        assert!(matches!(
            super::held(&missing, super::of_the_root(&missing)),
            Err(Error::Unmapped(_, mapping::Error::Unopened(Errno::NOENT)))
        ));
        assert!(matches!(
            super::given(&missing, NOBODY),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        ));
    }

    /// Verifies: SC-20. Technique: scenario. Oracle: specification (the
    /// coordinator's ruling D-20261227-1526-33).
    ///
    /// The copied-up half sets a file's times to their own values, which
    /// leaves them as they were, maps it as root's -- the bytes it held --
    /// then gives it to `nobody`, whose file is refused a mapping and read,
    /// and gives it back to root.
    #[test]
    fn a_file_copied_up_by_root_is_mapped_and_read_once_another_s() {
        let given = given();
        let owners = Owners::new(None);
        let (map, give) = (
            |path: &Path| owners.map(path),
            |path: &Path, owner| owners.give(path, owner),
        );
        let standing = halves(&given, (&map, &give), &|_| panic!("nothing mounted"));
        let before = std::fs::metadata(&given.later).expect("its status");
        assert_eq!(
            super::copied(&given.later, &standing).expect("copied up"),
            format!(
                "mapped {}: 12 bytes copied up by root, as they were; read once the file was \
                 user 65534's, refused a mapping",
                given.later.display()
            )
        );
        let after = std::fs::metadata(&given.later).expect("its status");
        assert_eq!(after.modified().ok(), before.modified().ok());
        assert_eq!(std::fs::read(&given.later).expect("read"), b"later glyphs");
        assert_eq!(owners.owner(&given.later), 0, "given back to root");
        assert_eq!(NOBODY, 65_534);
    }

    /// Verifies: SC-20. Technique: fault-injection. Oracle: specification.
    ///
    /// Each way the copied-up half fails is said, and a file given to
    /// another is given back to root whatever happened: a file not there,
    /// a copy-up refused, a mapping refused or of other bytes, a file not
    /// given, one mapped though another's, or refused for another reason, a
    /// read refused once another's, and a file not given back.
    #[test]
    fn every_way_the_copied_up_half_fails_is_said_and_the_file_given_back() {
        let given = given();
        let owners = Owners::new(None);
        let (map, give) = (
            |path: &Path| owners.map(path),
            |path: &Path, owner| owners.give(path, owner),
        );
        let unmounted: Mounting<'_> = &|_| panic!("nothing mounted");
        let standing = halves(&given, (&map, &give), unmounted);
        let missing = given.fonts.join("missing");
        assert!(matches!(
            super::copied(&missing, &standing),
            Err(Error::Unread(path, _)) if path == missing
        ));
        let untouched = |_: &Path| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(matches!(
            super::copied(&given.later, &Halves { touch: &untouched, ..halves(&given, (&map, &give), unmounted) }),
            Err(Error::Uncopied(path, _)) if path == given.later
        ));
        let unmapped = |_: &Path| Err(mapping::Error::Unread(Errno::IO));
        assert!(matches!(
            super::copied(&given.later, &halves_mapping(&given, &unmapped, &give)),
            Err(Error::Unmapped(_, mapping::Error::Unread(Errno::IO)))
        ));
        let other = |_: &Path| Ok(a_mapping_of(b"other"));
        assert!(matches!(
            super::copied(&given.later, &halves_mapping(&given, &other, &give)),
            Err(Error::Unequal(_, 12, 5))
        ));
        let keeping = Owners::new(Some(NOBODY));
        let (map, give) = (
            |path: &Path| keeping.map(path),
            |path: &Path, owner| keeping.give(path, owner),
        );
        assert!(matches!(
            super::copied(&given.later, &halves(&given, (&map, &give), unmounted)),
            Err(Error::Ungiven(path, _)) if path == given.later
        ));
        let always = |path: &Path| Ok(a_mapping_of(&std::fs::read(path).expect("its bytes")));
        let owners = Owners::new(None);
        let give = |path: &Path, owner| owners.give(path, owner);
        assert!(matches!(
            super::copied(&given.later, &halves_mapping(&given, &always, &give)),
            Err(Error::Mapped(path, _)) if path == given.later
        ));
        assert_eq!(owners.owner(&given.later), 0, "given back to root");
        let foreign = |path: &Path| {
            if owners.owner(path) == 0 {
                owners.map(path)
            } else {
                Err(mapping::Error::Unverified { device: 7 })
            }
        };
        assert!(matches!(
            super::copied(&given.later, &halves_mapping(&given, &foreign, &give)),
            Err(Error::Otherwise(
                _,
                mapping::Error::Unverified { device: 7 }
            ))
        ));
        let gone = given.fonts.join("gone.ttf");
        std::fs::write(&gone, b"gone").expect("a file");
        let vanishing = |path: &Path| {
            let mapped = owners.map(path);
            if mapped.is_err() {
                std::fs::remove_file(path).expect("removed");
            }
            mapped
        };
        assert!(matches!(
            super::copied(&gone, &halves_mapping(&given, &vanishing, &give)),
            Err(Error::Unread(path, _)) if path == gone
        ));
        assert_eq!(owners.owner(&gone), 0, "given back to root");
        let rooted = Owners::new(Some(0));
        let (map, give) = (
            |path: &Path| rooted.map(path),
            |path: &Path, owner| rooted.give(path, owner),
        );
        assert!(matches!(
            super::copied(&given.later, &halves(&given, (&map, &give), unmounted)),
            Err(Error::Ungiven(path, _)) if path == given.later
        ));
    }

    /// The halves run on `given` as [`halves`] runs them, a file mapped by
    /// `map` and given by `give`, nothing mounted.
    fn halves_mapping<'a>(given: &'a Given, map: Map<'a>, give: Give<'a>) -> Halves<'a> {
        halves(given, (map, give), &|_| panic!("nothing mounted"))
    }

    /// A mapping of `bytes`: a memory file sealed against every change by
    /// the one writer of such a file, as `mapping` maps one -- what a file
    /// of the verified layer's mapping stands for on a host, which has none.
    fn a_mapping_of(bytes: &[u8]) -> mapping::ReadOnly {
        let written = fs::memfd_sealed("mapping", bytes).expect("a sealed memory file");
        mapping::ReadOnly::of_memory_file(&written).expect("mapped")
    }

    /// Verifies: SC-20, SC-21. Technique: partition. Oracle: specification.
    ///
    /// A mapping made is held to the bytes a read of the file gives: the
    /// same bytes hold and are said with their count; other bytes, or a
    /// file that cannot be read, fail and say which file and why.
    #[test]
    fn a_mapping_is_held_to_the_bytes_a_read_of_its_file_gives() {
        let given = given();
        assert_eq!(
            super::held(&given.face, Ok(a_mapping_of(b"glyphs"))).expect("held"),
            format!(
                "mapped {}: 6 bytes of the verified layer, as a read gives them",
                given.face.display()
            )
        );
        assert!(matches!(
            super::held(&given.face, Ok(a_mapping_of(b"other glyphs"))),
            Err(Error::Unequal(path, 6, 12)) if path == given.face
        ));
        let missing = given.fonts.join("missing");
        assert!(matches!(
            super::held(&missing, Ok(a_mapping_of(b"glyphs"))),
            Err(Error::Unread(path, _)) if path == missing
        ));
    }

    /// Verifies: SC-20. Technique: scenario. Oracle: specification.
    ///
    /// All four halves, in turn: the record guarded, the mapped half on
    /// the first regular file under the directory given, the copied-up
    /// half on the last, then the read half, the partition mounted
    /// read-only as squashfs through a loop device, the first file under
    /// it refused and read whole, its bytes the file's, unmounted and taken
    /// away -- each said. A kernel's mount stands in for the machine's, on
    /// a test's directory of a kind of its own.
    #[test]
    fn every_half_runs_in_turn_said_and_nothing_is_left() {
        let given = given();
        let kernel = Kernel::new(None, &given.face, b"glyphs");
        let owners = Owners::new(None);
        let (map, give) = (
            |path: &Path| owners.map(path),
            |path: &Path, owner| owners.give(path, owner),
        );
        let mut out = Vec::new();
        super::done(
            &arguments(&[&given.fonts.to_string_lossy(), "/dev/vda2"]),
            &halves(&given, (&map, &give), &|argv| kernel.run(argv)),
            &mut out,
        )
        .expect("every half");
        let place = given
            .run
            .join(format!("atomos-testd-mapping-{}", std::process::id()));
        let at = place.join("mounted");
        let laid = at.join(given.face.strip_prefix("/").expect("absolute"));
        assert_eq!(
            String::from_utf8(out).expect("text"),
            format!(
                "recorded {}: the device 0:27, which only {} can change\n\
                 mapped {}: 6 bytes of the verified layer, as a read gives them\n\
                 mapped {}: 12 bytes copied up by root, as they were; read once the file was \
                 user 65534's, refused a mapping\n\
                 read {}: 6 bytes of a squashfs on another device, refused a mapping\n",
                given.record.display(),
                given.owner,
                given.face.display(),
                given.later.display(),
                laid.display()
            )
        );
        assert_eq!(
            *kernel.calls.borrow(),
            [
                format!(
                    "mount --read-only -t squashfs -o loop /dev/vda2 {}",
                    at.display()
                ),
                format!("umount {}", at.display()),
            ]
        );
        assert_eq!(std::fs::read_dir(&given.run).expect("listed").count(), 0);
    }

    /// Verifies: SC-20. Technique: fault-injection. Oracle: specification.
    ///
    /// Each way a half fails is said: no arguments, no face, one face and
    /// none left to copy up, a mapped half that fails -- with what the
    /// halves that held found -- a mount refused or not run, an unmount
    /// refused, a file of other bytes, a file system of another kind, and
    /// a directory nothing can be written to; where several fail, the
    /// first is said, and where every half fails, it alone. Whatever
    /// happened, nothing is left behind but what could not be unmounted.
    #[test]
    fn every_way_a_half_fails_is_said_and_undone() {
        let given = given();
        let words = arguments(&[&given.fonts.to_string_lossy(), "/dev/vda2"]);
        let (run, kind) = (given.run.as_path(), kind_of(&given.run));
        let owners = Owners::new(None);
        let (mapped, give) = (
            |path: &Path| owners.map(path),
            |path: &Path, owner| owners.give(path, owner),
        );
        let stand_ins: (Map<'_>, Give<'_>) = (&mapped, &give);
        let real: (Map<'_>, Give<'_>) = (&super::of_the_root, &give);
        let kernel = Kernel::new(None, &given.face, b"glyphs");
        let unasked: Mounting<'_> = &|_| panic!("mounted without a face");
        assert!(matches!(
            super::done(&[], &halves(&given, stand_ins, unasked), Vec::new()),
            Err(Error::Usage)
        ));
        let empty = arguments(&[&run.to_string_lossy(), "/dev/vda2"]);
        assert!(matches!(
            super::done(&empty, &halves(&given, stand_ins, unasked), Vec::new()),
            Err(Error::Empty(_))
        ));
        let error = super::done(
            &words,
            &halves(&given, real, &|argv| kernel.run(argv)),
            Vec::new(),
        )
        .expect_err("the mapped half failed");
        let said = atomos_error::said(&error);
        assert!(
            said.starts_with(&format!("{} was not mapped", given.face.display()))
                && said.contains("; the other halves held: recorded "),
            "{said}"
        );
        let Error::Half { failed, held } = error else {
            panic!("the mapped half failed alone: {said}");
        };
        let held: Vec<&str> = held.split("; ").collect();
        assert!(
            matches!(held.as_slice(), [recorded, foreign]
                if recorded.starts_with("recorded ")
                    && foreign.ends_with("of a squashfs on another device, refused a mapping")),
            "{held:?}"
        );
        assert!(matches!(*failed, Error::Unmapped(..)));
        std::fs::remove_file(&given.later).expect("removed");
        assert!(matches!(
            super::done(&words, &halves(&given, stand_ins, &|argv| kernel.run(argv)), Vec::new()),
            Err(Error::Half { failed, .. }) if matches!(&*failed, Error::Lone(fonts) if *fonts == given.fonts)
        ));
        let refusing = Kernel::new(Some("mount"), &given.face, b"glyphs");
        assert!(matches!(
            super::done(&words, &halves(&given, stand_ins, &|argv| refusing.run(argv)), Vec::new()),
            Err(Error::Half { failed, .. }) if matches!(&*failed, Error::Lone(_))
        ));
        let missing = given.record.with_file_name("missing");
        let refused: Mounting<'_> = &|argv| refusing.run(argv);
        let lost = Halves {
            record: (&missing, given.owner),
            ..halves(&given, real, refused)
        };
        assert!(matches!(
            super::done(&words, &lost, Vec::new()),
            Err(Error::Unstated(..))
        ));
        let unrun: Mounting<'_> = &|_| Err("mount could not be run".to_owned());
        assert!(matches!(
            super::foreign(Path::new("/dev/vda2"), &given.face, (run, kind, unrun)),
            Err(Error::Unrun(said)) if said == "mount could not be run"
        ));
        assert!(matches!(
            super::foreign(Path::new("/dev/vda2"), &given.face, (run, kind, &|argv| refusing.run(argv))),
            Err(Error::Unmounted(said)) if said == "mount: refused"
        ));
        let other = Kernel::new(None, &given.face, b"other");
        assert!(matches!(
            super::foreign(
                Path::new("/dev/vda2"),
                &given.face,
                (run, kind, &|argv| other.run(argv))
            ),
            Err(Error::Unequal(_, 6, 5))
        ));
        assert!(matches!(
            super::foreign(Path::new("/dev/vda2"), &given.face, (run, SQUASHFS, &|argv| other.run(argv))),
            Err(Error::Elsewhere(_, found)) if found == kind
        ));
        assert_eq!(std::fs::read_dir(run).expect("listed").count(), 0);
        let unmounting = Kernel::new(Some("umount"), &given.face, b"glyphs");
        assert!(matches!(
            super::foreign(Path::new("/dev/vda2"), &given.face, (run, kind, &|argv| unmounting.run(argv))),
            Err(Error::Stuck(_, said)) if said == "umount: refused"
        ));
        assert!(matches!(
            super::foreign(Path::new("/dev/vda2"), &given.face, (Path::new("/proc/nowhere"), kind, unasked)),
            Err(Error::Unmade(at, _)) if at.starts_with("/proc/nowhere")
        ));
    }

    /// Verifies: SC-20. Technique: fault-injection. Oracle: specification.
    ///
    /// The half that held still fails where what it made could not be
    /// taken away -- something left in its place -- and says what; and
    /// what every half found is written, or the failure to write it said.
    #[test]
    fn what_cannot_be_taken_away_or_said_fails_a_half_that_held() {
        let given = given();
        let kernel = Kernel::new(None, &given.face, b"glyphs");
        let stray = |argv: &[&str]| {
            let ran = kernel.run(argv);
            if argv.first() == Some(&"umount") {
                let at = Path::new(argv.last().copied().unwrap_or_default());
                std::fs::write(at.join("stray"), b"").expect("written");
            }
            ran
        };
        let kind = kind_of(&given.run);
        assert!(matches!(
            super::foreign(Path::new("/dev/vda2"), &given.face, (&given.run, kind, &stray)),
            Err(Error::Kept(at, _)) if at.ends_with("mounted")
        ));
        let elsewhere = tempfile::tempdir().expect("a test's directory");
        let words = arguments(&[&given.fonts.to_string_lossy(), "/dev/vda2"]);
        let full = std::fs::File::options()
            .write(true)
            .open("/dev/full")
            .expect("the full device");
        let mounting: Mounting<'_> = &|argv| kernel.run(argv);
        let owners = Owners::new(None);
        let (map, give) = (
            |path: &Path| owners.map(path),
            |path: &Path, owner| owners.give(path, owner),
        );
        let unsaid = Halves {
            mount: (elsewhere.path(), kind_of(elsewhere.path()), mounting),
            ..halves(&given, (&map, &give), mounting)
        };
        assert!(matches!(
            super::done(&words, &unsaid, full),
            Err(Error::Unsaid(_))
        ));
    }

    /// Verifies: SC-20. Technique: decision-table. Oracle: specification.
    ///
    /// The read half holds only where the file was refused as one off the
    /// verified layer, and the copied-up half's file of another owner only
    /// where refused as one another than root may write: a file mapped
    /// fails them, and so does a refusal for another reason -- not opened,
    /// no regular file, or the other half's refusal. A file whose file system cannot be asked fails before it is
    /// opened, and one whose original cannot be read fails too.
    #[test]
    fn a_foreign_or_copied_file_holds_only_where_refused_as_off_the_verified_layer() {
        let path = Path::new("/run/foreign");
        assert!(super::judged(path, Err(mapping::Error::Unverified { device: 0x0700 })).is_ok());
        assert!(matches!(
            super::judged(path, Ok(())),
            Err(Error::Mapped(mapped, said)) if mapped == path && said.contains("No such file")
        ));
        let here = Path::new("/proc/self/exe");
        let status = std::fs::metadata(here).expect("its status");
        assert!(matches!(
            super::judged(here, Ok(())),
            Err(Error::Mapped(_, said)) if said == format!(
                "the device {}:{} and the inode {}",
                fs::major(status.dev()),
                fs::minor(status.dev()),
                status.ino()
            )
        ));
        assert!(matches!(
            super::judged(path, Err(mapping::Error::Unopened(Errno::NOENT))),
            Err(Error::Otherwise(..))
        ));
        let irregular = mapping::Error::Irregular {
            // A directory's type bits, `S_IFDIR`.
            found: 0o040_000,
        };
        assert!(matches!(
            super::judged(path, Err(irregular)),
            Err(Error::Otherwise(..))
        ));
        let writable = mapping::Error::Writable {
            owner: NOBODY,
            mode: 0o100_644,
        };
        assert!(matches!(
            super::judged(path, Err(writable)),
            Err(Error::Otherwise(..))
        ));
        assert!(super::refused_as(path, Err(writable), super::writable).is_ok());
        assert!(matches!(
            super::refused_as(
                path,
                Err(mapping::Error::Unverified { device: 7 }),
                super::writable
            ),
            Err(Error::Otherwise(..))
        ));
        let given = given();
        assert!(matches!(
            super::refused(&given.fonts.join("missing"), &given.face, SQUASHFS),
            Err(Error::Unasked(_, Errno::NOENT))
        ));
        let kind = kind_of(&given.fonts);
        assert!(matches!(
            super::refused(&given.face, &given.fonts.join("missing"), kind),
            Err(Error::Unread(missing, _)) if missing.ends_with("missing")
        ));
    }

    /// Verifies: SC-20. Technique: partition. Oracle: specification.
    ///
    /// squashfs is known to `statfs(2)` by its superblock's magic, `hsqs`,
    /// read as a little-endian number; `mount` itself is asked for what it
    /// ran, in the C locale; and the verb says how it is called without its
    /// two arguments.
    #[test]
    fn squashfs_s_kind_mount_s_locale_and_the_verb_s_words() {
        assert_eq!(i64::from(u32::from_le_bytes(*b"hsqs")), SQUASHFS);
        assert_eq!(
            super::mount(&["sh", "-c", "echo said >&2; exit 3"]),
            Ok((false, "said".to_owned()))
        );
        assert_eq!(
            super::mount(&["sh", "-c", "echo \"$LC_ALL\""]),
            Ok((true, "C".to_owned()))
        );
        assert_eq!(super::ROOT, 0);
        assert_eq!(super::NOBODY, 65_534);
        assert_eq!(super::WRITTEN_BY_OTHERS, 0o022);
        assert_eq!(
            super::asked(&arguments(&["a"]), Vec::new()),
            Err("mapping <directory> <partition>".to_owned())
        );
    }
}

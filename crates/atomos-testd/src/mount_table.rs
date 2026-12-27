// SPDX-License-Identifier: Apache-2.0

//! `mounts-held` and `nothing-raised` (docs/boot/testd.md): the machine's
//! table of mounts, read against the kernel's -- every mount held to the
//! first row that holds for it -- and, at a place a person or a service
//! writes, what the kernel answers a set-ID program and a device node made
//! there: never what a mount's options say, but what a file made there
//! does. The table is atomos-config's (`MACHINE_MOUNTS`), handed in the
//! claim's fields; the kernel's is read by its one parser (`atomos_mounts`).
//! Both claims are broken by the mount the place is on given set-ID files
//! and device nodes again ([`unconfined`]).

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_error::said;
use atomos_mounts::{Mount, Reach};
use atomos_syscall::fs::{FileType, Mode, OFlags};
use atomos_syscall::mount::MountFlags;
use atomos_syscall_process::Errno;

use crate::answer::{Answer, PATIENCE, value};

/// The kind of the claim of the machine's table.
pub(crate) const HELD: &str = "mounts-held";

/// The kind of the claim of what a place raises.
pub(crate) const RAISED: &str = "nothing-raised";

/// Where the table's claim is broken: the persons' homes, a mount of its
/// own on every machine, which atomos-init binds before anything runs.
pub(crate) const HOMES: &str = "/home";

/// Who the set-ID program is given to: `nobody` and `nogroup`, whom no
/// process of the daemon's is.
const NOBODY: (u32, u32) = (65_534, 65_534);

/// The program laid set-ID: one that says the effective ids it runs with
/// (`id -u`, `id -g`), coreutils', which every image has.
const IDS: &str = "/usr/bin/id";

/// The device whose numbers the node is made with: one that any process
/// may open, so that only the mount can refuse it.
const DEVICE: &str = "/dev/null";

/// The mount's own options a remount of `MS_REMOUNT` with `MS_BIND` sets
/// whole, and the flags of `mount(2)` they are, in the order the kernel
/// writes them: every one of them is kept or given back, never dropped.
const FLAGS: [(&str, MountFlags); 5] = [
    ("ro", MountFlags::RDONLY),
    ("nosuid", MountFlags::NOSUID),
    ("nodev", MountFlags::NODEV),
    ("noexec", MountFlags::NOEXEC),
    ("nosymfollow", MountFlags::NOSYMFOLLOW),
];

/// `mounts-held` with its rows, `nothing-raised` with its place: none for
/// another kind.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (HELD, rows) => Some(
            rows_of(rows)
                .and_then(|rows| {
                    let table = atomos_mounts::table().map_err(|error| said(&error))?;
                    Ok(judged(&table, &rows))
                })
                .unwrap_or_else(Answer::Failed),
        ),
        (RAISED, [place]) => Some(tried_against(Path::new(place), Path::new(DEVICE))),
        _ => None,
    }
}

/// One row of the machine's table, as the claim writes it.
#[derive(Debug, PartialEq, Eq)]
struct Row<'a> {
    place: &'a Path,
    reach: Reach,
    kind: Option<&'a str>,
    options: Vec<&'a str>,
}

/// The rows the fields write, four fields each: why not, where they are
/// none, a row is cut short, or a reach is no word of one.
fn rows_of<'a>(fields: &[&'a str]) -> Result<Vec<Row<'a>>, String> {
    let (rows, rest) = fields.as_chunks::<4>();
    if !rest.is_empty() || rows.is_empty() {
        return Err(format!(
            "the table's rows are four fields each, and {} fields are no rows",
            fields.len()
        ));
    }
    rows.iter()
        .map(|&[place, reach, kind, options]| {
            Ok(Row {
                place: Path::new(place),
                reach: Reach::read(reach)
                    .ok_or_else(|| format!("{reach:?} is no reach of a row"))?,
                kind: (kind != "-").then_some(kind),
                options: options.split(',').filter(|option| *option != "-").collect(),
            })
        })
        .collect()
}

/// Every mount of `table` held to the first of `rows` that holds for it:
/// each named that no row holds for or that lacks an option its row says,
/// all of them; otherwise each mount with its options, what it held by.
fn judged(table: &[Mount], rows: &[Row<'_>]) -> Answer {
    let mut faults = Vec::new();
    for mount in table {
        let named = format!(
            "{} ({}, {})",
            mount.point.display(),
            mount.kind,
            mount.options.join(",")
        );
        let row = rows
            .iter()
            .find(|row| mount.held_by(row.place, row.reach, row.kind));
        match row {
            None => faults.push(format!("{named}: no row of the table holds for it")),
            Some(row) => {
                let lacking: Vec<&str> = row
                    .options
                    .iter()
                    .copied()
                    .filter(|option| !mount.has(option))
                    .collect();
                if !lacking.is_empty() {
                    faults.push(format!(
                        "{named} is not {}, as the row of {} says",
                        lacking.join(","),
                        row.place.display()
                    ));
                }
            }
        }
    }
    if faults.is_empty() {
        Answer::Ok(value(
            table
                .iter()
                .map(|mount| format!("{} {}", mount.point.display(), mount.options.join(",")))
                .collect::<Vec<_>>()
                .join("\n"),
        ))
    } else {
        Answer::Failed(faults.join("; "))
    }
}

/// The node made at a place and opened: a device of `/dev/null`'s numbers
/// on a machine; a test's own kind and mode where a test makes none. And
/// the file opened first as the node is, beside it, to show that a refusal
/// of the node is the mount's: the device itself on a machine.
#[derive(Debug, Clone)]
struct Node {
    kind: FileType,
    mode: u32,
    device: u64,
    control: PathBuf,
}

impl Node {
    /// A character device of `device`'s numbers, readable by all -- what
    /// only a `nodev` mount refuses to open -- beside the device itself.
    fn like(device: &Path) -> Result<Self, std::io::Error> {
        use std::os::unix::fs::MetadataExt as _;
        Ok(Self {
            kind: FileType::CharacterDevice,
            mode: 0o666,
            device: std::fs::metadata(device)?.rdev(),
            control: device.to_path_buf(),
        })
    }
}

/// At `place`, a set-ID program of `nobody`'s run and a node of `device`'s
/// numbers made and opened.
fn tried_against(place: &Path, device: &Path) -> Answer {
    match Node::like(device) {
        Ok(node) => tried(place, Path::new(IDS), NOBODY, &node),
        Err(error) => Answer::Failed(format!(
            "{}'s numbers could not be read: {}",
            device.display(),
            said(&error)
        )),
    }
}

/// At `place`, a copy of `ids` made a set-ID program of `owner`'s and run,
/// and a `node` made and opened, in a directory of the daemon's own taken
/// away after.
fn tried(place: &Path, ids: &Path, owner: (u32, u32), node: &Node) -> Answer {
    let directory = place.join(format!(".atomos-testd-tried-{}", std::process::id()));
    if let Err(error) = std::fs::create_dir(&directory) {
        return Answer::Failed(format!(
            "{} could not be made: {}",
            directory.display(),
            said(&error)
        ));
    }
    let answer = within(place, &directory, (ids, owner), node);
    cleaned(answer, &directory, std::fs::remove_dir_all(&directory))
}

/// `answer`, where `directory` was taken away; a failure that says what
/// was left where it was not.
fn cleaned(answer: Answer, directory: &Path, removed: Result<(), std::io::Error>) -> Answer {
    match removed {
        Ok(()) => answer,
        Err(error) => Answer::Failed(format!(
            "{} could not be taken away, and is left: {}",
            directory.display(),
            said(&error)
        )),
    }
}

/// What `place`'s mount answered, tried in `directory` there.
fn within(
    place: &Path,
    directory: &Path,
    (ids, owner): (&Path, (u32, u32)),
    node: &Node,
) -> Answer {
    let program = directory.join("ids");
    if let Err(error) = laid(ids, &program, owner) {
        return Answer::Failed(format!(
            "a set-ID program could not be laid at {}: {}",
            program.display(),
            said(&error)
        ));
    }
    let ran = ["-u", "-g"].map(|which| {
        crate::answer::ran_once(&[&program.to_string_lossy(), which], PATIENCE)
            .map_err(String::from)
            .and_then(|ran| {
                ran.worked
                    .then(|| ran.printed.trim().to_owned())
                    .ok_or_else(|| ran.said.trim().to_owned())
            })
    });
    let at = directory.join("node");
    let opened = |path: &Path| {
        atomos_syscall::fs::open(path, OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty()).map(drop)
    };
    let made = atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &at,
        node.kind,
        Mode::from_raw_mode(node.mode),
        node.device,
    );
    raised(
        place,
        &Tried {
            own: (
                atomos_syscall::process::geteuid().as_raw(),
                atomos_syscall::process::getegid().as_raw(),
            ),
            bound: atomos_syscall::thread::no_new_privs(),
            ran,
            control: opened(&node.control),
            opened: made.and_then(|()| opened(&at)),
        },
    )
}

/// The program that copies `ids`: GNU coreutils' `install(1)`, at the path
/// Debian installs it.
const INSTALL: &str = "/usr/bin/install";

/// `ids` copied to `program`, given to `owner` and made set-user-ID and
/// set-group-ID -- in that order, as a change of owner takes both bits.
///
/// Copied by a process of its own, `install -T`, never through a
/// descriptor of the daemon's: a program another thread of the daemon
/// starts carries a copy of each descriptor the daemon holds from its fork
/// until its exec (rust-lang/rust#114554), and the kernel refuses to run a
/// file any process holds open for writing -- the copy would then be
/// refused as busy (ETXTBSY), a failure of the daemon's moment, not the
/// mount's answer (2 of 6 runs of its test). The writer holds the file
/// alone and has ended before this runs it, whatever the other threads do
/// (`atomos_testkit::executable` says the same of a test's files).
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the program the daemon just copied, given its owner and its set-user-ID bits"
)]
fn laid(ids: &Path, program: &Path, (user, group): (u32, u32)) -> Result<(), std::io::Error> {
    let copy = [
        INSTALL,
        "-T",
        &ids.to_string_lossy(),
        &program.to_string_lossy(),
    ];
    let copied = crate::answer::ran_once(&copy, PATIENCE)
        .map_err(|unran| std::io::Error::other(String::from(unran)))?;
    if !copied.worked {
        return Err(std::io::Error::other(copied.said.trim().to_owned()));
    }
    std::os::unix::fs::chown(program, Some(user), Some(group))?;
    std::fs::set_permissions(program, std::fs::Permissions::from_mode(0o6755))
}

/// What a try at a place found.
struct Tried {
    /// The effective user and group of the daemon that tried.
    own: (u32, u32),
    /// Whether it runs under `no_new_privs`, where no set-ID bit raises
    /// anything anywhere.
    bound: Result<bool, Errno>,
    /// The user and the group the set-ID program said, or why it did not.
    ran: [Result<String, String>; 2],
    /// The node's control, opened as the node is.
    control: Result<(), Errno>,
    /// The node, made and opened.
    opened: Result<(), Errno>,
}

/// What a place raised, judged: the set-ID program ran as the daemon that
/// started it, which no `no_new_privs` made so, and the node was refused as
/// a `nodev` mount refuses it, where its control opened. Each fault said.
fn raised(place: &Path, tried: &Tried) -> Answer {
    let at = place.display();
    let mut faults = Vec::new();
    match tried.bound {
        Ok(false) => {}
        Ok(true) => faults.push(format!(
            "the daemon runs under no_new_privs, where no set-ID bit raises anything: the \
             program at {at} says nothing of its mount"
        )),
        Err(errno) => faults.push(format!(
            "whether the daemon runs under no_new_privs is not known: {}",
            said(&errno)
        )),
    }
    let [user, group] = &tried.ran;
    for (ran, own, what) in [(user, tried.own.0, "user"), (group, tried.own.1, "group")] {
        match ran {
            Ok(id) if *id == own.to_string() => {}
            Ok(id) => faults.push(format!(
                "a set-ID program at {at} ran as {what} {id}, not its caller's {own}: the mount \
                 honours the bit"
            )),
            Err(why) => faults.push(format!(
                "the set-ID program at {at} did not say its {what}: {why}"
            )),
        }
    }
    match (tried.control, tried.opened) {
        (Ok(()), Err(errno)) if errno == Errno::ACCESS => {}
        (Err(errno), _) => faults.push(format!(
            "the node's device itself did not open, so a refusal at {at} says nothing: {}",
            said(&errno)
        )),
        (Ok(()), Ok(())) => faults.push(format!(
            "a device node made at {at} opened: the mount honours device nodes"
        )),
        (Ok(()), Err(errno)) => faults.push(format!(
            "a device node at {at} was not made and opened: {}",
            said(&errno)
        )),
    }
    if faults.is_empty() {
        Answer::Ok(value(format!(
            "at {at}, a set-ID program of another's ran as its caller and a device node was \
             refused"
        )))
    } else {
        Answer::Failed(faults.join("; "))
    }
}

/// The mount `place` is on, given set-ID files and device nodes again, its
/// other options kept: how both claims are broken. What puts it back.
pub(crate) fn unconfined(place: &Path) -> Result<Remounted, String> {
    let table = atomos_mounts::table().map_err(|error| said(&error))?;
    unconfined_in(&table, place)
}

/// [`unconfined`], the mount found in `table`: the one the place is on once
/// every link on its way is followed, as a file made there is.
fn unconfined_in(table: &[Mount], place: &Path) -> Result<Remounted, String> {
    let place = std::fs::canonicalize(place)
        .map_err(|error| format!("{} is not there: {}", place.display(), said(&error)))?;
    let mount = atomos_mounts::holding(table, &place)
        .ok_or_else(|| format!("no mount holds {}", place.display()))?;
    let was = Remounted {
        point: mount.point.clone(),
        flags: flags_of(mount),
    };
    remounted(
        &was.point,
        was.flags - MountFlags::NOSUID - MountFlags::NODEV,
    )
    .map(|()| was)
}

/// A mount as it was before [`unconfined`]: its place and its flags.
#[derive(Debug)]
pub(crate) struct Remounted {
    point: PathBuf,
    flags: MountFlags,
}

impl Remounted {
    /// The mount at `point` as it had `flags`: a test's, which may remount
    /// nothing.
    #[cfg(test)]
    pub(crate) fn of(point: PathBuf, flags: MountFlags) -> Self {
        Self { point, flags }
    }

    /// The mount given back the flags it had.
    pub(crate) fn put_back(self) -> Result<(), String> {
        remounted(&self.point, self.flags)
    }
}

/// The flags of [`FLAGS`] `mount` has among its own options.
fn flags_of(mount: &Mount) -> MountFlags {
    FLAGS
        .iter()
        .filter(|(option, _)| mount.has(option))
        .fold(MountFlags::empty(), |flags, (_, flag)| flags | *flag)
}

/// The mount at `point` given `flags` and no others of [`FLAGS`].
fn remounted(point: &Path, flags: MountFlags) -> Result<(), String> {
    atomos_syscall::mount::mount_remount_bind(point, flags).map_err(|errno| {
        format!(
            "{} could not be remounted: {}",
            point.display(),
            said(&errno)
        )
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_syscall::fs::FileType;
    use atomos_syscall::mount::MountFlags;
    use atomos_syscall_process::Errno;

    use super::{
        HELD, IDS, Node, RAISED, Remounted, Row, Tried, about, cleaned, flags_of, judged, raised,
        rows_of, tried, tried_against, unconfined, unconfined_in,
    };
    use crate::answer::Answer;

    /// A machine's table: the root, a home on a dataset, a device file
    /// system and a trigger.
    const TABLE: &[u8] = b"22 1 0:5 / / rw,nosuid,nodev,relatime - overlay overlay rw\n\
                           23 22 0:6 / /dev rw,nosuid - devtmpfs udev rw\n\
                           24 22 0:7 / /home/ada rw,nosuid,nodev - zfs tank/home/ada rw\n\
                           25 22 0:8 / /proc/sys/fs/binfmt_misc rw,relatime - autofs systemd-1 rw\n";

    /// The machine's table as atomos-config writes it, in short.
    const FIELDS: &[&str] = &[
        "/dev",
        "at",
        "devtmpfs",
        "nosuid",
        "/",
        "beneath",
        "autofs",
        "-",
        "/",
        "beneath",
        "-",
        "nosuid,nodev",
    ];

    fn table(written: &[u8]) -> Vec<atomos_mounts::Mount> {
        atomos_mounts::read(written).expect("a table")
    }

    fn rows() -> Vec<Row<'static>> {
        rows_of(FIELDS).expect("rows")
    }

    /// Verifies: REQ-STORAGE-350. Technique: partition, syntax. Oracle: specification.
    /// The rows are read four fields each, `-` leaving a type or the
    /// options open, as atomos-config's writer writes them; each
    /// malformed shape refused.
    #[test]
    fn the_table_s_rows_are_read_four_fields_each() {
        let rows = rows();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].kind, Some("devtmpfs"));
        assert_eq!(rows[1].options, Vec::<&str>::new());
        assert_eq!(rows[2].kind, None);
        assert_eq!(rows[2].options, ["nosuid", "nodev"]);
        for (fields, expected) in [
            (&[][..], "0 fields are no rows"),
            (&["/", "at", "-"][..], "3 fields are no rows"),
            (&["/", "below", "-", "-"][..], "\"below\" is no reach"),
        ] {
            let why = rows_of(fields).expect_err("no rows");
            assert!(why.contains(expected), "{why}");
        }
    }

    /// Verifies: REQ-STORAGE-350. Technique: partition, fault-injection. Oracle: specification.
    /// Every mount is held to the first row that holds for it by place and
    /// type, and the claim holds only where each has every option of its
    /// row: a root that honours set-ID files fails it, and a mount no row
    /// holds for, each fault named.
    #[test]
    fn every_mount_is_held_to_the_first_row_that_holds_for_it() {
        let Answer::Ok(held) = judged(&table(TABLE), &rows()) else {
            panic!("held");
        };
        assert!(format!("{held:?}").contains("/home/ada"), "{held:?}");
        let unconfined = table(b"22 1 0:5 / / rw,relatime - overlay overlay rw\n");
        let Answer::Failed(why) = judged(&unconfined, &rows()) else {
            panic!("a root that honours set-ID files holds nothing");
        };
        assert_eq!(
            why,
            "/ (overlay, rw,relatime) is not nosuid,nodev, as the row of / says"
        );
        let Answer::Failed(why) = judged(&table(TABLE), &rows()[..1]) else {
            panic!("a mount no row holds for");
        };
        assert!(
            why.starts_with("/ (overlay, rw,nosuid,nodev,relatime): no row of the table holds"),
            "{why}"
        );
        assert!(why.contains("; /home/ada (zfs"), "every fault named: {why}");
    }

    /// Verifies: REQ-STORAGE-350. Technique: partition. Oracle: specification.
    /// Each kind is answered -- the table from the kernel's table of this
    /// process, a malformed claim refused before it, a place that is not
    /// there said -- and another kind left to its own reader.
    #[test]
    fn the_kinds_are_answered_and_others_left() {
        assert!(matches!(about(HELD, &[]), Some(Answer::Failed(_))));
        // This process's table holds to no row: none holds for it.
        let Some(Answer::Failed(why)) = about(HELD, &["/nowhere", "at", "-", "-"]) else {
            panic!("a table no row holds for");
        };
        assert!(why.contains("no row of the table holds for it"), "{why}");
        let Some(Answer::Failed(why)) = about(RAISED, &["/atomos-testd-no-such-place"]) else {
            panic!("no place");
        };
        assert!(why.contains("could not be made"), "{why}");
        let Answer::Failed(why) = tried_against(Path::new("/"), Path::new("/dev/no-such-device"))
        else {
            panic!("no device");
        };
        assert!(
            why.starts_with("/dev/no-such-device's numbers could not be read"),
            "{why}"
        );
        assert!(about("mount-option", &[]).is_none());
    }

    /// Verifies: REQ-STORAGE-350. Technique: scenario. Oracle: observation.
    /// The place is tried in a directory of the daemon's own, taken away
    /// after, and the answer is what the kernel said of the program and the
    /// node -- tried as a test may: the program the test's own, a named
    /// pipe none but root may open in the node's place, the place itself its
    /// control; and a program that fails, said as one. A test is never root and never under `no_new_privs` where
    /// the gates run it; where it is either, the answer says so.
    #[test]
    fn a_place_is_tried_in_a_directory_of_its_own_that_goes_after() {
        let place = tempfile::tempdir().expect("a place");
        let own = (
            atomos_syscall::process::geteuid().as_raw(),
            atomos_syscall::process::getegid().as_raw(),
        );
        let refused = Node {
            kind: FileType::Fifo,
            mode: 0,
            device: 0,
            control: place.path().to_path_buf(),
        };
        let bound = atomos_syscall::thread::no_new_privs().expect("asked");
        let root = atomos_syscall::process::geteuid().is_root();
        match (
            bound,
            root,
            tried(place.path(), Path::new(IDS), own, &refused),
        ) {
            (false, false, Answer::Ok(_)) => {}
            (true, false, Answer::Failed(why)) => {
                assert!(
                    why.starts_with("the daemon runs under no_new_privs"),
                    "{why}"
                );
                assert!(!why.contains("; "), "{why}");
            }
            (_, true, Answer::Failed(why)) => {
                assert!(
                    why.contains("opened: the mount honours device nodes"),
                    "{why}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            std::fs::read_dir(place.path()).expect("read").count(),
            0,
            "the try's directory is taken away"
        );
        let opened = Node {
            mode: 0o600,
            ..refused
        };
        let Answer::Failed(why) = tried(place.path(), Path::new(IDS), own, &opened) else {
            panic!("a node opened");
        };
        assert!(
            why.contains("opened: the mount honours device nodes"),
            "{why}"
        );
        let Answer::Failed(why) =
            tried(place.path(), Path::new(IDS), (u32::MAX - 1, own.1), &opened)
        else {
            panic!("a file given away");
        };
        assert!(
            why.contains("a set-ID program could not be laid") || root,
            "{why}"
        );
        let Answer::Failed(why) = tried(place.path(), Path::new("/usr/bin/false"), own, &opened)
        else {
            panic!("a program that said nothing");
        };
        assert!(why.contains("did not say its user: "), "{why}");
        assert!(why.contains("did not say its group: "), "{why}");
        let device = Node::like(Path::new("/dev/null")).expect("/dev/null");
        assert_eq!(device.kind, FileType::CharacterDevice);
        assert_eq!(device.control, Path::new("/dev/null"));
    }

    /// The try of a place that found everything as it should.
    fn found() -> Tried {
        Tried {
            own: (0, 0),
            bound: Ok(false),
            ran: [Ok("0".to_owned()), Ok("0".to_owned())],
            control: Ok(()),
            opened: Err(Errno::ACCESS),
        }
    }

    /// Verifies: REQ-STORAGE-350. Technique: decision-table. Oracle: specification.
    /// Each fault of a try is named, every one where several are: a bit
    /// honoured, a program that said nothing, `no_new_privs` set or not
    /// known, a node opened, a control refused, a node not made.
    #[test]
    fn every_fault_of_a_try_is_named() {
        let place = Path::new("/home");
        assert!(matches!(raised(place, &found()), Answer::Ok(_)));
        let failed = |tried: Tried| match raised(place, &tried) {
            Answer::Failed(why) => why,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            failed(Tried {
                ran: [Ok("65534".to_owned()), Ok("0".to_owned())],
                opened: Ok(()),
                ..found()
            }),
            "a set-ID program at /home ran as user 65534, not its caller's 0: the mount honours \
             the bit; a device node made at /home opened: the mount honours device nodes"
        );
        let why = failed(Tried {
            bound: Ok(true),
            ran: [Err("Permission denied".to_owned()), Ok("0".to_owned())],
            opened: Err(Errno::PERM),
            ..found()
        });
        assert!(
            why.starts_with("the daemon runs under no_new_privs"),
            "{why}"
        );
        assert!(
            why.contains("did not say its user: Permission denied"),
            "{why}"
        );
        assert!(why.contains("was not made and opened"), "{why}");
        let why = failed(Tried {
            bound: Err(Errno::INVAL),
            control: Err(Errno::ACCESS),
            ..found()
        });
        assert!(why.starts_with("whether the daemon runs under no_new_privs is not known"));
        assert!(
            why.contains("the node's device itself did not open"),
            "{why}"
        );
        let left = cleaned(
            Answer::Failed(String::new()),
            place,
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
        );
        assert!(
            matches!(left, Answer::Failed(why) if why.starts_with("/home could not be taken away")),
        );
    }

    /// Verifies: REQ-STORAGE-350. Technique: partition, fault-injection. Oracle: specification.
    /// The breaker keeps every other option a remount sets whole, finds the
    /// mount by the place with its links followed, and gives back what the
    /// mount had -- tried where nothing can be remounted: a directory that
    /// is no mount's top, which the kernel refuses even root (`EINVAL`).
    #[test]
    fn the_breaker_keeps_the_mount_s_other_options_and_puts_back_what_it_had() {
        let read =
            table(b"22 1 0:5 / / ro,nosuid,nodev,noexec,nosymfollow,relatime - squashfs x ro\n");
        assert_eq!(
            flags_of(&read[0]),
            MountFlags::RDONLY
                | MountFlags::NOSUID
                | MountFlags::NODEV
                | MountFlags::NOEXEC
                | MountFlags::NOSYMFOLLOW
        );
        let place = tempfile::tempdir().expect("a place");
        let canonical = std::fs::canonicalize(place.path()).expect("canonical");
        let below = canonical.join("below");
        std::fs::create_dir(&below).expect("made");
        let linked = canonical.join("linked");
        std::os::unix::fs::symlink(&below, &linked).expect("linked");
        // The test's own table: its directory a mount, which the kernel
        // knows it is not.
        let written = format!(
            "22 1 0:5 / / rw - overlay overlay rw\n30 22 0:9 / {} rw,nosuid - tmpfs t rw\n",
            below.display()
        );
        let why = unconfined_in(&table(written.as_bytes()), &linked).expect_err("not a mount");
        assert!(
            why.starts_with(&format!("{} could not be remounted", below.display())),
            "{why}"
        );
        let why = unconfined_in(&table(TABLE), &canonical.join("absent")).expect_err("absent");
        assert!(why.contains("is not there"), "{why}");
        let unheld = unconfined_in(&table(written.as_bytes())[1..], Path::new("/")).expect_err("");
        assert_eq!(unheld, "no mount holds /");
        assert!(unconfined(Path::new("relative-and-not-there")).is_err());
        let was = Remounted::of(PathBuf::from(&below), MountFlags::NOSUID);
        assert!(was.put_back().is_err());
    }
}

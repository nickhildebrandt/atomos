// SPDX-License-Identifier: Apache-2.0

//! The files an operator's test places (roadmap M3.151, decision 0277 §4):
//! each copied into place just before the test is asked, and removed after
//! it -- whatever the answer, a failure and a timed-out command alike.
//!
//! `atomos test` lays each file in the test's layer below the daemon's own
//! directory, [`atomos_test_world::FIXTURES`], at the path it is placed at
//! and with the mode it is placed with; the world names which test places
//! it and for whom ([`atomos_test_world::Kind::Fixture`]). None is laid over
//! the root at boot: a pool's dataset mounted at the place's directory
//! after the root was laid would hide it, and a file there from the first
//! moment would be there for every other claim too.
//!
//! A place that is taken fails the test, and nothing is overwritten: what is
//! there is the machine's, and a test that deleted it afterwards would leave
//! the machine other than it found it. The place is walked from the root a
//! directory at a time, by descriptors, never through a link
//! (`RESOLVE_NO_SYMLINKS`): a link anywhere on the way is a place taken, and
//! nothing renamed on the way meanwhile moves the file elsewhere. The file
//! is written by the one replacement (CONTRIBUTING.md §5d rule 52) --
//! unnamed (`O_TMPFILE`), given its owner and mode, synced -- and only then
//! linked at its place, which fails where something is there by then: what
//! watches the place sees it whole, or not at all. Directories missing above
//! the place are made, root's, `0755`, and removed again where they are
//! empty once the file is gone. What is removed is the file placed, by its
//! device and inode: one the test's command put there in its stead is the
//! machine's, and is left. And each removal is made to last, its directory
//! synchronised: a file system may make a file lasting as it is linked --
//! OpenZFS waits for its transaction group to be written for one linked
//! from `O_TMPFILE` -- and a machine reset just after the test, as a
//! disturbance resets it, would otherwise find the file again.

use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::AsFd as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_error::said;
use atomos_syscall::fs::{
    AtFlags, CWD, Mode, OFlags, ResolveFlags, mkdirat, openat, openat2, statat, unlinkat,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{
    Attributes, Existing, Name, Owner, Permissions, Replacement, STAGING_PREFIX, directory_synced,
};
use atomos_user_database::Database;

use crate::answer::Answer;
use crate::claim::Claim;

/// A file a test places, as the world names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fixture {
    /// The test's claim.
    claim: String,
    /// The absolute path it is placed at.
    to: String,
    /// Its owner, by name.
    owner: String,
}

/// The files of the world `world`, each with its test: every `fixture`
/// line, the other kinds passed over.
///
/// # Errors
///
/// What [`atomos_test_world::read`] says of a world that is not one.
pub(crate) fn read(world: &str) -> Result<Vec<Fixture>, String> {
    let lines = atomos_test_world::read(world).map_err(|error| said(&error))?;
    Ok(lines
        .into_iter()
        .filter(|line| line.kind == atomos_test_world::Kind::Fixture)
        .map(|line| {
            // The claim, the place, the mode, the owner: as many as the
            // reader let through.
            let mut fields = line.fields.into_iter();
            let (claim, to) = (fields.next(), fields.next());
            Fixture {
                claim: claim.unwrap_or_default(),
                to: to.unwrap_or_default(),
                owner: fields.nth(1).unwrap_or_default(),
            }
        })
        .collect())
}

/// What places the tests' files: the files, where `root`'s file system
/// keeps them -- or why the world that names them could not be read --
/// and where each is laid before it is placed.
pub(crate) struct Placing {
    /// The files, or why there are none to know of.
    fixtures: Result<Vec<Fixture>, String>,
    /// The directory the test's layer lays them below.
    layer: PathBuf,
    /// The root they are placed in: `/` on the machine.
    root: PathBuf,
    /// The user database a file's owner and group are found in: the
    /// machine's (decision 0317).
    accounts: Database,
}

/// The way from the root to the directory a file is placed in, held open:
/// what removing the file walks again, without looking a name up anew.
struct Way {
    /// The root.
    root: File,
    /// Each directory below it on the way, by its name in the one above, the
    /// file's own last.
    below: Vec<(String, File)>,
    /// How many of the directories at the end of `below` were made for the
    /// file.
    made: usize,
}

impl Way {
    /// The directory the file is placed in: the last on the way.
    fn directory(&self) -> &File {
        self.below
            .last()
            .map_or(&self.root, |(_, directory)| directory)
    }

    /// The directories made for the file removed, the deepest first, each
    /// where it is empty -- one something else was written in meanwhile is
    /// kept -- and each removal made to last, its directory synchronised by
    /// the one directory sync (CONTRIBUTING.md §5d rule 52).
    fn unmade(&self) {
        let parents = std::iter::once(&self.root).chain(self.below.iter().map(|(_, at)| at));
        let made: Vec<_> = parents
            .zip(&self.below)
            .skip(self.below.len() - self.made)
            .collect();
        for (parent, (name, _)) in made.into_iter().rev() {
            let _ = unlinkat(parent, name, AtFlags::REMOVEDIR)
                .map_err(std::io::Error::from)
                .and_then(|()| directory_synced(Name::directory(parent.as_fd())));
        }
    }
}

/// A file placed: where, the way to it, its name, and which file it is.
struct Placed {
    /// The place, as the world names it.
    to: String,
    /// The way to its directory.
    way: Way,
    /// Its name there.
    name: String,
    /// The file, by its device and inode.
    file: (u64, u64),
}

impl Placing {
    /// The machine's: the world the test's layer carries, its files below
    /// the daemon's directory, placed in `/`.
    fn on_the_machine() -> Self {
        Self::at(
            Path::new(atomos_test_world::WORLD),
            Path::new(atomos_test_world::FIXTURES),
            (Path::new("/"), Database::machine()),
        )
    }

    /// The files the world at `world` names, laid below `layer`, placed in
    /// `root`, owned as `accounts` names their owners: none where there is
    /// no world -- a machine no test was handed one for -- and none known,
    /// saying why, where it cannot be read.
    fn at(world: &Path, layer: &Path, (root, accounts): (&Path, Database)) -> Self {
        let fixtures = match std::fs::read_to_string(world) {
            Ok(text) => read(&text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(format!("{}: {}", world.display(), said(&error))),
        };
        Self::of(fixtures, layer, (root, accounts))
    }

    /// The files `fixtures`, laid below `layer`, placed in `root`, owned
    /// as `accounts` names their owners.
    pub(crate) fn of(
        fixtures: Result<Vec<Fixture>, String>,
        layer: &Path,
        (root, accounts): (&Path, Database),
    ) -> Self {
        Self {
            fixtures,
            layer: layer.to_owned(),
            root: root.to_owned(),
            accounts,
        }
    }

    /// `claim`, asked by `ask` with its test's files in place: each placed
    /// just before, and removed after, whatever the answer. A file that
    /// cannot be placed fails the test, which is then not asked; one that
    /// cannot be removed fails it too, as the machine is left other than
    /// the test found it -- said after what the test answered.
    pub(crate) fn about(&self, claim: &Claim, ask: impl FnOnce(&Claim) -> Answer) -> Answer {
        let placed = match self.place(claim) {
            Ok(placed) => placed,
            Err(why) => return Answer::Failed(why),
        };
        let answer = ask(claim);
        match (taken_away(claim, placed), answer) {
            (Ok(()), answer) => answer,
            // Its own failure first, failed as it failed.
            (Err(why), answer) if answer.fails() => {
                answer.reworded(|failed| and(failed.to_owned(), Err(why)))
            }
            (Err(why), _) => Answer::Failed(why),
        }
    }

    /// Every file `claim`'s test places, placed -- none for a claim that is
    /// no operator's test -- or why one could not be, those before it taken
    /// away again, and why they could not be where they could not.
    fn place(&self, claim: &Claim) -> Result<Vec<Placed>, String> {
        if !claim.operators() {
            return Ok(Vec::new());
        }
        let fixtures = self.fixtures.as_ref().map_err(|why| {
            format!("the files its tests place are not known: the world could not be read: {why}")
        })?;
        let mut placed = Vec::new();
        for fixture in fixtures.iter().filter(|fixture| fixture.claim == claim.id) {
            match self.placed(fixture) {
                Ok(one) => {
                    say(&format!("{}: placed {}", claim.id, fixture.to));
                    placed.push(one);
                }
                Err(why) => return Err(and(why, removed(placed))),
            }
        }
        Ok(placed)
    }

    /// `fixture` copied into place from the test's layer: its contents and
    /// mode as laid there, owned by its owner and root's group.
    fn placed(&self, fixture: &Fixture) -> Result<Placed, String> {
        let to = &fixture.to;
        let laid = self.layer.join(to.trim_start_matches('/'));
        // The file as laid, and its mode: one look at what was handed.
        let (mut source, mode) = File::open(&laid)
            .and_then(|file| {
                let mode = file.metadata()?.permissions().mode() & 0o7777;
                Ok((file, mode))
            })
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => format!(
                    "{to} was not handed to the test: atomos test lays a test's files from the \
                     project that names them, and this image was tested without it -- test the \
                     project"
                ),
                _ => format!("{}: {}", laid.display(), said(&error)),
            })?;
        let root = openat(
            CWD,
            &self.root,
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(|errno| format!("{}: {}", self.root.display(), said(&errno)))?;
        let (owner, group) = self.owner_and_group(&fixture.owner)?;
        let (way, name) = walked(root, to)?;
        match linked(&mut source, (&way, &name), (owner, group, mode), to) {
            Ok(file) => Ok(Placed {
                to: to.clone(),
                way,
                name,
                file,
            }),
            Err(why) => {
                way.unmade();
                Err(why)
            }
        }
    }

    /// The user ID of the account `name` and the ID of the group `root`,
    /// as the user database answers: every file a test places is root's
    /// group's.
    fn owner_and_group(&self, name: &str) -> Result<(u32, u32), String> {
        let asked = self
            .accounts
            .user_by_name(name)
            .and_then(|user| Ok((user, self.accounts.group_by_name("root")?)));
        match asked {
            Ok((Some(user), Some(group))) => Ok((user.uid, group.gid)),
            Ok((None, _)) => Err(format!("the user database names no account {name:?}")),
            Ok((Some(_), None)) => Err("the user database names no group \"root\"".to_owned()),
            Err(error) => Err(said(&error)),
        }
    }
}

/// The way from `root` to the directory `to` is placed in, walked a
/// name at a time and never through a link, the directories that were
/// not there made -- root's, `0755` -- and the file's name.
fn walked(root: File, to: &str) -> Result<(Way, String), String> {
    let names: Vec<&str> = to.split('/').filter(|name| !name.is_empty()).collect();
    let Some((name, directories)) = names.split_last() else {
        return Err(format!("{to:?} names no file to place"));
    };
    let mut way = Way {
        root,
        below: Vec::new(),
        made: 0,
    };
    for (index, directory) in directories.iter().enumerate() {
        match into(way.directory(), directory) {
            Ok((opened, making)) => {
                way.below.push(((*directory).to_owned(), opened));
                way.made += usize::from(making);
            }
            Err(errno) => {
                way.unmade();
                let on_the_way = format!("/{}", directories[..=index].join("/"));
                return Err(refused(errno, &on_the_way, to));
            }
        }
    }
    Ok((way, (*name).to_owned()))
}

/// The machine's placing: its world read once, as the daemon first asks.
static MACHINE: std::sync::LazyLock<Placing> = std::sync::LazyLock::new(Placing::on_the_machine);

/// [`asked`] in an asking of its own, and of a step's `journal` among a test's steps (decision 0277
/// §3) the unit's lines since the journal's end was `marked`, just before
/// the act the step follows -- where it was marked at all.
pub(crate) fn ask_since(claim: &Claim, marked: Option<&str>, say: &dyn Fn(&str)) -> Answer {
    MACHINE.about(claim, |claim| {
        asked_since(claim, marked, crate::journal::Asking::machine(), say)
    })
}

/// What [`ask_since`] asks of `claim`, a step's `journal` read as
/// `asking` says.
fn asked_since(
    claim: &Claim,
    marked: Option<&str>,
    asking: crate::journal::Asking<'_>,
    say: &dyn Fn(&str),
) -> Answer {
    let fields: Vec<&str> = claim.fields.iter().map(String::as_str).collect();
    marked
        .filter(|_| claim.a_step())
        .and_then(|cursor| {
            crate::journal::about_by(
                asking,
                &claim.kind,
                &fields,
                crate::journal::Since::Marked(cursor),
            )
        })
        .unwrap_or_else(|| crate::answer::about_saying(claim, say))
}

/// `claim` asked on the machine as [`crate::answer::asked`] asks it within
/// `asking`, with its test's files in place ([`Placing::about`]).
pub(crate) fn asked(claim: &Claim, asking: &crate::answer::Asking) -> Answer {
    MACHINE.about(claim, |claim| crate::answer::asked(claim, asking))
}

/// The directory `name` in `parent`, opened, never through a link -- made
/// first where it is not there -- and whether it was made.
fn into(parent: &File, name: &str) -> Result<(File, bool), Errno> {
    let open = || {
        openat2(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map(File::from)
    };
    match open() {
        Err(Errno::NOENT) => {
            mkdirat(parent, name, Mode::from_raw_mode(0o755))?;
            Ok((open()?, true))
        }
        found => found.map(|directory| (directory, false)),
    }
}

/// `source` written in the directory `way` leads to by the one
/// replacement (CONTRIBUTING.md §5d rule 52) -- unnamed, owned by `owner`
/// and `group`, given `mode`, synced, and only then given `name`, never
/// over what is there: the file, by its device and inode, read from the
/// file before it is named, never from the name after it, which another
/// may hold by then -- or why not, `to` saying where.
fn linked(
    source: &mut File,
    (way, name): (&Way, &str),
    (owner, group, mode): (u32, u32, u32),
    to: &str,
) -> Result<(u64, u64), String> {
    let failed = |error: std::io::Error| match Errno::from_io_error(&error) {
        Some(errno) => refused(errno, to, to),
        None => format!("{to}: {}", said(&error)),
    };
    let replacement = Replacement::in_directory(
        way.directory().as_fd(),
        OsStr::new(name),
        (
            Attributes {
                permissions: Permissions::Exactly(mode),
                owner: Owner::Of { user: owner, group },
            },
            Existing::Refused,
        ),
        STAGING_PREFIX,
    )
    .map_err(failed)?;
    let file = std::io::copy(source, &mut replacement.file())
        .and_then(|_| replacement.file().metadata())
        .map_err(|error| format!("{to}: {}", said(&error)))?;
    replacement.commit().map_err(failed)?;
    Ok((file.dev(), file.ino()))
}

/// Why `at`, on the way to `to` or `to` itself, could not be placed or
/// walked through, the kernel having answered `errno`: a place taken --
/// something there already, a link, a file where a directory goes -- or
/// what the kernel said.
fn refused(errno: Errno, at: &str, to: &str) -> String {
    let taken = "the fixture's place is taken";
    match errno {
        Errno::EXIST => format!(
            "{taken}: {at} is there already, and a test never overwrites what the machine has"
        ),
        Errno::LOOP => format!(
            "{taken}: {at} is a link, which a test never follows, and {to} would be below it"
        ),
        Errno::NOTDIR => format!("{taken}: {at} is no directory, and {to} would be below it"),
        other => format!("{at}: {}", said(&other)),
    }
}

/// `first`, and why what came `then` failed, where it did.
fn and(first: String, then: Result<(), String>) -> String {
    match then {
        Ok(()) => first,
        Err(why) => format!("{first}; and {why}"),
    }
}

/// What `Placing::place` placed for `claim`, taken away again.
fn taken_away(claim: &Claim, placed: Vec<Placed>) -> Result<(), String> {
    if placed.is_empty() {
        return Ok(());
    }
    let came = removed(placed);
    if came.is_ok() {
        say(&format!("{}: removed what it placed", claim.id));
    }
    came
}

/// What `placed` placed, taken away again, the last placed first: each file
/// that is still the one placed -- or gone already, which the test may have
/// moved -- and each directory made for it, where it is empty again.
///
/// # Errors
///
/// A file that could not be removed, or whose place holds another now --
/// one the test did not place, which is left as it is.
fn removed(placed: Vec<Placed>) -> Result<(), String> {
    let mut failed = Vec::new();
    for one in placed.into_iter().rev() {
        let directory = one.way.directory();
        match statat(directory, &one.name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => {}
            Ok(found) if (found.st_dev, found.st_ino) == one.file => {
                // Made to last before it is said: a machine reset next must
                // not find the file again, which its placing made last.
                if let Err(error) = unlinkat(directory, &one.name, AtFlags::empty())
                    .map_err(std::io::Error::from)
                    .and_then(|()| directory_synced(Name::directory(directory.as_fd())))
                {
                    failed.push(format!("{} could not be removed: {}", one.to, said(&error)));
                }
            }
            Ok(_) => failed.push(format!(
                "{} is another file now than the test placed, which is left as it is",
                one.to
            )),
            Err(errno) => failed.push(format!("{}: {}", one.to, said(&errno))),
        }
        one.way.unmade();
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; "))
    }
}

/// A line of what placing did, in the daemon's journal -- which a test
/// image forwards to the console -- at `info`, from the line that calls it.
#[track_caller]
fn say(line: &str) {
    crate::program::say(atomos_journal::Priority::Info, line);
}

#[cfg(test)]
pub(crate) mod tests {
    //! Placing, asking and removing as a state machine (roadmap M3.151):
    //! each transition -- absent, placed, asked, removed -- observed on a
    //! root of the test's own, whatever the answer. Technique: state
    //! transition testing; the oracle is decision 0277 §4's specification
    //! of the life of a test's file -- in place, with its contents, mode and
    //! owner, while the test is asked, and gone before and after.

    use std::cell::Cell;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::Path;

    use atomos_user_database::multiplexer::{Multiplexer, Records, group, user};
    use atomos_user_database::{Database, WITHIN};

    use super::{Fixture, Placing, read};
    use crate::answer::Answer;
    use crate::claim::Claim;

    /// A test's answer that held, with the raw answer its command gave: what
    /// placing and removing its files hands back as it came.
    fn held() -> Answer {
        Answer::Ok(crate::answer::value("exit status: 0"))
    }

    /// The test's claim.
    fn claim(id: &str) -> Claim {
        Claim {
            id: id.to_owned(),
            origin: "tests.command:12".to_owned(),
            live: false,
            kind: "command-succeeds".to_owned(),
            fields: vec!["true".to_owned()],
        }
    }

    /// A machine of the test's own: its root, whose user database knows the
    /// accounts `root` and `readings` and the group `root` -- each this
    /// process's own ids, which a test may give a file -- and the test's
    /// layer beside it, holding `laid`, each at its path with its mode.
    pub(crate) struct Machine {
        _directory: atomos_testkit::shallow::Directory,
        root: std::path::PathBuf,
        layer: std::path::PathBuf,
        multiplexer: Multiplexer,
    }

    impl Machine {
        pub(crate) fn with(laid: &[(&str, &[u8], u32)]) -> Self {
            let directory = atomos_testkit::shallow::directory("testd-fixtures")
                .expect("a directory of the test's own");
            let root = directory.path().join("root");
            let layer = directory.path().join("layer");
            std::fs::create_dir_all(&root).expect("the root");
            let (uid, gid) = {
                let own = std::fs::metadata(directory.path()).expect("its own");
                (own.uid(), own.gid())
            };
            let multiplexer = Multiplexer::serving(
                &directory.path().join("userdb/io.systemd.Multiplexer"),
                Records {
                    users: vec![user("root", uid), user("readings", uid)],
                    groups: vec![group("root", gid)],
                    ..Records::default()
                },
            )
            .expect("the multiplexer serving");
            for (to, content, mode) in laid {
                let path = layer.join(to.trim_start_matches('/'));
                std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
                std::fs::write(&path, content).expect("laid");
                #[expect(
                    clippy::disallowed_methods,
                    reason = "made here: the test kit gives the file it just laid its mode"
                )]
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(*mode))
                    .expect("its mode");
            }
            Self {
                _directory: directory,
                root,
                layer,
                multiplexer,
            }
        }

        /// Its user database.
        pub(crate) fn accounts(&self) -> Database {
            Database::at(self.multiplexer.socket().to_path_buf(), WITHIN)
        }

        /// What places `fixtures` on it.
        pub(crate) fn placing(&self, fixtures: Vec<Fixture>) -> Placing {
            Placing::of(Ok(fixtures), &self.layer, (&self.root, self.accounts()))
        }

        /// Where `to` is on it.
        pub(crate) fn at(&self, to: &str) -> std::path::PathBuf {
            self.root.join(to.trim_start_matches('/'))
        }
    }

    /// What the world says of a file `claim`'s test places at `to` for
    /// `owner`.
    pub(crate) fn fixture(claim: &str, to: &str, owner: &str) -> Fixture {
        Fixture {
            claim: claim.to_owned(),
            to: to.to_owned(),
            owner: owner.to_owned(),
        }
    }

    #[test]
    fn a_test_s_file_is_absent_placed_while_it_is_asked_and_removed_after() {
        let machine = Machine::with(&[("/srv/import/readings.csv", b"4,2\n", 0o640)]);
        std::fs::create_dir(machine.at("/srv")).expect("the pool's mount point");
        let placing = machine.placing(vec![fixture(
            "tests:imported",
            "/srv/import/readings.csv",
            "readings",
        )]);
        let at = machine.at("/srv/import/readings.csv");
        assert!(!at.exists(), "absent before");
        let asked = Cell::new(false);
        let answer = placing.about(&claim("tests:imported"), |_| {
            // Asked: in place, with its contents and mode, the directory
            // above it made root's 0755.
            asked.set(true);
            assert_eq!(std::fs::read(&at).expect("placed"), b"4,2\n");
            let placed = std::fs::metadata(&at).expect("placed");
            assert_eq!(placed.permissions().mode() & 0o7777, 0o640);
            let above = std::fs::metadata(machine.at("/srv/import")).expect("made");
            assert_eq!(above.permissions().mode() & 0o7777, 0o755);
            held()
        });
        assert!(asked.get());
        assert_eq!(answer, held());
        assert!(!at.exists(), "removed after");
        assert!(
            !machine.at("/srv/import").exists(),
            "the directory made for it, empty again, removed"
        );
        assert!(machine.at("/srv").is_dir(), "what was there, kept");
    }

    #[test]
    fn a_failed_or_timed_out_test_s_file_is_removed_all_the_same() {
        let machine = Machine::with(&[("/srv/readings.csv", b"x", 0o644)]);
        std::fs::create_dir(machine.at("/srv")).expect("there");
        let placing = machine.placing(vec![fixture("tests:imported", "/srv/readings.csv", "root")]);
        for answered in [
            Answer::Failed("exit 1".to_owned()),
            Answer::Failed("timed out after 10 s".to_owned()),
            Answer::Unbuilt("not built".to_owned()),
        ] {
            let came = placing.about(&claim("tests:imported"), |_| {
                assert_eq!(
                    std::fs::read(machine.at("/srv/readings.csv")).expect("placed while asked"),
                    b"x"
                );
                answered.clone()
            });
            assert_eq!(came, answered);
            assert!(!machine.at("/srv/readings.csv").exists(), "{answered:?}");
        }
        // And one the test moved away itself: nothing left to remove.
        let came = placing.about(&claim("tests:imported"), |_| {
            std::fs::remove_file(machine.at("/srv/readings.csv")).expect("imported");
            held()
        });
        assert_eq!(came, held());
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-6. Technique: fault injection -- a
    /// crash before each step of the one replacement's commit, as a stop
    /// while a fixture is laid. Oracle: the invariant -- the fixture's place
    /// holds nothing or the whole file with its mode, the test is failed
    /// unasked, and the next ask lays it.
    #[test]
    fn a_crash_at_any_step_of_laying_a_file_leaves_nothing_or_the_whole_file() {
        use atomos_syscall_process::replacement::{Step, injected};

        for step in Step::ALL {
            let machine = Machine::with(&[("/srv/readings.csv", b"4,2\n", 0o640)]);
            std::fs::create_dir(machine.at("/srv")).expect("there");
            let placing = machine.placing(vec![fixture(
                "tests:imported",
                "/srv/readings.csv",
                "readings",
            )]);
            let asked = Cell::new(false);
            let came = {
                let _crash = injected::crash_before(step);
                placing.about(&claim("tests:imported"), |_| {
                    asked.set(true);
                    Answer::Ok(crate::answer::content("readings: laid"))
                })
            };
            // Stopped, but where the commit links the file under its name
            // at once, and so comes to no link of a name of its own.
            assert!(
                (matches!(came, Answer::Failed(_)) && !asked.get()) || step == Step::Link,
                "{step:?}: {came:?}"
            );
            let at = machine.at("/srv/readings.csv");
            if let Ok(laid) = std::fs::read(&at) {
                assert_eq!(laid, b"4,2\n", "{step:?}: whole");
                let mode = std::fs::metadata(&at).expect("there").permissions().mode();
                assert_eq!(mode & 0o7777, 0o640, "{step:?}: its mode");
                std::fs::remove_file(&at).expect("the stop's, taken away");
            }
            let came = placing.about(&claim("tests:imported"), |_| {
                assert_eq!(std::fs::read(&at).expect("laid"), b"4,2\n");
                Answer::Ok(crate::answer::content("readings: laid"))
            });
            assert_eq!(
                came,
                Answer::Ok(crate::answer::content("readings: laid")),
                "{step:?}"
            );
        }
    }

    #[test]
    fn a_place_that_is_taken_fails_the_test_unasked_and_is_left_as_it_was() {
        let machine = Machine::with(&[
            ("/srv/readings.csv", b"the test's", 0o644),
            ("/srv/linked", b"the test's", 0o644),
            ("/srv/below/x", b"the test's", 0o644),
            ("/srv/through/x", b"the test's", 0o644),
        ]);
        std::fs::create_dir(machine.at("/srv")).expect("there");
        std::fs::write(machine.at("/srv/readings.csv"), b"the machine's").expect("there");
        std::fs::write(machine.at("/srv/elsewhere"), b"the machine's").expect("there");
        std::os::unix::fs::symlink(machine.at("/srv/elsewhere"), machine.at("/srv/linked"))
            .expect("a link");
        std::fs::write(machine.at("/srv/below"), b"a file").expect("there");
        std::fs::create_dir(machine.at("/srv/aside")).expect("there");
        std::os::unix::fs::symlink(machine.at("/srv/aside"), machine.at("/srv/through"))
            .expect("a link to a directory");
        for (to, said) in [
            ("/srv/readings.csv", "/srv/readings.csv is there already"),
            // A link is taken as a link: never followed, never written
            // through -- at the place, and on the way to it.
            ("/srv/linked", "/srv/linked is there already"),
            ("/srv/below/x", "/srv/below is no directory"),
            (
                "/srv/through/x",
                "/srv/through is a link, which a test never follows",
            ),
        ] {
            let placing = machine.placing(vec![fixture("tests:imported", to, "root")]);
            let asked = Cell::new(false);
            let came = placing.about(&claim("tests:imported"), |_| {
                asked.set(true);
                held()
            });
            assert!(!asked.get(), "{to}: not asked");
            let Answer::Failed(why) = came else {
                panic!("{to}: failed, not {came:?}");
            };
            assert!(why.contains("the fixture's place is taken"), "{to}: {why}");
            assert!(why.contains(said), "{to}: {why}");
        }
        assert_eq!(
            std::fs::read(machine.at("/srv/readings.csv")).expect("kept"),
            b"the machine's"
        );
        assert_eq!(
            std::fs::read(machine.at("/srv/elsewhere")).expect("kept"),
            b"the machine's",
            "nothing written through the link"
        );
        assert_eq!(
            std::fs::read_dir(machine.at("/srv/aside"))
                .expect("the directory the link leads to")
                .count(),
            0,
            "nothing placed through the link on the way"
        );
    }

    #[test]
    fn a_test_s_second_file_that_cannot_be_placed_takes_the_first_away_again() {
        let machine = Machine::with(&[("/srv/a/first", b"1", 0o644), ("/srv/second", b"2", 0o644)]);
        std::fs::create_dir(machine.at("/srv")).expect("there");
        std::fs::write(machine.at("/srv/second"), b"the machine's").expect("there");
        let placing = machine.placing(vec![
            fixture("tests:imported", "/srv/a/first", "root"),
            fixture("tests:imported", "/srv/second", "root"),
        ]);
        let came = placing.about(&claim("tests:imported"), |_| held());
        let Answer::Failed(why) = came else {
            panic!("failed, not {came:?}");
        };
        assert!(why.contains("/srv/second is there already"), "{why}");
        // The first's place, and its directory's, free again: the second's
        // freed too, both are placed.
        std::fs::remove_file(machine.at("/srv/second")).expect("the machine's, taken away");
        let came = placing.about(&claim("tests:imported"), |_| {
            assert_eq!(
                std::fs::read(machine.at("/srv/a/first")).expect("placed"),
                b"1"
            );
            assert_eq!(
                std::fs::read(machine.at("/srv/second")).expect("placed"),
                b"2"
            );
            held()
        });
        assert_eq!(came, held());
    }

    #[test]
    fn a_file_not_handed_or_of_an_owner_nobody_is_fails_the_test_saying_why() {
        let machine = Machine::with(&[("/srv/known", b"x", 0o644)]);
        std::fs::create_dir(machine.at("/srv")).expect("there");
        for (fixture, said) in [
            (
                fixture("tests:imported", "/srv/unhanded", "root"),
                "/srv/unhanded was not handed to the test",
            ),
            (
                fixture("tests:imported", "/srv/known", "nobody-here"),
                "names no account \"nobody-here\"",
            ),
        ] {
            let came = machine
                .placing(vec![fixture])
                .about(&claim("tests:imported"), |_| held());
            let Answer::Failed(why) = came else {
                panic!("failed, not {came:?}");
            };
            assert!(why.contains(said), "{why}");
        }
        assert!(!machine.at("/srv/known").exists());
        // A world that could not be read: every operator's test failed,
        // saying so; every other claim asked as it is.
        let unread = Placing::of(
            Err("line 1: nonsense".to_owned()),
            &machine.layer,
            (&machine.root, machine.accounts()),
        );
        let came = unread.about(&claim("tests:imported"), |_| held());
        assert_eq!(
            came,
            Answer::Failed(
                "the files its tests place are not known: the world could not be read: line 1: \
                 nonsense"
                    .to_owned()
            )
        );
        assert_eq!(unread.about(&claim("system:hostname"), |_| held()), held());
    }

    /// What a test's command puts at a path.
    type Putting = fn(&Path);

    #[test]
    fn a_place_that_holds_another_file_after_the_test_is_left_and_the_test_failed() {
        // What the test's command put where its file was -- a directory, a
        // file of its own, a link -- is the machine's, and is left.
        let machine = Machine::with(&[("/srv/readings", b"x", 0o644)]);
        std::fs::create_dir(machine.at("/srv")).expect("there");
        let placing = machine.placing(vec![fixture("tests:imported", "/srv/readings", "root")]);
        let at = machine.at("/srv/readings");
        let put: [(&str, Putting); 3] = [
            ("a directory", |at| std::fs::create_dir(at).expect("made")),
            ("a file", |at| {
                std::fs::write(at, b"the machine's").expect("written");
            }),
            ("a link", |at| {
                std::os::unix::fs::symlink("/nowhere", at).expect("linked");
            }),
        ];
        for (answered, expected) in [
            (
                held(),
                "/srv/readings is another file now than the test placed, which is left as it is",
            ),
            (
                Answer::Failed("exit 2".to_owned()),
                "exit 2; and /srv/readings is another",
            ),
        ] {
            for (what, putting) in put {
                let came = placing.about(&claim("tests:imported"), |_| {
                    std::fs::remove_file(&at).expect("the test's command took it");
                    putting(&at);
                    answered.clone()
                });
                let Answer::Failed(why) = came else {
                    panic!("{what}: failed, not {came:?}");
                };
                assert!(why.contains(expected), "{what}: {why}");
                assert!(
                    std::fs::symlink_metadata(&at).is_ok(),
                    "{what}: left as it is"
                );
                if at.is_dir() {
                    std::fs::remove_dir(&at).expect("tidied");
                } else {
                    std::fs::remove_file(&at).expect("tidied");
                }
            }
        }
        // A test that met no answer keeps it, the place said after it
        // (M3.226).
        let came = placing.about(&claim("tests:imported"), |_| {
            std::fs::remove_file(&at).expect("the test's command took it");
            std::fs::write(&at, b"the machine's").expect("written");
            Answer::Silent("timed out".to_owned())
        });
        assert_eq!(
            came,
            Answer::Silent(
                "timed out; and /srv/readings is another file now than the test placed, which \
                 is left as it is"
                    .to_owned()
            )
        );
        std::fs::remove_file(&at).expect("tidied");
    }

    #[test]
    fn what_the_kernel_refuses_fails_the_test_saying_where_and_why() {
        // Equivalence classes of the kernel's refusals, each at the step it
        // stops: the laid file unreadable, or a directory; the root, a
        // directory on the way and the file's directory refusing; a group
        // database missing; and a place that names no file. Run as an
        // account of its own, which a directory's mode holds back.
        let machine = Machine::with(&[
            ("/srv/unread", b"x", 0o000),
            ("/srv/shut/new/x", b"x", 0o644),
            ("/srv/shut/x", b"x", 0o644),
        ]);
        std::fs::create_dir_all(machine.layer.join("srv/a-directory")).expect("laid");
        std::fs::create_dir(machine.at("/srv")).expect("there");
        std::fs::create_dir(machine.at("/srv/shut")).expect("there");
        let shut = || {
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test shuts the directory it made to provoke a refusal"
            )]
            std::fs::set_permissions(
                machine.at("/srv/shut"),
                std::fs::Permissions::from_mode(0o555),
            )
            .expect("its mode");
        };
        shut();
        let failed = |placing: &Placing, to: &str| {
            let came = placing.about(&claim("tests:imported"), |_| {
                panic!("{to}: asked");
            });
            let Answer::Failed(why) = came else {
                panic!("{to}: failed, not {came:?}");
            };
            why
        };
        for (to, said) in [
            ("/srv/unread", "srv/unread: Permission denied"),
            ("/srv/a-directory", "/srv/a-directory: Is a directory"),
            ("/srv/shut/new/x", "/srv/shut/new: Permission denied"),
            ("/srv/shut/x", "/srv/shut/x: Permission denied"),
            ("/", "\"/\" names no file to place"),
        ] {
            let why = failed(
                &machine.placing(vec![fixture("tests:imported", to, "root")]),
                to,
            );
            assert!(why.contains(said), "{to}: {why}");
        }
        let nowhere = Placing::of(
            Ok(vec![fixture("tests:imported", "/srv/shut/x", "root")]),
            &machine.layer,
            (&machine.root.join("gone"), machine.accounts()),
        );
        let why = failed(&nowhere, "a root that is not there");
        assert!(why.contains("gone: No such file or directory"), "{why}");
        let uid = std::fs::metadata(&machine.root).expect("its own").uid();
        machine.multiplexer.answer(Records {
            users: vec![user("root", uid)],
            ..Records::default()
        });
        let why = failed(
            &machine.placing(vec![fixture("tests:imported", "/srv/shut/x", "root")]),
            "no groups",
        );
        assert!(
            why.contains("the user database names no group \"root\""),
            "{why}"
        );
        machine.multiplexer.answer(Records {
            failing: Some("io.systemd.UserDatabase.ServiceNotAvailable".to_owned()),
            ..Records::default()
        });
        let why = failed(
            &machine.placing(vec![fixture("tests:imported", "/srv/shut/x", "root")]),
            "no user database",
        );
        assert!(why.contains("ServiceNotAvailable"), "{why}");
        // Nothing was placed or made anywhere.
        assert_eq!(
            std::fs::read_dir(machine.at("/srv/shut"))
                .expect("there")
                .count(),
            0
        );
    }

    #[test]
    fn a_file_the_kernel_will_not_let_go_of_fails_the_test_and_stays() {
        // Removal refused: the file's directory shut while the test is
        // asked, so that it can neither be removed nor looked at.
        let machine = Machine::with(&[("/srv/kept/readings", b"x", 0o644)]);
        std::fs::create_dir_all(machine.at("/srv/kept")).expect("there");
        let placing = machine.placing(vec![fixture(
            "tests:imported",
            "/srv/kept/readings",
            "root",
        )]);
        for (mode, said) in [
            (
                0o555,
                "/srv/kept/readings could not be removed: Permission denied",
            ),
            (0o000, "/srv/kept/readings: Permission denied"),
        ] {
            let came = placing.about(&claim("tests:imported"), |_| {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "made here: the test shuts its directory to provoke a refusal"
                )]
                std::fs::set_permissions(
                    machine.at("/srv/kept"),
                    std::fs::Permissions::from_mode(mode),
                )
                .expect("shut");
                held()
            });
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test opens the directory it made again"
            )]
            std::fs::set_permissions(
                machine.at("/srv/kept"),
                std::fs::Permissions::from_mode(0o755),
            )
            .expect("opened again");
            let Answer::Failed(why) = came else {
                panic!("{mode:o}: failed, not {came:?}");
            };
            assert!(why.starts_with(said), "{mode:o}: {why}");
            std::fs::remove_file(machine.at("/srv/kept/readings")).expect("tidied");
        }
    }

    #[test]
    fn a_directory_made_for_a_file_and_written_in_meanwhile_is_kept() {
        let machine = Machine::with(&[("/srv/import/readings.csv", b"x", 0o644)]);
        std::fs::create_dir(machine.at("/srv")).expect("there");
        let placing = machine.placing(vec![fixture(
            "tests:imported",
            "/srv/import/readings.csv",
            "root",
        )]);
        let came = placing.about(&claim("tests:imported"), |_| {
            std::fs::write(machine.at("/srv/import/imported.db"), b"the machine's")
                .expect("written by what the test asked");
            held()
        });
        assert_eq!(came, held());
        assert!(!machine.at("/srv/import/readings.csv").exists());
        assert!(machine.at("/srv/import/imported.db").exists(), "kept");
    }

    #[test]
    fn only_its_own_test_s_files_are_placed_and_a_claim_of_atomos_s_is_asked_as_it_is() {
        let machine = Machine::with(&[("/srv/a", b"a", 0o644), ("/srv/b", b"b", 0o644)]);
        std::fs::create_dir(machine.at("/srv")).expect("there");
        let placing = machine.placing(vec![
            fixture("tests:first", "/srv/a", "root"),
            fixture("tests:second", "/srv/b", "root"),
        ]);
        let came = placing.about(&claim("tests:first"), |_| {
            assert!(machine.at("/srv/a").exists());
            assert!(!machine.at("/srv/b").exists(), "another test's");
            held()
        });
        assert_eq!(came, held());
        let came = placing.about(&claim("tests:third"), |_| {
            assert!(!machine.at("/srv/a").exists());
            Answer::Measured("3 ms".to_owned())
        });
        assert_eq!(came, Answer::Measured("3 ms".to_owned()));
    }

    #[test]
    fn the_world_s_fixture_lines_are_read_and_every_other_kind_passed_over() {
        let world = "resolver\t9.9.9.9\t-\n\
                     fixture\ttests:imported\t/srv/import/readings.csv\t0640\treadings\n";
        assert_eq!(
            read(world),
            Ok(vec![fixture(
                "tests:imported",
                "/srv/import/readings.csv",
                "readings"
            )])
        );
        assert!(read("weather\tsunny\n").is_err());
    }

    #[test]
    fn a_world_is_read_where_it_is_and_its_absence_is_no_file_to_place() {
        // Equivalence classes of the world's file: there, not there -- no
        // test was handed one -- and unreadable.
        let machine = Machine::with(&[]);
        let world = machine.root.join("world");
        std::fs::write(&world, "fixture\ttests:imported\t/srv/a\t-\troot\n").expect("a world");
        let read = |at: &Path| {
            Placing::at(at, &machine.layer, (&machine.root, machine.accounts())).fixtures
        };
        assert_eq!(
            read(&world),
            Ok(vec![fixture("tests:imported", "/srv/a", "root")])
        );
        assert_eq!(read(&machine.root.join("none")), Ok(Vec::new()));
        let why = read(&machine.root).expect_err("a directory");
        assert!(why.contains("Is a directory"), "{why}");
    }

    #[test]
    fn the_machine_s_own_placing_asks_a_claim_of_atomos_s_as_it_is() {
        // What the daemon asks through: a claim no test of the operator's
        // makes places nothing, whatever the machine's world names.
        let (claims, _) = crate::claim::read("system:root\t2\ttarget:-\tfile-exists\t/\n");
        let own = &claims[0];
        assert_eq!(
            super::asked(own, &crate::answer::Asking::default()),
            crate::answer::about(own)
        );
    }

    /// Requirement decision 0277 §3: partition of what `ask_since` is given
    /// -- no mark, a mark and a claim of no step, a mark and a step of a kind
    /// not of the journal -- each asked as `asked` asks it; only a step's
    /// `journal` reads since the mark (the journal's own tests). Oracle:
    /// the claim asked by its kind as the daemon asks every claim.
    #[test]
    fn a_claim_asked_since_a_mark_is_asked_as_it_is_but_a_step_s_journal() {
        let (claims, _) = crate::claim::read(
            "system:root\t2\ttarget:-\tfile-exists\t/\n\
             tests:t/1\t3\ttests.steps.file:4\tfile-exists\t/\n",
        );
        let (own, step) = (&claims[0], &claims[1]);
        assert_eq!(
            super::ask_since(own, None, &|_| {}),
            crate::answer::about(own)
        );
        assert_eq!(
            super::ask_since(own, Some("s=1"), &|_| {}),
            crate::answer::about(own)
        );
        assert_eq!(
            super::ask_since(step, Some("s=1"), &|_| {}),
            crate::answer::about(step)
        );
        // A step's journal after the mark: the unit's lines after that
        // cursor alone, once journald stored what it was written -- by a
        // stand-in journalctl that has one line since the mark and another
        // since the boot alone.
        let (_journal, journalctl) = crate::journal::tests::counting(
            "journalctl",
            "case \"$*\" in \
             --sync) ;; \
             *_TRANSPORT=*) ;; \
             *--after-cursor=s=1*--unit=readings.service*) \
               echo '{\"PRIORITY\":\"6\",\"MESSAGE\":\"readings: calibrated\"}';; \
             *) echo '{\"PRIORITY\":\"6\",\"MESSAGE\":\"readings: started\"}';; esac",
        );
        let (claims, _) = crate::claim::read(
            "tests:t/2\t3\ttests.steps.journal:5\tjournal\treadings.service\t-\t-\tcalibrated\n\
             tests:t/3\t3\ttests.steps.journal:7\tjournal\treadings.service\t-\t-\tstarted\n",
        );
        assert_eq!(
            super::asked_since(
                &claims[0],
                Some("s=1"),
                crate::journal::tests::asking(&journalctl),
                &|_| {}
            ),
            Answer::Ok(crate::answer::content("readings: calibrated"))
        );
        assert!(matches!(
            super::asked_since(
                &claims[1],
                Some("s=1"),
                crate::journal::tests::asking(&journalctl),
                &|_| {}
            ),
            Answer::Failed(why) if why.contains("since the act before it")
        ));
    }
}

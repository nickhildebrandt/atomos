// SPDX-License-Identifier: Apache-2.0

//! The builder of the tests' store: its unit as the store's unit asks it
//! over its socket ([`BuilderUnit`], [`built_on`]), the copy of what it
//! laid, its own files alone through no link, and the build it serves
//! ([`build_served`]), run by the commit's own driver ([`Commits`]) as an
//! account that cannot write the store.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_release_record::sums;
use atomos_syscall_process::replacement::{self, Attributes, Existing};

use super::{
    ANSWER_LONGEST, ASKED_WITHIN, BUILDER_AT, BUILDER_PLACE, BUILT_WITHIN, COMPILED_WITHIN,
    COPIED_WITHIN, Error, Part, REQUEST_LONGEST, REQUESTED_WITHIN, Request, account, fetched,
    line_within, unread_at, unwritten_at,
};
use crate::process::Program;

/// What builds an entry for the store's unit: the builder's unit, asked
/// over its socket ([`BuilderUnit`]), or a test's stand-in.
pub trait Builder {
    /// A connection to the builder, made before the build: its end says the
    /// builder's unit is dead ([`serve`](super::serve) waits for it). None where the
    /// builder has no unit.
    ///
    /// # Errors
    ///
    /// The builder could not be reached.
    fn connected(&self) -> Result<Option<UnixStream>, Error> {
        Ok(None)
    }

    /// The entry `request` asks built by the commit's own driver, asked on
    /// `connection` where there is one, and its files copied into the empty
    /// directory `into`, the store's own.
    ///
    /// # Errors
    ///
    /// The builder could not be asked, or its build failed.
    fn built(
        &self,
        connection: Option<&UnixStream>,
        request: &Request,
        into: &Path,
    ) -> Result<(), Error>;
}

/// Where the builder lays its entries, and whose they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Laid {
    /// The directory beneath which it lays them ([`BUILDER_PLACE`]).
    pub place: PathBuf,
    /// The user ID of the account it builds as ([`BUILDER`](super::BUILDER)).
    pub owner: u32,
}

/// The builder's unit, asked at its socket, which the store's account
/// alone may ask ([`BUILDER_AT`]): it builds as [`BUILDER`](super::BUILDER), an account
/// that cannot write the store, the commit's code and all
/// ([`build_served`]), and says where it laid the entry, whose files the
/// store's unit then copies into its own directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuilderUnit {
    /// Its socket.
    pub at: PathBuf,
    /// How long its build is waited for, once it took the request.
    pub within: Duration,
    /// Where it lays its entries, and whose.
    pub laid: Laid,
}

impl BuilderUnit {
    /// The builder's unit of this machine, building as the account
    /// `account`, whose laid entries alone the store copies.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`]: the machine has no such account.
    pub fn of(account_name: &str) -> Result<Self, Error> {
        let owner = account(account_name).ok_or_else(|| Error::Unread {
            path: PathBuf::from("/etc/passwd"),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no account {account_name}"),
            ),
        })?;
        Ok(Self {
            at: PathBuf::from(BUILDER_AT),
            within: BUILT_WITHIN,
            laid: Laid {
                place: PathBuf::from(BUILDER_PLACE),
                owner,
            },
        })
    }
}

impl Builder for BuilderUnit {
    /// A connection of its own to the unit's socket: systemd holds an
    /// accepted connection until the unit it started for it is dead --
    /// every process of the build ended, its directory removed -- and takes
    /// the next one only then (one its socket takes meanwhile it closes
    /// unread: `MaxConnections=1`).
    fn connected(&self) -> Result<Option<UnixStream>, Error> {
        UnixStream::connect(&self.at)
            .map(Some)
            .map_err(unread_at(&self.at))
    }

    fn built(
        &self,
        connection: Option<&UnixStream>,
        request: &Request,
        into: &Path,
    ) -> Result<(), Error> {
        let stream = connection.ok_or_else(|| Error::Unread {
            path: self.at.clone(),
            source: std::io::Error::from(std::io::ErrorKind::NotConnected),
        })?;
        built_on(stream, request, into, self.within, &self.laid)
    }
}

/// Whether the other end of `connection` ended it within `within`, what it
/// said meanwhile read and left.
pub(super) fn ended(connection: &UnixStream, within: Duration) -> bool {
    let until = Instant::now() + within;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        match line_within(connection, ANSWER_LONGEST, left) {
            Ok(line) if line.is_empty() => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
}

/// Whether `error` is a connection's refusal: closed by the other end
/// before it took anything.
fn refused(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
    )
}

/// The builder on the other end of `stream` asked for `request`: its word
/// that it took it (`building`), its answer then read within `within`, and
/// the files of the entry it laid copied into `into` as `laid` holds them;
/// the builder told so, which then takes its directory away.
///
/// # Errors
///
/// [`Error::Unaccepted`]: the connection ended before the builder took the
/// request; [`Error::Unread`]: no answer within `within`, or the connection
/// ended once the builder took it;
/// [`Error::Unbuilt`]: the builder's build failed, said; [`Error::Unkept`]:
/// the entry holds what no entry holds, or what is not the builder's.
pub fn built_on(
    stream: &UnixStream,
    request: &Request,
    into: &Path,
    within: Duration,
    laid: &Laid,
) -> Result<(), Error> {
    let unread = unread_at(Path::new(BUILDER_AT));
    // A connection ended before the builder took the request is none it
    // took; one that ends after is a build that ended unsaid.
    let untaken = |source: std::io::Error| {
        if refused(&source) {
            Error::Unaccepted
        } else {
            unread(source)
        }
    };
    let mut writing = stream;
    writing
        .write_all(request.said().as_bytes())
        .map_err(untaken)?;
    match line_within(stream, ANSWER_LONGEST, ASKED_WITHIN)
        .map_err(untaken)?
        .trim_end()
    {
        "building" => {}
        "" => return Err(Error::Unaccepted),
        other => return Err(Error::Unbuilt(other.to_owned())),
    }
    let answer = line_within(stream, ANSWER_LONGEST, within).map_err(unread)?;
    let answer = answer.trim_end();
    let Some(entry) = answer.strip_prefix("built ") else {
        return Err(Error::Unbuilt(answer.to_owned()));
    };
    copied(Path::new(entry), into, laid)?;
    let _ = writing.write_all(b"copied\n");
    Ok(())
}

/// Each file of the directory `from` copied into `into`: `from` a
/// directory beneath `laid`'s place, reached through no link, and each of
/// its files a regular file of a valid name, opened through no link and at
/// once, both the builder's account's -- held to by their descriptors, so
/// that nothing the build's processes put in their place meanwhile is
/// read, and the store's account reads nothing the builder's could not.
///
/// # Errors
///
/// [`Error::Unkept`] naming what is no file an entry holds, or no
/// builder's; a file not read or written.
fn copied(from: &Path, into: &Path, laid: &Laid) -> Result<(), Error> {
    use std::os::fd::{AsFd as _, AsRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;

    use atomos_syscall_process::file::{At, OpenHow, openat2};
    let unkept = || Error::Unkept(from.display().to_string());
    let beneath = from
        .strip_prefix(&laid.place)
        .ok()
        .filter(|beneath| !beneath.as_os_str().is_empty())
        .and_then(|beneath| std::ffi::CString::new(beneath.as_os_str().as_bytes()).ok())
        .ok_or_else(unkept)?;
    let place = std::fs::File::open(&laid.place).map_err(unread_at(&laid.place))?;
    let directory = openat2(
        At::Directory(place.as_fd()),
        &beneath,
        OpenHow::READ_BENEATH_AT_ONCE,
    )
    .map(std::fs::File::from)
    .map_err(|_| unkept())?;
    let held = directory.metadata().map_err(unread_at(from))?;
    if !held.is_dir() || held.uid() != laid.owner {
        return Err(unkept());
    }
    let listed = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
    for found in std::fs::read_dir(&listed).map_err(unread_at(from))? {
        let name = found
            .map_err(unread_at(from))?
            .file_name()
            .to_string_lossy()
            .into_owned();
        let unkept_file = || Error::Unkept(name.clone());
        if !sums::valid_name(&name) {
            return Err(unkept_file());
        }
        let named = std::ffi::CString::new(name.as_bytes()).map_err(|_| unkept_file())?;
        let file = openat2(
            At::Directory(directory.as_fd()),
            &named,
            OpenHow::READ_BENEATH_AT_ONCE,
        )
        .map(std::fs::File::from)
        .map_err(|_| unkept_file())?;
        let opened = file.metadata().map_err(unread_at(&from.join(&name)))?;
        if !opened.is_file() || opened.uid() != laid.owner {
            return Err(unkept_file());
        }
        let mut bytes = Vec::new();
        (&file)
            .read_to_end(&mut bytes)
            .map_err(unread_at(&from.join(&name)))?;
        let to = into.join(&name);
        replacement::replace(
            &to,
            Attributes::mode(0o600),
            Existing::Refused,
            |mut file| file.write_all(&bytes),
        )
        .map_err(unwritten_at(&to))?;
    }
    Ok(())
}

/// What the builder's unit runs a request's build by: the commit's own
/// driver ([`Commits`]), or a test's stand-in.
pub trait Compiler {
    /// The entry of `request` written into a directory of `work`, the
    /// build's own: where.
    ///
    /// # Errors
    ///
    /// The commit could not be fetched or its build failed.
    fn compiled(&self, request: &Request, work: &Path) -> Result<PathBuf, Error>;
}

/// The commit's own driver, run as the builder's account: the commit
/// fetched and checked out in the build's directory, cargo's home and the
/// caches there too -- each build's own, so that nothing one commit's code
/// writes reaches another's build --, crates.io's crates from the host's
/// crate store ([`CRATES`]) where there is one, and `cargo --locked xtask
/// __store write` building into the target directory beneath the
/// checkout, as every block builds.
#[derive(Debug, Clone, Copy)]
pub struct Commits;

impl Compiler for Commits {
    fn compiled(&self, request: &Request, work: &Path) -> Result<PathBuf, Error> {
        let checkout = work.join("checkout");
        std::fs::create_dir(&checkout).map_err(unwritten_at(&checkout))?;
        fetched(request, &checkout, false)?;
        let cargo_home = work.join("cargo");
        std::fs::create_dir(&cargo_home).map_err(unwritten_at(&cargo_home))?;
        let config = cargo_home.join("config.toml");
        Path::new(CRATES)
            .is_dir()
            .then(|| std::fs::write(&config, crates_config()))
            .transpose()
            .map_err(unwritten_at(&config))?;
        let into = work.join("entry");
        std::fs::create_dir(&into).map_err(unwritten_at(&into))?;
        if let Some(found) = configured_above(&checkout) {
            return Err(Error::Configured(found));
        }
        let cargo = Program::cargo()
            .args(["xtask", "__store", "write", "--into"])
            .arg(&into);
        let mut program = WRAPPERS
            .iter()
            .fold(cargo, Program::env_remove)
            .env("CARGO_HOME", &cargo_home)
            .env("XDG_CACHE_HOME", work.join("cache"))
            .env("HOME", work.join("home"))
            .env("CARGO_TARGET_DIR", checkout.join("target"))
            .current_dir(&checkout);
        if request.part == Part::Tested {
            program = program.arg("--tested");
        }
        let said = program.output(COMPILED_WITHIN)?;
        if !said.exit.success() {
            return Err(Error::Failed {
                program: program.said(),
                status: said.exit.status(),
                said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
            });
        }
        Ok(into)
    }
}

/// The variables by which cargo runs another program in place of rustc,
/// none handed to a build: what compiles is the toolchain and the commit.
const WRAPPERS: [&str; 4] = [
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
];

/// The first configuration of cargo's (cargo(1), "Hierarchical
/// structure") in a directory above `checkout`, which cargo would read
/// with the commit's own: none where the build's directories are its own
/// alone.
#[must_use]
pub fn configured_above(checkout: &Path) -> Option<PathBuf> {
    checkout
        .ancestors()
        .skip(1)
        .map(|above| above.join(".cargo"))
        .find(|configuration| configuration.symlink_metadata().is_ok())
}

/// The host's one store of crates.io's crates, which root fills from the
/// trees' locks alone and every slot's cargo reads (`vm-lib.sh`, "Crate
/// store").
pub const CRATES: &str = "/srv/work/crates";

/// A cargo home's configuration that reads crates.io's crates from
/// [`CRATES`], as every slot's does.
#[must_use]
pub fn crates_config() -> String {
    format!(
        "[source.crates-io]\nreplace-with = \"atomos\"\n\n[source.atomos]\ndirectory = \"{CRATES}\"\n"
    )
}

/// One request the builder's unit serves on `connection`, from the store's
/// unit alone: the request read, the build run by `compiler` in a directory
/// of its own under `work`, `built <entry>` or `failed <why>` answered; the
/// directory kept until the store's unit says it copied the entry, or ends
/// the connection.
///
/// # Errors
///
/// The request could not be read or is none; the build's directory could
/// not be made.
pub fn build_served(
    connection: &UnixStream,
    work: &Path,
    compiler: &dyn Compiler,
) -> Result<(), Error> {
    let unread = unread_at(Path::new(BUILDER_AT));
    let request = Request::read(
        &line_within(connection, REQUEST_LONGEST, REQUESTED_WITHIN).map_err(unread)?,
    )?;
    let mut writing = connection;
    // Taken: the store's unit waits for the build from here on.
    writing.write_all(b"building\n").map_err(unread)?;
    let building = atomos_syscall_process::temporary::TemporaryDirectory::new_in(work, "build-")
        .map_err(unwritten_at(work))?;
    // Read by the store's account, which copies the entry from it.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the build's directory, just made, opened to the store's account, which copies the entry from it"
    )]
    std::fs::set_permissions(building.path(), std::fs::Permissions::from_mode(0o755))
        .map_err(unwritten_at(building.path()))?;
    let said = match compiler.compiled(&request, building.path()) {
        Ok(entry) => format!("built {}\n", entry.display()),
        Err(error) => {
            let mut why = atomos_error::said(&error).replace(['\n', '\r'], " ");
            why.truncate(why.floor_char_boundary(400));
            format!("failed {why}\n")
        }
    };
    writing.write_all(said.as_bytes()).map_err(unread)?;
    let _ = line_within(connection, ANSWER_LONGEST, COPIED_WITHIN);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{Builder as _, BuilderUnit, Commits, Compiler as _, Laid, build_served, built_on};
    use crate::release::store::tests::own;
    use crate::release::store::{BUILDER_AT, Error, Part, Request};

    /// Verifies: REQ-CI-6256. Technique: state transition of the builder's
    /// connection -- ended before the builder took the request, taken and then
    /// reset, taken and still open, ended. Oracle: finding 1 of the review of
    /// releasesetonce and systemd.socket(5), `MaxConnections=`: systemd closes
    /// a connection unread while the last build's unit stops, which is said as
    /// no build taken; a connection that ends once the builder took the
    /// request is a build that ended unsaid (finding 3 of the second review);
    /// and the end of a connection is read as such.
    #[test]
    fn a_connection_the_builder_took_nothing_on_is_said_so_and_its_end_is_waited_for() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let request = Request {
            part: Part::Set,
            commit: "ab".repeat(20),
            checkout: PathBuf::from("/srv/work/tests-store/.work/build-1/commit"),
        };
        let laid = super::Laid {
            place: scratch.path().to_path_buf(),
            owner: own(),
        };
        let (store_side, builder_side) = UnixStream::pair().expect("a pair");
        drop(builder_side);
        let refused = super::built_on(
            &store_side,
            &request,
            scratch.path(),
            Timeout::Answer.duration(),
            &laid,
        )
        .expect_err("nothing taken");
        assert!(matches!(refused, Error::Unaccepted), "{refused:?}");
        // Taken, then ended unsaid -- killed mid-build, its request left
        // unread to its last byte, so the kernel resets the connection: a build
        // that ended unsaid, never one the builder did not take.
        let (store_side, builder_side) = UnixStream::pair().expect("a pair");
        let mut writing = &builder_side;
        writing.write_all(b"building\n").expect("taken");
        std::thread::scope(|scope| {
            let asking = scope.spawn(|| {
                super::built_on(
                    &store_side,
                    &request,
                    scratch.path(),
                    Timeout::Answer.duration(),
                    &laid,
                )
            });
            let mut most = vec![0_u8; request.said().len() - 1];
            let mut reading = &builder_side;
            reading
                .read_exact(&mut most)
                .expect("the request but its end");
            drop(builder_side);
            let reset = asking.join().expect("the asker").expect_err("ended unsaid");
            assert!(
                matches!(&reset, Error::Unread { source, .. } if source.kind() == std::io::ErrorKind::ConnectionReset),
                "{reset:?}"
            );
        });
        let (store_side, builder_side) = UnixStream::pair().expect("a pair");
        assert!(
            !super::ended(&store_side, Duration::ZERO),
            "the builder's unit still runs"
        );
        drop(builder_side);
        let (store_side, builder_side) = UnixStream::pair().expect("a pair");
        let mut writing = &builder_side;
        writing.write_all(b"said after\n").expect("said");
        drop(builder_side);
        assert!(
            super::ended(&store_side, Timeout::Answer.duration()),
            "its unit dead, what it said meanwhile read"
        );
    }

    /// Verifies: REQ-CI-6259. Technique: fault injection on where the builder
    /// says it laid its entry -- a directory linked in its place, a link above
    /// it, one outside the builder's place, files another account owns.
    /// Oracle: finding 4 of the review of releasesetonce and openat2(2)'s
    /// `RESOLVE_NO_SYMLINKS`: the store's account copies the builder's own
    /// files alone, reached through no link.
    #[test]
    fn the_store_s_unit_copies_the_builder_s_own_files_alone_through_no_link() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let place = scratch.path().join("builds");
        let entry = place.join("build-1/entry");
        std::fs::create_dir_all(&entry).expect("made");
        std::fs::write(entry.join("atomos"), "the command line").expect("laid");
        let elsewhere = scratch.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("made");
        std::fs::write(elsewhere.join("atomos"), "another's").expect("there");
        let laid = super::Laid {
            place: place.clone(),
            owner: own(),
        };
        let attempt = |from: &Path, laid: &super::Laid| {
            let into = tempfile::tempdir().expect("a directory of the test's own");
            let copied = super::copied(from, into.path(), laid);
            (
                copied,
                std::fs::read_dir(into.path()).expect("read").count(),
            )
        };
        let (copied, count) = attempt(&entry, &laid);
        copied.expect("the builder's own");
        assert_eq!(count, 1);
        std::os::unix::fs::symlink(&elsewhere, place.join("build-1/swapped")).expect("linked");
        std::os::unix::fs::symlink(place.join("build-1"), place.join("build-2")).expect("linked");
        for refused in [
            place.join("build-1/swapped"),
            place.join("build-2/entry"),
            elsewhere.clone(),
            place.clone(),
        ] {
            let (copied, count) = attempt(&refused, &laid);
            assert!(
                matches!(&copied, Err(Error::Unkept(_))),
                "{}: {copied:?}",
                refused.display()
            );
            assert_eq!(count, 0, "nothing of {}", refused.display());
        }
        // A name no entry's file has, and a directory among its files.
        for (build, odd) in [("build-3", ".hidden"), ("build-4", "directory")] {
            let entry = place.join(build).join("entry");
            std::fs::create_dir_all(&entry).expect("made");
            if odd == "directory" {
                std::fs::create_dir(entry.join(odd)).expect("made");
            } else {
                std::fs::write(entry.join(odd), "").expect("laid");
            }
            let (copied, _) = attempt(&entry, &laid);
            assert!(
                matches!(&copied, Err(Error::Unkept(name)) if name == odd),
                "{odd}: {copied:?}"
            );
        }
        let another = super::Laid {
            place,
            owner: own().wrapping_add(1),
        };
        let (copied, count) = attempt(&entry, &another);
        assert!(matches!(&copied, Err(Error::Unkept(_))), "{copied:?}");
        assert_eq!(count, 0, "nothing another account owns");
    }

    /// Verifies: REQ-CI-6256. Technique: scenario -- the builder's unit of an
    /// account the machine has and of none, its socket listening and gone, no
    /// connection to it. Oracle: unix(7): a connection to a listening socket
    /// is made before it is accepted; the unit builds only as an account the
    /// machine has, and only on a connection of its own.
    #[test]
    fn the_builder_s_unit_is_asked_on_a_connection_of_its_own() {
        let unit = BuilderUnit::of("root").expect("every machine's");
        assert_eq!(unit.laid.owner, 0);
        assert_eq!(unit.at, Path::new(BUILDER_AT));
        assert!(matches!(
            BuilderUnit::of("no account of this name"),
            Err(Error::Unread { .. })
        ));
        // Shallow, so the socket's address fits however deep the checkout.
        let scratch = atomos_testkit::shallow::directory("ci-store-builder")
            .expect("a directory of the test's own");
        let at = scratch.path().join("builder");
        let listening = UnixListener::bind(&at).expect("bound");
        let unit = BuilderUnit {
            at: at.clone(),
            ..unit
        };
        assert!(unit.connected().expect("connected").is_some());
        drop(listening);
        std::fs::remove_file(&at).expect("gone");
        assert!(matches!(unit.connected(), Err(Error::Unread { .. })));
        let request = Request {
            part: Part::Set,
            commit: "0".repeat(40),
            checkout: PathBuf::from("/srv/work/a"),
        };
        let unconnected = unit.built(None, &request, scratch.path());
        assert!(
            matches!(&unconnected, Err(Error::Unread { source, .. }) if source.kind() == std::io::ErrorKind::NotConnected),
            "{unconnected:?}"
        );
        // A connection whose builder ended it unasked: no build taken.
        let (store_side, builder_side) = UnixStream::pair().expect("a pair");
        builder_side
            .shutdown(std::net::Shutdown::Write)
            .expect("its end");
        let untaken = unit.built(Some(&store_side), &request, scratch.path());
        assert!(matches!(&untaken, Err(Error::Unaccepted)), "{untaken:?}");
    }

    /// Verifies: REQ-CI-6256. Technique: fault injection on the builder's
    /// word -- a connection it ended having said nothing, one that cannot be
    /// read. Oracle: the builder's protocol: a request taken is answered
    /// `building`; nothing said is no build taken, a connection unread an
    /// error of its own.
    #[test]
    fn a_builder_that_said_nothing_took_nothing() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let laid = Laid {
            place: scratch.path().to_path_buf(),
            owner: own(),
        };
        let request = Request {
            part: Part::Set,
            commit: "0".repeat(40),
            checkout: PathBuf::from("/srv/work/a"),
        };
        let (store_side, builder_side) = UnixStream::pair().expect("a pair");
        builder_side
            .shutdown(std::net::Shutdown::Write)
            .expect("its end");
        let silent = built_on(&store_side, &request, scratch.path(), Duration::ZERO, &laid);
        assert!(matches!(&silent, Err(Error::Unaccepted)), "{silent:?}");
        // A word of no form: no build, said.
        let (store_side, builder_side) = UnixStream::pair().expect("a pair");
        let mut saying = &builder_side;
        saying.write_all(b"what?\n").expect("said");
        let odd = built_on(&store_side, &request, scratch.path(), Duration::ZERO, &laid);
        assert!(
            matches!(&odd, Err(Error::Unbuilt(said)) if said == "what?"),
            "{odd:?}"
        );
        // A request of no form, to the builder: refused before any build.
        let (store_side, builder_side) = UnixStream::pair().expect("a pair");
        let mut asking = &store_side;
        asking.write_all(b"nonsense\n").expect("asked");
        let refused = build_served(&builder_side, scratch.path(), &Commits);
        assert!(matches!(&refused, Err(Error::Request(_))), "{refused:?}");
        // Nothing to read yet, and the read not waited for: an error, no
        // refusal.
        let (store_side, _builder_side) = UnixStream::pair().expect("a pair");
        store_side.set_nonblocking(true).expect("set");
        let unread = built_on(&store_side, &request, scratch.path(), Duration::ZERO, &laid);
        assert!(matches!(&unread, Err(Error::Unread { .. })), "{unread:?}");
    }

    /// What the commit of [`the_builder_builds_the_commit_it_fetched_by_its_own_driver`]
    /// runs as its driver: the words it was given laid into the directory
    /// after `--into`, and a failure for the tested programs.
    const DRIVER: &str = "fn main() {\n    \
                          let words: Vec<String> = std::env::args().skip(1).collect();\n    \
                          if words.iter().any(|word| word == \"--tested\") {\n        \
                          eprintln!(\"no tested programs here\");\n        \
                          std::process::exit(1);\n    \
                          }\n    \
                          let into = &words[words.len() - 1];\n    \
                          std::fs::write(format!(\"{into}/said\"), words.join(\" \")).expect(\"laid\");\n\
                          }\n";

    /// Verifies: REQ-CI-6256. Technique: scenario with a commit of the test's
    /// own whose driver stands in for the release's: its `cargo xtask` an
    /// alias of its own program. Oracle: specification -- the builder builds
    /// the commit it fetched by the commit's own driver into the build's entry
    /// directory, and says a build that failed.
    #[test]
    fn the_builder_builds_the_commit_it_fetched_by_its_own_driver() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let repo = scratch.path().join("repository");
        for directory in [".cargo", "driver/src"] {
            std::fs::create_dir_all(repo.join(directory)).expect("made");
        }
        for (file, text) in [
            (
                ".cargo/config.toml",
                "[alias]\nxtask = \"run --quiet --manifest-path driver/Cargo.toml --\"\n",
            ),
            (
                "driver/Cargo.toml",
                "[package]\nname = \"driver\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
            ),
            (
                "driver/Cargo.lock",
                "version = 4\n\n[[package]]\nname = \"driver\"\nversion = \"0.1.0\"\n",
            ),
            ("driver/src/main.rs", DRIVER),
        ] {
            std::fs::write(repo.join(file), text).expect("written");
        }
        let git = |arguments: &[&str]| {
            crate::repository::asked(&repo, arguments, None).expect("git agrees");
        };
        git(&["init", "-q"]);
        git(&["add", "-A"]);
        git(&[
            "-c",
            "user.name=test",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "one",
        ]);
        let commit = String::from_utf8_lossy(
            &crate::repository::asked(&repo, &["rev-parse", "HEAD"], None).expect("git agrees"),
        )
        .trim()
        .to_owned();
        let request = Request {
            part: Part::Set,
            commit,
            checkout: repo,
        };
        let work = scratch.path().join("work");
        std::fs::create_dir(&work).expect("made");
        let into = Commits.compiled(&request, &work).expect("built");
        assert_eq!(into, work.join("entry"));
        assert_eq!(
            std::fs::read_to_string(into.join("said")).expect("laid"),
            format!("__store write --into {}", into.display())
        );
        let tested = scratch.path().join("tested");
        std::fs::create_dir(&tested).expect("made");
        let failed = Commits.compiled(
            &Request {
                part: Part::Tested,
                ..request
            },
            &tested,
        );
        assert!(
            matches!(&failed, Err(Error::Failed { said, .. }) if said.contains("no tested programs")),
            "{failed:?}"
        );
    }
}

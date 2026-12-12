// SPDX-License-Identifier: Apache-2.0

//! `apt` — the one place a Debian package is installed.
//!
//! The base module [§5a] names, and the only one that runs somebody else's
//! program. §3's ban is about atomos's own build process needing a program on
//! the operator's machine; installing packages means running `apt`, `dpkg` and
//! the maintainer scripts the packages carry, and there is no version of that
//! which does not. [§15.5] grants it under four conditions, and this module is
//! where all four are kept:
//!
//! | | |
//! | --- | --- |
//! | **Where** | In the [build sandbox](../../../docs/build/sandbox.md), never in the builder's own process |
//! | **Which binary** | `/usr/bin/apt-get` from the image being built, by absolute path, never from a `PATH` |
//! | **Network** | One mirror, written by this module into the sources file |
//! | **Environment** | Fixed here: non-interactive, no recommends, no prompts, one locale |
//!
//! ## What this module decides, and no caller can
//!
//! - **No recommends and no suggests.** Every package is attack surface and,
//!   under the RAM overlay model, memory spent immediately (§12). What a
//!   system needs is written down; what a package thinks it might like is not.
//! - **Nothing is interactive.** `DEBIAN_FRONTEND=noninteractive` and a
//!   frontend that cannot ask, because a build that stops on a question is a
//!   build that hangs in somebody's pipeline at three in the morning.
//! - **One mirror.** The sources file is written by this module, so "no
//!   network beyond the configured mirror" is a fact about the image rather
//!   than a hope about the machine.
//! - **The index does not ship.** `/var/lib/apt/lists` is fifty megabytes of
//!   something a system with no package manager will never read, and it is
//!   emptied afterwards along with the downloaded archives and the logs; the
//!   directories, which are apt's own, stay.
//! - **The base image is brought up to the archive first.** Every image's
//!   first package step is this module's own: the base image's packages
//!   upgraded to the versions the archive's verified indexes name, before
//!   any other step installs anything ([Q-284], [`UPGRADE`]). A base image is
//!   rebuilt on Docker's schedule and the archive on Debian's, and a security
//!   update published between the two would otherwise reach every package
//!   but the ones the image started with.
//! - **A plain package brings programs; a service runs only through a
//!   module** (Q-398). Every link a package's maintainer script made to
//!   start a unit -- a service, a socket, a timer, a path -- is taken back
//!   after every run, whoever asked for the package, but systemd's own; a
//!   module that runs a unit enables it itself ([`crate::package_units`]).
//! - **Nothing made for one machine ships.** A key, a certificate or an
//!   identity a maintainer script makes as it is installed is made in the
//!   sandbox, and would be the same on every machine built from the
//!   configuration. After every run, whichever module or `packages` list
//!   asked for the package, the catalogue in [`crate::machine_unique`] takes
//!   it out and puts in its place what the machine needs: a unit that makes
//!   the machine's own at its start, where a package's programs expect it.
//!
//! ## The lock list
//!
//! Builds still run against the mirror as it is today, and the same
//! configuration a week later is a different image: [§13]'s permanent
//! exception. The owner decided on 2026-12-12 to reverse that: images are to
//! be built from a lock list kept with the project and raised every night,
//! so that security updates still flow in without anyone maintaining a pin
//! file. Until that is built, the list a build resolves -- each step's share
//! of it apt's answer to `--print-uris` -- is the one its record holds, and a
//! build from the record takes exactly it
//! ([the packages](../../../docs/build/packages.md)).
//!
//! [§5a]: ../../../CONTRIBUTING.md
//! [§15.5]: ../../../CONTRIBUTING.md
//! [§13]: ../../../CONTRIBUTING.md
//! [Q-284]: ../../../docs/QUESTIONS.md

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_modulekit::sandbox::Wanted;
use atomos_modulekit::step::Step;
use atomos_modulekit::upstream::{Archive, Release, Upstream};

use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "apt";

/// Every component Debian has, because hardware support matters more than a
/// purity argument nobody at a console cares about (§12c).
///
/// All four, always: the image is Debian stable and nothing older (§12c), so
/// there is no release without `non-free-firmware` to make an exception for.
const COMPONENTS: &str = "main contrib non-free non-free-firmware";

/// Where the packages come from.
const MIRROR: &str = "http://deb.debian.org/debian";

/// And where the security updates do, which is a different archive rather than
/// a suite of the first one.
const SECURITY: &str = "http://deb.debian.org/debian-security";

/// The keys the archive is checked against, as the base image ships them and
/// the sources file names them. The `.gpg` name is a link to this.
const KEYRING: &str = "/usr/share/keyrings/debian-archive-keyring.pgp";

/// The one file that says where packages come from.
const SOURCES: &str = "/etc/apt/sources.list.d/debian.sources";

/// What apt is, in the image.
const APT_GET: &str = "/usr/bin/apt-get";

/// dpkg, which installs a package atomos built ([`install_local`]): from the
/// image, by its absolute path.
const DPKG: &str = "/usr/bin/dpkg";

/// What is taken out again afterwards.
///
/// None of it is part of a system with no package manager: the index is read
/// by nothing, the archives were already unpacked, and the logs are a record
/// of the build rather than of the machine.
///
/// `/var/cache/man` is the same shape as `/var/cache/ldconfig` below: an index
/// of a tree that will not exist again, built inside the sandbox, and `man`
/// finds a page without it.
///
/// `/var/cache/ldconfig` is there for a sharper reason, and a test found it:
/// `ldconfig`'s auxiliary cache records the **inode numbers and timestamps** of
/// the libraries it scanned, which on a build machine are the numbers of a
/// temporary sandbox that will not exist again. Two installations of the same
/// package a second apart produced two different files, which made every image
/// differ from the last one for a reason nobody could see (§13). `ldconfig`
/// rebuilds it on the target when it needs it.
///
/// `/var/cache/debconf` is the answers `dpkg` asked for while installing, and
/// two copies of a one-and-a-half-megabyte template database — the live one and
/// the `-old` one beside it. Nothing on a machine with no interactive package
/// management reads either, and `debconf` makes what it needs again if anything
/// ever does.
///
/// The dashed account files are what `useradd` leaves when a package's script
/// creates a service account: `/etc/passwd-` and its three siblings are the
/// previous contents of files this project writes itself, which makes them a
/// record of the build rather than part of the machine.
///
/// The directories among them are the packages' own — `apt` ships the first
/// three, `libc-bin`, `man-db` and `debconf` the others — so they stay, and
/// what is in them goes (§12a, Q-055): every file and link, and no directory,
/// which keeps the ones a package ships beneath them, such as `partial/`.
const EMPTIED: &[&str] = &[
    "/var/lib/apt/lists",
    "/var/cache/apt/archives",
    "/var/log/apt",
    "/var/cache/ldconfig",
    "/var/cache/man",
    "/var/cache/debconf",
];

/// The rest of it: files no package ships, which go whole. The logs no
/// package ships go as well, by [`logs_no_package_ships`].
const NOT_SHIPPED: &[&str] = &[
    "/etc/passwd-",
    "/etc/group-",
    "/etc/shadow-",
    "/etc/gshadow-",
    LOCAL_ARCHIVES,
];

/// The one log file no package ships that stays: `wtmp.db`, `sshd`'s through
/// libwtmpdb, the named exception (CONTRIBUTING §12d).
const A_LOG_THAT_STAYS: &str = "/var/log/wtmp.db";

/// The logs `dpkg`, `update-alternatives` and `fontconfig` keep of their own,
/// which are links to `/dev/null` in every image: everything logs to the
/// journal (the owner's rule, 2026-10-17), and none of them can be told to.
///
/// `dpkg`'s is named in Debian's `/etc/dpkg/dpkg.cfg`, which `dpkg` reads
/// *after* every file in `dpkg.cfg.d` -- so no file of ours can move it, and
/// changing Debian's is §12a's to forbid. `update-alternatives` takes its log
/// from nothing but its command line, which maintainer scripts write; and
/// `fontconfig`'s script sends what `fc-cache` prints into its file by a
/// redirection of its own -- found by the acceptance test, in a kiosk's image.
/// Each opens the file to write into it and follows a link, so a link to
/// `/dev/null` is a log of nothing, on the target and in the sandbox alike.
/// What `dpkg` did reaches the journal by its status logger instead
/// (`DPKG_SETTINGS`). The price is `fc-cache`'s words on a failure: the step
/// still fails, with `fontconfig`'s own message, and they are not kept.
///
/// Made before the first install and again after every one, so that nothing
/// a package does leaves a file there.
const TO_NOWHERE: &[&str] = &[
    "/var/log/dpkg.log",
    "/var/log/alternatives.log",
    "/var/log/fontconfig.log",
];

/// Where a log of nothing points.
const NOWHERE: &str = "/dev/null";

/// What the image does not carry, because the target makes it itself.
///
/// `/var/log/journal` arrives as a side effect: a package with a `tmpfiles.d`
/// snippet makes dpkg run `systemd-tmpfiles --create`, which creates the
/// journal directory **and puts an ACL on it** — the default access entry that
/// lets `adm` read the journal.
///
/// squashfs cannot store an ACL: it keeps an attribute's prefix as a number
/// and has one for `user.`, `trusted.` and `security.` only. The packer refuses
/// rather than dropping it, which is right ([Q-023](../../../docs/QUESTIONS.md))
/// — an image quietly missing an access rule is worse than a build that stops.
///
/// So the directory is not shipped, which is where it always belonged: a
/// persistent journal inside a read-only image is a contradiction, and one in
/// a RAM overlay is a log that dies with the machine. On the target it is the
/// journal's subvolume on the first pool, mounted there, or nothing at all and
/// the journal in memory (`crate::journal`).
const CREATED_ON_THE_TARGET: &[&str] = &["/var/log/journal"];

/// What the packages arrange to happen periodically, and this machine cannot.
///
/// Debian's presets enable three timers that make sense on a machine somebody
/// administers and none at all on this one:
///
/// - `apt-daily` and `apt-daily-upgrade` fetch indexes and install upgrades. An
///   image updates by **being replaced** — a new UKI, built from the same
///   configuration against today's mirror (§13) — so these are a daily
///   network call that can achieve nothing, writing into a RAM overlay.
/// - `dpkg-db-backup` tars `/var/lib/dpkg` into `/var/backups` every day. The
///   database is inside a read-only image and the copy would land in RAM,
///   growing for as long as the machine is up.
///
/// The cron scripts beside them are the same two jobs again, for a machine with
/// `cron` installed and no systemd. They are files the packages ship, so they
/// stay (§12a): see `APT_SETTINGS`.
///
/// `fstrim.timer` is deliberately **left alone**: there is nothing to trim in a
/// squashfs, and there will be something to trim on the data partition. Like
/// these three, the base image brings it enabled, and what was there before
/// an install is no install's to take back (Q-398).
const NOT_ON_THIS_MACHINE: &[&str] = &[
    "apt-daily.timer",
    "apt-daily-upgrade.timer",
    "dpkg-db-backup.timer",
];

/// What the periodic jobs are enabled for.
const TIMERS: &str = "timers.target";

/// What the base image decided about how `apt` and `dpkg` behave here.
///
/// `debian:trixie-slim` ships six files that change how packages are installed:
/// no `fsync`, no translations, compressed indexes, the archive cache deleted
/// after every run, suggested packages counted as removable — and a
/// `path-exclude` list that strips the documentation and manual pages out of
/// **every package this project installs**.
///
/// The effects are mostly what we would choose, and the decisions are not ours:
/// they belong to whoever builds the base image, they change when that changes,
/// and an operator reading `/etc/dpkg/dpkg.cfg.d` on a machine this project
/// built finds a file called `docker` on it. So they go, and what this project
/// wants is written down in its own file with the reason in it
/// ([Q-055](../../../docs/QUESTIONS.md)).
///
/// Not a package's files: nothing on a Debian machine owns them, which is why
/// removing them is not §12a's business.
const NOT_OUR_DECISION: &[&str] = &[
    "/etc/dpkg/dpkg.cfg.d/docker",
    "/etc/dpkg/dpkg.cfg.d/docker-apt-speedup",
    "/etc/apt/apt.conf.d/docker-clean",
    "/etc/apt/apt.conf.d/docker-gzip-indexes",
    "/etc/apt/apt.conf.d/docker-no-languages",
    "/etc/apt/apt.conf.d/docker-autoremove-suggests",
];

/// Where this project says how `dpkg` installs a package.
const DPKG_CONFIGURATION: &str = "/etc/dpkg/dpkg.cfg.d/99-atomos";

/// And how `apt` fetches one.
const APT_CONFIGURATION: &str = "/etc/apt/apt.conf.d/99-atomos.conf";

/// What `dpkg` leaves out of a package, and what it keeps.
///
/// The numbers are high so that this file has the last word in a directory read
/// in alphabetical order.
const DPKG_SETTINGS: &str = "\
# How dpkg installs a package on a machine this project built. Written by
# atomos, not inherited: the base image ships a file of its own with different
# answers, and a decision that arrives with somebody else's image is one that
# changes without us (Q-055).

# No fsync. Every package is installed into a sandbox that is thrown away and
# then read back as data, so durability of the sandbox's filesystem buys
# nothing at all.
force-unsafe-io

# What dpkg does -- each package as it is unpacked, configured or removed --
# goes to the journal, as everything does; the versions are in its database.
# Its own log file is named in Debian's dpkg.cfg, which dpkg reads after this
# one, so that file is a link to /dev/null instead. Where there is no journal,
# as in the build's sandbox, the record goes nowhere: the build's log has what
# apt printed.
status-logger \"systemd-cat --identifier=dpkg 2>/dev/null || exec cat >/dev/null\"

# Translations of program messages are left out. A machine has one locale, this
# project's own output is English (§1), and the files are tens of megabytes.
path-exclude /usr/share/locale/*
path-include /usr/share/locale/all_languages

# Packaging metadata that means something to a Debian developer and nothing on
# a machine that will never build a package.
path-exclude /usr/share/lintian/overrides/*
path-exclude /usr/share/linda/*

# Documentation for desktops this image does not have.
path-exclude /usr/share/doc/kde/HTML/*/*
path-exclude /usr/share/gnome/help/*/*
path-exclude /usr/share/omf/*/*-*.emf

# And what is deliberately **kept**, against the base image's own answer:
# /usr/share/doc, /usr/share/man and /usr/share/info. An atomos machine is one
# where `man nft` works for somebody sitting at the console at three in the
# morning, and a few megabytes is not a reason to take that away.
";

/// What `apt` does, and does not, while it fetches.
///
/// And what turns off the cron half of the daily package update, past the
/// point where it already stops. `/etc/cron.daily/apt-compat` and
/// `/etc/cron.daily/dpkg` are files the `apt` and `dpkg` packages ship, and
/// §12a says nothing a package ships is deleted. Both end at once on a machine
/// systemd runs, which every machine this builds is — so they are inert even
/// the day somebody installs `cron`. Past that check `apt-compat` would read
/// `APT::Periodic`, and every one of those keys is zero here; `dpkg`'s reads
/// nothing, and would back up a database that is in a read-only image.
///
/// Neutralised rather than deleted, which is the pattern everywhere: a file that
/// was removed leaves an image that no longer matches the packages it says it
/// holds, and the reason it went is nowhere near where it was
/// ([Q-057](../../../docs/QUESTIONS.md)).
const APT_SETTINGS: &str = "\
// How apt behaves on a machine this project built. Written by atomos rather
// than inherited from the base image (Q-055).

// No log of apt's own: everything logs to the journal, and apt has no way to
// hand it what was asked, what dpkg printed or the plan it solved. Empty is
// apt's own word for none -- not /dev/null, which the planner's log would
// replace with a file of its own. What was installed reaches the journal from
// dpkg, through its status logger.
Dir::Log::Terminal \"\";
Dir::Log::History \"\";
Dir::Log::Planner \"\";

// No translated package descriptions: another language's copy of a description
// nothing on this machine will show.
Acquire::Languages \"none\";

// The indexes stay compressed on disk. They are taken out of the image
// afterwards either way -- a system with no package manager reads none of them
// -- and until then they are a quarter of the size.
Acquire::GzipIndexes \"true\";

// apt's parse of the lists, kept beside the lists, which the build shares
// between its steps and its runs and which never become part of the image:
// without it every apt command of every step reads all of them again, a
// second and more of each small step (measurement 0027). The parse that adds
// what is installed is not kept: it changes with every step, and keeping it
// measured no faster.
Dir::Cache::pkgcache \"\";
Dir::Cache::srcpkgcache \"/var/lib/apt/lists/srcpkgcache.bin\";

// A suggested package is not a reason to keep something installed.
Apt::AutoRemove::SuggestsImportant \"false\";

// Nothing periodic. The cron script the apt package ships is still there --
// nothing a package ships is deleted (§12a) -- and ends at once where systemd
// runs; past that it reads these keys, and zero is what it treats as
// \"never\". An image updates by being replaced, so a daily fetch could
// achieve nothing even if there were somewhere to put the result.
APT::Periodic::Enable \"0\";
APT::Periodic::Update-Package-Lists \"0\";
APT::Periodic::Download-Upgradeable-Packages \"0\";
APT::Periodic::Unattended-Upgrade \"0\";
APT::Periodic::AutocleanInterval \"0\";
";

/// What a caller asks for.
///
/// The rich face (§5b): the packages, and room for what a package module will
/// need next — holding a version back, taking something out — without a caller
/// ever being able to ask for the standards above to be dropped.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Request {
    /// What to install, by name. Sorted and deduplicated before anything runs,
    /// so that two configurations asking for the same set do the same work.
    pub packages: Vec<String>,
}

/// A step that installs packages, as the plan sees it (Q-106).
///
/// It runs programs, and a program can write anywhere. What those programs
/// read of other steps' work is declared rather than watched -- nothing short
/// of tracing them could see it -- and it is two things: the account
/// databases, which every package that adds a system user reads to choose its
/// ids, and the release this module reads to name the archive. Not the files
/// other steps write for the machine: a package's scripts do not read the
/// machine's name or its timezone, and taking them to would put every cheap
/// step an operator edits in front of every expensive one.
///
/// And which packages it installs, by name, so that every name of every step
/// is looked up in the archive's index before any step runs (Q-090). A step
/// that installs something it did not name here installs it unchecked, which
/// the contract test in `tests/installs.rs` refuses for every module.
#[must_use]
pub fn installing<Name: Into<String>>(
    step: Step,
    packages: impl IntoIterator<Item = Name>,
) -> Step {
    [
        "etc/passwd",
        "etc/group",
        "etc/shadow",
        "etc/gshadow",
        "usr/lib/os-release",
    ]
    .into_iter()
    .fold(step.writes_anything().installs(packages), |step, path| {
        step.reads(Place::path(path))
    })
}

/// Install packages into the image.
///
/// The interface other modules call (§5a). It writes the sources file, runs
/// `apt-get` in the sandbox, and takes the index back out.
///
/// # Errors
///
/// [`Error::Sandboxed`] if `apt-get` refused or there was nowhere to run it,
/// [`Error::Tree`] if the image would not take the sources file.
pub fn install(build: &mut Build<'_>, request: &Request) -> Result<(), Error> {
    let mut packages = request.packages.clone();
    packages.sort_unstable();
    packages.dedup();
    if packages.is_empty() {
        return Ok(());
    }
    as_the_packages(build, Doing::Installing(&packages))
}

/// Bring the packages of the tree `build` holds up to the versions the
/// archive's verified indexes name, as [`UPGRADE`] does for the image: what
/// an environment a recipe is built in is brought to first (decision 0056).
///
/// # Errors
///
/// As [`install`].
pub fn upgrade(build: &mut Build<'_>) -> Result<(), Error> {
    as_the_packages(build, Doing::Upgrading)
}

/// A package atomos built itself (decision 0056): its file name, as dpkg
/// names one -- `<name>_<version>_<architecture>.deb` -- and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local {
    /// Its file name.
    pub file: String,
    /// The package.
    pub deb: Vec<u8>,
}

/// Where a package atomos built is laid for dpkg, and taken away again with
/// the rest of [`NOT_SHIPPED`]. Not apt's archives, which the sandbox hands
/// the programs a directory of the build's own as.
const LOCAL_ARCHIVES: &str = "/var/cache/atomos";

/// Install a package atomos built, as Debian's are installed: by dpkg, in the
/// sandbox, under the standards above, its maintainer scripts run and the
/// file it came in taken away again. What it depends on is the caller's to
/// have installed first, by [`install`], so that every package from the
/// archive is one a verified index names.
///
/// # Errors
///
/// [`Error::Unsupported`] for a file name that is not a package's, and as
/// [`install`].
pub fn install_local(build: &mut Build<'_>, local: &Local) -> Result<(), Error> {
    let named = !local.file.contains('/')
        && local.file.matches('_').count() == 2
        && std::path::Path::new(&local.file)
            .extension()
            .is_some_and(|extension| extension == "deb");
    if !named {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{:?} is not a package's file name, <name>_<version>_<architecture>.deb",
                local.file
            ),
        });
    }
    let path = format!("{LOCAL_ARCHIVES}/{}", local.file);
    let before = build.image.by_modules().clone();
    let laid = build.image.write(&path, &local.deb, 0o644);
    build.image.by_modules_as_before(before);
    laid.map_err(|source| Error::tree(ID, format!("laying {} down", local.file), source))?;
    as_the_packages(build, Doing::Unpacking(&path))
}

/// What apt is asked to do.
#[derive(Debug, Clone, Copy)]
enum Doing<'a> {
    /// Install these, sorted and each once.
    Installing(&'a [String]),
    /// Bring the image's packages up to the archive: [`UPGRADE`].
    Upgrading,
    /// Install the package atomos built at this path, with dpkg.
    Unpacking(&'a str),
}

impl Doing<'_> {
    /// What it is, as a message says it.
    fn said(self) -> String {
        match self {
            Self::Installing(packages) => format!("installing {}", packages.join(", ")),
            Self::Upgrading => "upgrading the base image's packages".to_owned(),
            Self::Unpacking(path) => format!("installing {path}, which atomos built"),
        }
    }
}

/// [`with_apt`], with what it writes recorded as the packages' side of the
/// step rather than as the calling module's.
fn as_the_packages(build: &mut Build<'_>, doing: Doing<'_>) -> Result<(), Error> {
    // What this does -- the package manager's configuration, the sandbox, the
    // residue it tidies afterwards -- is the packages' side of the step, which
    // every module that installs anything shares. What the calling module
    // writes itself is what it answers for (§11c), and that stays recorded.
    let before = build.image.by_modules().clone();
    let done = with_apt(build, doing);
    build.image.by_modules_as_before(before);
    done
}

/// Run apt for `doing`, with every write recorded as a module's.
fn with_apt(build: &mut Build<'_>, doing: Doing<'_>) -> Result<(), Error> {
    // Written before anything runs, because it is what "no network beyond the
    // configured mirror" means: the image says where its packages come from.
    let suite = suite_of(build.image)?;
    tracing::debug!("apt, {} from {suite}", doing.said());
    systemfile::install(
        build.image,
        &SystemFile {
            path: SOURCES.to_owned(),
            contents: sources(&suite),
            because: "the one mirror packages come from (§15.5), with every component \
                      Debian has (§12c)"
                .to_owned(),
        },
    )?;

    // And before anything runs for the same reason: how a package is installed
    // is this project's decision, and the base image brought somebody else's.
    ours_rather_than_the_base_images(build)?;

    // What the image holds at every path anybody is guarding, before somebody
    // else's software is let near it. See `taken`.
    let ours = guarded(build);

    // apt reaches no network (§15.5). It reads the indexes the build
    // verified and put where it reads them; what it would download for this
    // work, it says, and the build fetches each file for it, held to the
    // hash those indexes name; then it installs from what is there.
    let refused = |refusal| Error::sandboxed(ID, doing.said(), refusal);
    // A package atomos built is all there is to install: what it depends on
    // was installed before, from the archive, by the caller.
    if let Some(asking) = asking(doing) {
        let said = build
            .sandbox
            .ask(build.image, &asking, &environment())
            .map_err(refused)?;
        let files = wanted(&said)?;
        build.sandbox.fetch(&files).map_err(refused)?;
    }
    // What starts a unit before the install: what a module or the base image
    // decided, which stays.
    let enabled = crate::package_units::enabling(build.image);
    // The image is what apt left, and what changed is what the filesystem it
    // ran on recorded -- so that the step's cached layer holds what this
    // step did and not a copy of a root filesystem.
    build
        .sandbox
        .run(build.image, &commands(doing), &environment())
        .map_err(refused)?;

    // A plain package brings programs, and a service runs only through a
    // module (Q-398): what the packages' scripts enabled is taken back,
    // whoever asked for the packages, and a module that runs a unit enables
    // it itself after its install. Before anything below enables a unit of
    // atomos's own.
    crate::package_units::take_back(build.image, &enabled)?;

    // What a maintainer script made for the machine it believed it was on
    // -- a key, a certificate, an identity -- it made for the sandbox, which
    // is not a machine: the same in every image built from this
    // configuration. Taken out after every run, whoever asked for the
    // package, and what the machine needs of it made there at its start
    // (`crate::machine_unique`).
    crate::machine_unique::forget(build.image)?;

    logs_no_package_ships(build.image)?;
    for path in NOT_SHIPPED.iter().chain(CREATED_ON_THE_TARGET) {
        build
            .image
            .remove(path)
            .map_err(|source| Error::tree(ID, format!("taking {path} back out"), source))?;
    }
    for directory in EMPTIED {
        empty(build.image, directory)?;
    }
    to_nowhere(build.image)?;

    // The base image's own links, which were there before any install and so
    // are no install's to take back (`crate::package_units`); an upgrade of
    // `apt` that enabled them again had its links taken back already.
    for unit in NOT_ON_THIS_MACHINE {
        crate::systemd::disable(build.image, unit, TIMERS)?;
    }

    // Last, so that what this module takes back out is not reported as
    // something a package put there: the question nobody was asking until a
    // keymap disappeared.
    taken(build, &ours, doing)
}

/// Where every package keeps the list of the files it ships.
const SHIPPED_LISTS: &str = "var/lib/dpkg/info/";

/// Where logs are kept, which on this machine is the journal's alone.
const LOGS: &str = "var/log/";

/// Take out every file under `/var/log` that no package ships: what a
/// maintainer script made there at install. Among them the three login
/// records `base-files`' script makes (Q-145), `wtmp`, `btmp` and `lastlog`
/// -- what writes them, `agetty`, `login`, `systemd-update-utmp`, writes only
/// into a file that is there -- and nginx-common's `access.log` and
/// `error.log`, empty, for a daemon that on this machine logs to the journal
/// (found on the test laptop, 2026-12-09). Everything logs to the journal
/// (CONTRIBUTING §12d), and a file beside it is a log nobody keeps, or a
/// record of the sandbox. A file a package ships stays (§12a), and so do the
/// links of [`TO_NOWHERE`], which are no files, and [`A_LOG_THAT_STAYS`].
fn logs_no_package_ships(image: &mut Rootfs) -> Result<(), Error> {
    let shipped: BTreeSet<&str> = image
        .entries()
        .iter()
        .filter(|(path, _)| {
            path.strip_prefix(SHIPPED_LISTS)
                .and_then(|name| name.strip_suffix(".list"))
                .is_some_and(|package| !package.contains('/'))
        })
        .filter_map(|(_, entry)| match &entry.content {
            Content::File(list) => std::str::from_utf8(list).ok(),
            _ => None,
        })
        .flat_map(str::lines)
        .collect();
    let made: Vec<String> = image
        .entries()
        .iter()
        .filter(|(path, entry)| {
            path.starts_with(LOGS)
                && matches!(entry.content, Content::File(_))
                && !shipped.contains(format!("/{path}").as_str())
                && format!("/{path}") != A_LOG_THAT_STAYS
        })
        .map(|(path, _)| format!("/{path}"))
        .collect();
    for path in made {
        tracing::debug!("{path}: a log file no package ships, taken out");
        image
            .remove(&path)
            .map_err(|source| Error::tree(ID, format!("taking {path} back out"), source))?;
    }
    Ok(())
}

/// Say how `apt` and `dpkg` behave here, and take the inherited answer away.
///
/// Before the first install rather than after: a `path-exclude` that is still
/// there when `dpkg` runs has already decided what the package contains.
fn ours_rather_than_the_base_images(build: &mut Build<'_>) -> Result<(), Error> {
    for path in NOT_OUR_DECISION {
        build
            .image
            .remove(path)
            .map_err(|source| Error::tree(ID, format!("taking {path} back out"), source))?;
    }
    to_nowhere(build.image)?;
    for (path, contents) in [
        (DPKG_CONFIGURATION, DPKG_SETTINGS),
        (APT_CONFIGURATION, APT_SETTINGS),
    ] {
        systemfile::install(
            build.image,
            &SystemFile {
                path: path.to_owned(),
                contents: contents.to_owned(),
                because: "how a package is installed is this project's decision (Q-055)".to_owned(),
            },
        )?;
    }
    Ok(())
}

/// Make each of [`TO_NOWHERE`] a link to `/dev/null`, whatever is there.
fn to_nowhere(image: &mut Rootfs) -> Result<(), Error> {
    for path in TO_NOWHERE {
        image
            .remove(path)
            .and_then(|_| image.link(path, NOWHERE))
            .map_err(|source| Error::tree(ID, format!("making {path} a log of nothing"), source))?;
    }
    Ok(())
}

/// What the image holds at every path this build is guarding.
///
/// Both halves of "ours": what earlier steps wrote, which the build records
/// (§12), and what *this* step has written so far — a module that writes a
/// file and then installs a package is the case that started this, and its
/// own file is not in the record yet.
/// Only paths that are **there**: a path an earlier step took away is not one
/// this project is holding, and a package putting something back where we
/// removed something is not a configuration being overwritten.
fn guarded(build: &Build<'_>) -> BTreeMap<String, Entry> {
    build
        .written
        .guarded()
        .into_iter()
        .map(str::to_owned)
        .chain(
            // What modules have written in this step so far -- not what an
            // earlier run of the sandbox in it brought, which is the
            // packages' work rather than a module's decision.
            build
                .image
                .by_modules()
                .iter()
                // A path its module declared replaceable is expected to go,
                // whether an earlier step wrote it or this one did.
                .filter(|path| build.written.permitted_by(path).is_none())
                .cloned(),
        )
        .filter_map(|path| {
            let held = build.image.entries().get(&path)?.clone();
            Some((path, held))
        })
        .collect()
}

/// Refuse a build in which a package replaced one of our files.
///
/// Not a warning: an image whose configuration was quietly overwritten is an
/// image that does something other than what its file says, and the whole
/// point of a build that stops is that somebody finds out while they are still
/// looking at it (§12).
fn taken(build: &Build<'_>, ours: &BTreeMap<String, Entry>, doing: Doing<'_>) -> Result<(), Error> {
    for (path, before) in ours {
        // What this module corrects after every run is this module's own doing
        // and not a package's: the machine identity a maintainer script made,
        // and the things a system with no package manager never reads.
        if corrected(path, before) {
            continue;
        }
        if build.image.entries().get(path) == Some(before) {
            continue;
        }
        // A path this step wrote itself is not in the record; one that is
        // names the module that will be surprised.
        let whose = build.written.guards(path).map_or_else(
            || "this step".to_owned(),
            |module| format!("the {module} module"),
        );

        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{} replaced /{path}, which {whose} wrote. A package that takes one of this \
                 project's files leaves an image that does something other than what its \
                 configuration says, and nothing else would have noticed. Either write what the \
                 package expects to find there, or -- if losing it is genuinely expected -- say \
                 so in that module's `replaceable`, where the next reader will ask why",
                doing.said()
            ),
        });
    }
    Ok(())
}

/// Take every file and link beneath `directory` out, and leave every directory.
fn empty(image: &mut Rootfs, directory: &str) -> Result<(), Error> {
    let files: Vec<String> = image
        .entries()
        .iter()
        .filter(|(path, entry)| beneath(directory, path) && entry.content != Content::Directory)
        .map(|(path, _)| format!("/{path}"))
        .collect();
    for path in files {
        image
            .remove(&path)
            .map_err(|source| Error::tree(ID, format!("emptying {directory}"), source))?;
    }
    Ok(())
}

/// Whether `path`, as the tree names it, lies strictly beneath `root`.
fn beneath(root: &str, path: &str) -> bool {
    path.strip_prefix(root.trim_start_matches('/'))
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether this module rewrites or removes a path, which held `before`, after
/// every run.
fn corrected(path: &str, before: &Entry) -> bool {
    let under = |root: &str| path == root.trim_start_matches('/') || beneath(root, path);
    crate::machine_unique::corrects(path)
        || NOT_SHIPPED.iter().any(|root| under(root))
        || TO_NOWHERE.iter().any(|root| under(root))
        || (before.content != Content::Directory && EMPTIED.iter().any(|root| beneath(root, path)))
        || CREATED_ON_THE_TARGET.iter().any(|root| under(root))
        || NOT_OUR_DECISION.iter().any(|root| under(root))
        || NOT_ON_THIS_MACHINE.iter().any(|unit| {
            path.strip_prefix(&crate::systemd::DIRECTORY[1..])
                .is_some_and(|wants| wants == format!("/{TIMERS}.wants/{unit}"))
        })
}

/// The sources file, in the format apt reads today.
fn sources(suite: &str) -> String {
    format!(
        "Types: deb\n\
         URIs: {MIRROR}\n\
         Suites: {suite} {suite}-updates\n\
         Components: {COMPONENTS}\n\
         Signed-By: {KEYRING}\n\
         \n\
         Types: deb\n\
         URIs: {SECURITY}\n\
         Suites: {suite}-security\n\
         Components: {COMPONENTS}\n\
         Signed-By: {KEYRING}\n"
    )
}

/// Which release the image being built *is*, as its own `os-release` says.
///
/// Read out of the image rather than taken from the configuration, and that is
/// the point: the sources file has to match the packages already in the tree, and
/// the tree is the only thing that knows which release those came from. A
/// configuration that asks for `stable` therefore gets the concrete codename
/// `stable` resolved to at the moment the base image was fetched — a moving suite
/// inside a finished image would be a machine whose sources drift away from its
/// own contents.
pub(crate) fn suite_of(image: &Rootfs) -> Result<String, Error> {
    let os_release = image
        .read("/usr/lib/os-release")
        .or_else(|| image.read("/etc/os-release"))
        .map_or_default(|bytes| String::from_utf8_lossy(bytes).into_owned());

    os_release
        .lines()
        .find_map(|line| line.strip_prefix("VERSION_CODENAME="))
        .map(|codename| codename.trim().trim_matches('"').to_owned())
        .filter(|codename| {
            !codename.is_empty()
                && codename
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
        .ok_or_else(|| Error::Unsupported {
            module: ID,
            problem: "the image does not say which Debian release it is: \
                      /usr/lib/os-release has no usable VERSION_CODENAME, and a sources file \
                      naming a release the tree is not would install packages from another one"
                .to_owned(),
        })
}

/// What runs: the work, and nothing else -- no shell line, and no refresh of
/// the indexes: the ones apt reads are the ones the build verified (§15.5).
/// Nor any tidying of the downloads: apt reads them from a directory of the
/// build's own, which goes with the build, and the build's pool keeps them
/// under the cache's ceiling (Q-213, `docs/build/packages.md`).
fn commands(doing: Doing<'_>) -> Vec<Vec<String>> {
    match doing {
        // dpkg by its absolute path, keeping a configuration file this
        // project wrote before the package arrived, as apt is told to.
        Doing::Unpacking(path) => vec![
            [DPKG, "--install", "--force-confold", path]
                .iter()
                .map(|argument| (*argument).to_owned())
                .collect(),
        ],
        Doing::Installing(_) | Doing::Upgrading => apt_get(doing, &[]).into_iter().collect(),
    }
}

/// What apt is asked first: the files the work would download, each a line
/// -- `'<url>' <file> <size> <hash>` -- and nothing for a file it has
/// already. The same arguments as the work's own, so that what it answers is
/// what the work then wants.
///
/// Nothing for a package atomos built: it is all there is, and dpkg needs
/// nothing fetched for it.
fn asking(doing: Doing<'_>) -> Option<Vec<String>> {
    // Quieter than the work: apt says what it is reading on its standard
    // output otherwise, which here is the answer.
    apt_get(doing, &["--print-uris", "--quiet=2"])
}

/// `apt-get` for `doing`, with this project's arguments and `more` before
/// the packages; none for what dpkg does alone.
///
/// An upgrade is `upgrade --with-new-pkgs`: a fix that needs a library the
/// image does not have yet brings it, where plain `upgrade` would hold the
/// fix back without a word; and nothing is removed, which `full-upgrade` may
/// do -- a package of the base image's taken away is a decision nobody wrote
/// down.
fn apt_get(doing: Doing<'_>, more: &[&str]) -> Option<Vec<String>> {
    let (verb, packages, also): (&str, &[String], &[&str]) = match doing {
        Doing::Installing(packages) => ("install", packages, &[]),
        Doing::Upgrading => ("upgrade", &[], &["--with-new-pkgs"]),
        Doing::Unpacking(_) => return None,
    };
    let mut command: Vec<String> = [
        APT_GET,
        verb,
        // The three that are standards rather than arguments (§5a): no
        // recommends, no suggests, and no question anybody has to answer.
        "--no-install-recommends",
        "--no-install-suggests",
        "--assume-yes",
        // apt writes progress a person would read and a log nobody can; this
        // is the log nobody has to scroll.
        "--quiet",
        // A configuration file this project wrote before the package arrived
        // is this image's answer, and the package's default does not replace
        // it. dpkg does this anyway when nobody can be asked; saying it is the
        // difference between a decision and a default nobody wrote down.
        "--option=Dpkg::Options::=--force-confold",
    ]
    .iter()
    .chain(also)
    .chain(more)
    .map(|argument| (*argument).to_owned())
    .collect();
    command.extend(packages.iter().cloned());
    Some(command)
}

/// The files apt said an install would download, read from what it printed
/// for `--print-uris`: a line each, its address quoted, its file, its size.
///
/// # Errors
///
/// [`Error::Unsupported`] for a line that is not one: what apt says is what
/// the build fetches, and a line read wrong is a file fetched wrong.
fn wanted(said: &[u8]) -> Result<Vec<Wanted>, Error> {
    let refused = |line: &str| Error::Unsupported {
        module: ID,
        problem: format!("apt said it would download {line:?}, which is not a file and its size"),
    };
    String::from_utf8_lossy(said)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let (url, rest) = line
                .strip_prefix('\'')
                .and_then(|line| line.split_once("' "))
                .ok_or_else(|| refused(line))?;
            let mut fields = rest.split_whitespace();
            let (Some(file), Some(size)) = (fields.next(), fields.next()) else {
                return Err(refused(line));
            };
            let usable = !url.is_empty()
                && !file.contains('/')
                && file != "."
                && file != ".."
                && std::path::Path::new(file)
                    .extension()
                    .is_some_and(|extension| extension == "deb");
            match size.parse() {
                Ok(size) if usable => Ok(Wanted {
                    url: url.to_owned(),
                    file: file.to_owned(),
                    size,
                }),
                _ => Err(refused(line)),
            }
        })
        .collect()
}

/// The environment the module fixes (§15.5).
fn environment() -> BTreeMap<String, String> {
    [
        // Absolute paths everywhere else, but dpkg runs maintainer scripts and
        // those look things up.
        ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
        // Nothing may ask a question. A build that stops on one hangs in
        // somebody's pipeline at three in the morning.
        ("DEBIAN_FRONTEND", "noninteractive"),
        ("DEBCONF_NONINTERACTIVE_SEEN", "true"),
        ("APT_LISTCHANGES_FRONTEND", "none"),
        // No package builds an initramfs in this image. The kernel's own hook
        // reads this and stops; what this system boots is built here and lives
        // inside the UKI, so the distribution's would be thirty-six megabytes
        // nothing ever reads. See `crate::kernel`.
        ("INITRD", "No"),
        // One locale, so that what a script prints does not depend on the
        // machine the build ran on.
        ("LC_ALL", "C.UTF-8"),
        ("LANG", "C.UTF-8"),
    ]
    .into_iter()
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect()
}

/// What the one step this module contributes does, as the plan and the
/// build's log say it (Q-284).
pub const UPGRADE: &str = "Upgrade the base image's packages";

/// The input that tells that step from anything else: there is no other.
const UPGRADING: &str = "upgrade";

/// The module itself, for the registry.
///
/// One step of its own, in every image: [`UPGRADE`]. Nothing else in the
/// configuration says "run apt" -- the `packages` block says what a system
/// needs, and that module calls this one (§5a).
#[derive(Debug)]
pub struct Apt;

impl Module for Apt {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    /// The periodic jobs the packages arrange and this machine cannot run:
    /// `NOT_ON_THIS_MACHINE`, kept from running in every image.
    fn package_units(&self) -> &'static [&'static str] {
        NOT_ON_THIS_MACHINE
    }

    /// Debian's archive, as this module installs from it: the release files
    /// of the image's own release, its updates and its security suite, the
    /// indexes of every component for this architecture, and the keyring the
    /// base image ships -- the one the sources file names (§13, Q-079).
    fn upstream(&self, base: &Rootfs) -> Option<Upstream> {
        let suite = suite_of(base);
        let source = match &suite {
            Ok(suite) => format!(
                "Debian's archive: {suite}, {suite}-updates and {suite}-security, for amd64"
            ),
            Err(_) => "Debian's archive".to_owned(),
        };
        let asking = suite.map_err(|error| error.to_string()).and_then(|suite| {
            let keyring = base
                .read(KEYRING)
                .ok_or_else(|| {
                    format!(
                        "the base image has no {KEYRING}, the keys its archive is checked \
                             against"
                    )
                })?
                .to_vec();
            let indexes: Vec<String> = COMPONENTS
                .split_whitespace()
                .map(|component| format!("{component}/binary-amd64/Packages"))
                .collect();
            let release = |archive: &str, suite: String| Release {
                url: format!("{archive}/dists/{suite}/InRelease"),
                indexes: indexes.clone(),
            };
            Ok(Archive {
                keyring,
                releases: vec![
                    release(MIRROR, suite.clone()),
                    release(MIRROR, format!("{suite}-updates")),
                    release(SECURITY, format!("{suite}-security")),
                ],
            })
        });
        Some(Upstream { source, asking })
    }

    /// The base image's packages upgraded to the versions the archive's
    /// verified indexes name, before anything is installed (Q-284): for
    /// every configuration, because every image starts from the base image.
    ///
    /// Before every step of every other module that installs, because each
    /// names this one in its `after` -- calling [`install`] is what makes it
    /// one that has to. And kept, like their results, under the state of the
    /// archive: this module installs, so from this step on a result is kept
    /// under that state as well as its key, and a build at the same state
    /// takes the upgrade from the cache while a new state runs it again.
    /// It installs nothing by name, so no name is looked up for it (Q-090):
    /// what it fetches is held to the verified indexes as every download is.
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(vec![
            installing(
                Step::new(ID, UPGRADE, crate::limits::UPGRADES),
                std::iter::empty::<String>(),
            )
            .with(UPGRADING, "the base image's packages"),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if step.inputs.contains_key(UPGRADING) {
            return as_the_packages(build, Doing::Upgrading);
        }
        Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "a step arrived -- {:?} -- that is not the upgrade, the one step this module \
                 contributes. Packages are asked for through `apt::install`, by the module that \
                 knows why there are any",
                step.summary
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::Rootfs;

    #[test]
    fn a_log_file_no_package_ships_is_taken_out_and_the_rest_stays() {
        let mut image = Rootfs::new();
        for (path, contents) in [
            (
                "/var/lib/dpkg/info/nginx-common.list",
                "/var/log/nginx\n/var/log/nginx/shipped.log\n/usr/sbin/nginx\n",
            ),
            // What nginx-common's postinst touches, and base-files' script.
            ("/var/log/nginx/access.log", ""),
            ("/var/log/nginx/error.log", ""),
            ("/var/log/wtmp", ""),
            // A file a package ships, and the named exception.
            ("/var/log/nginx/shipped.log", "kept"),
            ("/var/log/wtmp.db", "kept"),
            // Not a list: its lines name nothing shipped.
            (
                "/var/lib/dpkg/info/nginx-common.md5sums",
                "/var/log/nginx/access.log\n",
            ),
        ] {
            image.write(path, contents.as_bytes(), 0o644).unwrap();
        }
        image.link("/var/log/dpkg.log", "/dev/null").unwrap();
        // A list that is a link is no list a package wrote: read as naming
        // nothing.
        image
            .link("/var/lib/dpkg/info/other.list", "nginx-common.list")
            .unwrap();

        super::logs_no_package_ships(&mut image).unwrap();

        for gone in [
            "/var/log/nginx/access.log",
            "/var/log/nginx/error.log",
            "/var/log/wtmp",
        ] {
            assert!(!image.exists(gone), "{gone} is still there");
        }
        for kept in [
            "/var/log/nginx",
            "/var/log/nginx/shipped.log",
            "/var/log/wtmp.db",
            "/var/log/dpkg.log",
        ] {
            assert!(image.exists(kept), "{kept} was taken out");
        }
    }
}

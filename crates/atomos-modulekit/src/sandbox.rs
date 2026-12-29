// SPDX-License-Identifier: Apache-2.0

//! Somewhere a module may run somebody else's program.
//!
//! What a sandbox *is* belongs to the engine -- namespaces, mounts, the ids
//! they map -- and a module has no business knowing any of it. What a
//! module needs is the sentence in §15.5: *give it the image, run this, and
//! make the image what the programs made of it.*
//!
//! So this is the interface and the engine has the implementation, for the same
//! reason this crate knows no concrete module (§5): a module written against a
//! trait can be tested against a sandbox that refuses, and the one that builds
//! namespaces is not something a unit test should need.
//!
//! **The package module, the build facility and the build's end use this,
//! and nothing else**: §15.5 grants the one dpkg, §15.11 the other a
//! recipe's fixed commands over a verified source, in an environment of its
//! own ([`crate::facility`], [decision 0056]), and §15.18 the build's end
//! the image's seven cache builders ([`Cache`]), once, over the finished
//! tree. A module that wanted to run a program would be another exception,
//! argued on its own. They run in sandboxes of two shapes: [`Sandbox::run`]
//! and [`Sandbox::ask`] in the package path's, which maps a range of
//! subordinate ids for dpkg and leaves with it (the Debian exit's stage B5,
//! roadmap M24.29) -- the cache builders' run among them --, and
//! [`Sandbox::build`] in the recipe's, which maps the person building alone
//! (roadmap M24.6).
//!
//! Who runs a program, and what it runs, is held by the compiler and the
//! `clippy` stage: which crate by the compiler, which file by Clippy's
//! refusals, what a granted file does under its lift by review.
//! [`Sandbox::run`], [`Sandbox::ask`] and [`Sandbox::build`] take nothing of
//! what to run but a [`Grant`] -- the commands and their variables -- which
//! only this crate makes, and only at its three doors, which only this crate
//! calls:
//!
//! - `dyn Sandbox::dpkg`, the image's own `dpkg` with one of the closed set
//!   of what it is asked, called by the dpkg step alone
//!   ([`crate::packages::Installation::installed`]): a package a verified
//!   index names, handed over by the sandbox at [`HANDED`]; a package
//!   atomos built, laid by the step at its own place; or an audit;
//! - `dyn Sandbox::caches`, the image's own cache builders, the closed set
//!   of [`Cache`], called by their step alone ([`Cache::made`]), which is
//!   given the finished tree and names no program: each of the seven the
//!   tree holds runs from its path in the tree, with the arguments the
//!   type fixes, and a path none of those that ran declares stops the
//!   build;
//! - the facility's `run`, `ask` and `build`, called by the closed list of
//!   recipes alone ([`crate::recipes`]): the commands each writes there --
//!   `run` and `ask` in an [`Environment`](crate::facility::Environment), a
//!   type the image is not, which stops a mistake, not a swap: its tree is
//!   handed out mutably, so a granted file could exchange it for the
//!   image's; `build` over a recipe's root, read-only, the tree a build runs
//!   in and never what it runs ([`crate::facility::Recipe`]), its answer a
//!   tree of its own that the step which asked places.
//!
//! A module calls none of the doors -- each is `pub(crate)`, so a call from
//! another crate does not compile (the doc tests on [`Grant`] and
//! [`crate::facility::Facility`]) -- and the one way through each is held
//! to the files the owner table grants it (`ci/owners.tsv`, Clippy's
//! `disallowed-methods`, CONTRIBUTING §7a rule 17): the dpkg step to the
//! package module, each recipe to the module whose recipe it is, and the
//! cache builders' step to the engine's stage that makes the image's
//! caches. A sandbox that passes a grant on passes on what it was made
//! for. What is left to review is code that reaches a granted program as
//! data: a package atomos built carries maintainer scripts its module
//! wrote, until such a package leaves the image with decision 0300's base
//! layer (roadmap M24.3); a recipe's sources run as its build runs them,
//! held to the digest its module pins; and dpkg, the scripts and the cache
//! builders read and run what the image holds, which modules write
//! (CONTRIBUTING §3).
//!
//! **What each program may write** is the grant's too, beside each command
//! ([`Grant::writes`], decision 0326 point 12, the study `confinementwhole`'s
//! G-23): the tree, for dpkg and its packages' scripts and for a recipe's
//! commands, whose files are wherever their packages and builds put them;
//! for each cache builder, the cache it makes and nothing else
//! ([`Cache`]). A sandbox lets a program write beneath the directories
//! that hold what it may write and nowhere else ([`writable`]), and the
//! build's end holds the tree to what each builder may write once they
//! have run.
//!
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::download::Downloads;
use crate::effects::{Place, Places};
use crate::facility::{Facility, Recipe};
use crate::packages::Packages;
use crate::room::Room;
use crate::rootfs::{Content, Rootfs};

/// dpkg, the image's own, by its path: the one program of the package
/// module's grant (§15.5) -- never the build machine's, and never from a
/// `PATH`.
pub const DPKG: &str = "/usr/bin/dpkg";

/// Where the sandbox hands the packages its programs install over, in the
/// tree they run on: the build's own copy of each, bound over this place
/// ([`Sandbox::archives`]), and what dpkg is given them by.
pub const HANDED: &str = "/var/cache/atomos/packages";

/// The variable a program reads the moment to stamp what it makes with, as
/// the reproducible-builds specification names it.
pub const SOURCE_DATE_EPOCH: &str = "SOURCE_DATE_EPOCH";

/// Who may run a program in the build sandbox (§15): the one granted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// The package module, which runs dpkg (§15.5).
    PackageModule,
    /// The build facility, which runs a recipe's fixed commands in an
    /// environment of its own (§15.11).
    BuildFacility,
    /// The build's end, which runs the image's cache builders over the
    /// finished tree (§15.18).
    CacheBuilders,
}

/// The image's cache builders, the closed set of §15.18 (Q-664,
/// D-20261224-1427): these seven programs and no other, each the image's
/// own by its path, run once at the build's end over the finished tree at
/// the times it ships with, so that every cache an install builds names
/// the tree the image ships -- not the tree as it stood when a package's
/// trigger ran, before later packages and atomos's own files, and not
/// fontconfig's, which its own cleaning deleted again under the build's
/// `SOURCE_DATE_EPOCH`. An eighth takes a new word of the owner's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cache {
    /// The dynamic linker's cache, `/etc/ld.so.cache`, by `ldconfig`: first,
    /// as every other builder is a program the linker loads.
    Libraries,
    /// fontconfig's caches of the system's fonts, by `fc-cache`.
    Fonts,
    /// Each icon theme's `icon-theme.cache`, by the icon cache's builder of
    /// the GTK the image ships: GTK 4's `gtk4-update-icon-cache`, which
    /// Debian's `gtk-update-icon-cache` package carries and links its older
    /// name to -- one program under its two names.
    Icons,
    /// GSettings' compiled schemas, by `glib-compile-schemas`.
    Schemas,
    /// GIO's index of its modules, by `gio-querymodules`.
    GioModules,
    /// shared-mime-info's database of the types, by `update-mime-database`.
    MimeTypes,
    /// gdk-pixbuf's index of its image loaders, by
    /// `gdk-pixbuf-query-loaders`.
    PixbufLoaders,
}

/// Where GIO's modules are, in the image's one architecture's library
/// directory.
const GIO_MODULES: &str = "/usr/lib/x86_64-linux-gnu/gio/modules";

/// Where gdk-pixbuf's loaders and their index are.
const PIXBUF_LOADERS: &str = "/usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0";

/// Where the icon themes are, each a directory with its `index.theme`.
const ICON_THEMES: &str = "/usr/share/icons";

/// `ldconfig`'s auxiliary cache: the inode numbers and times of the
/// libraries it scanned, which in the build sandbox are a tree's that will
/// not exist again, and which nothing but `ldconfig` reads. glibc's
/// `ldconfig` writes it whatever it is told (elf/ldconfig.c,
/// `save_aux_cache`), beside the linker's cache; [`Cache::made`] takes
/// it out again.
pub const LIBRARIES_AUXILIARY: &str = "/var/cache/ldconfig/aux-cache";

/// How much the cache builders may write together (Q-308): what each
/// [writes](Cache::outputs), about five times over. On a Debian 13 desktop,
/// as measured on 2026-12-26, that is 11 MiB in 1,100 files. The MIME
/// database is 4.2 MiB in 960 files, the font caches 6.2 MiB in 123, and the
/// linker's cache, the schemas and the icon caches together less than a
/// mebibyte. The directories they are written in come on top.
pub const CACHES_ROOM: Room = Room::mebibytes(64, 4096);

impl Cache {
    /// The seven, in the order they run.
    pub const ALL: [Self; 7] = [
        Self::Libraries,
        Self::Fonts,
        Self::Icons,
        Self::Schemas,
        Self::GioModules,
        Self::MimeTypes,
        Self::PixbufLoaders,
    ];

    /// The program, by its path in the image -- never the build machine's,
    /// and never from a `PATH`.
    #[must_use]
    pub const fn program(self) -> &'static str {
        match self {
            Self::Libraries => "/usr/sbin/ldconfig",
            Self::Fonts => "/usr/bin/fc-cache",
            Self::Icons => "/usr/bin/gtk4-update-icon-cache",
            Self::Schemas => "/usr/lib/x86_64-linux-gnu/glib-2.0/glib-compile-schemas",
            Self::GioModules => "/usr/lib/x86_64-linux-gnu/glib-2.0/gio-querymodules",
            Self::MimeTypes => "/usr/bin/update-mime-database",
            Self::PixbufLoaders => {
                "/usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/gdk-pixbuf-query-loaders"
            }
        }
    }

    /// What it builds its cache from: where the image holds none, the
    /// builder does not run.
    #[must_use]
    pub const fn source(self) -> &'static str {
        match self {
            Self::Libraries => "/etc/ld.so.conf",
            Self::Fonts => "/usr/share/fonts",
            Self::Icons => ICON_THEMES,
            Self::Schemas => "/usr/share/glib-2.0/schemas",
            Self::GioModules => GIO_MODULES,
            Self::MimeTypes => "/usr/share/mime/packages",
            Self::PixbufLoaders => "/usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders",
        }
    }

    /// Whether it runs in `image`: only where the image holds both its
    /// program -- its package -- and what it builds from.
    #[must_use]
    pub fn runs_in(self, image: &Rootfs) -> bool {
        image.exists(self.program()) && image.exists(self.source())
    }

    /// The icon themes of `image`, by their directories: each directory
    /// under [`ICON_THEMES`] with its `index.theme`, as a theme is one.
    fn themes(image: &Rootfs) -> Vec<String> {
        let under = format!("{}/", &ICON_THEMES[1..]);
        image
            .entries()
            .range(under.clone()..)
            .map(|(path, _)| path)
            .take_while(|path| path.starts_with(&under))
            .filter_map(|path| {
                let theme = path[under.len()..].strip_suffix("/index.theme")?;
                (!theme.contains('/')).then(|| format!("{ICON_THEMES}/{theme}"))
            })
            .collect()
    }

    /// Its command lines in `image`, each its program first and arguments
    /// this type fixes: one for every theme of the icons, one for the rest.
    fn commands(self, image: &Rootfs) -> Vec<Vec<String>> {
        let program = self.program().to_owned();
        let with = |arguments: &[&str]| {
            let mut command = vec![program.clone()];
            command.extend(arguments.iter().map(|argument| (*argument).to_owned()));
            command
        };
        match self {
            // No library's links changed (`-X`): the cache alone.
            Self::Libraries => vec![with(&["-X"])],
            // The system's caches alone, every one there before erased and
            // each directory scanned again.
            Self::Fonts => vec![with(&["--system-only", "--really-force"])],
            Self::Icons => Self::themes(image)
                .iter()
                .map(|theme| with(&["--force", "--quiet", theme]))
                .collect(),
            Self::Schemas | Self::GioModules => vec![with(&[self.source()])],
            Self::MimeTypes => vec![with(&["/usr/share/mime"])],
            // Its default directory of loaders, and its default index.
            Self::PixbufLoaders => vec![with(&["--update-cache"])],
        }
    }

    /// What it writes in `image`: the paths the tree compared before and
    /// after may change, and no other, and the one description its
    /// programs' write set is made of ([`Grant::writes`], [`writable`]) --
    /// a file by its path, each theme's icon cache among them, or a
    /// directory of the cache and everything below it: fontconfig's, and
    /// the MIME database, whose packages' own definitions below it it
    /// builds from ([`Cache::source`]) and never changes.
    #[must_use]
    pub fn outputs(self, image: &Rootfs) -> Places {
        let places: Vec<Place> = match self {
            Self::Libraries => vec![
                Place::path("/etc/ld.so.cache"),
                Place::path(LIBRARIES_AUXILIARY),
            ],
            Self::Fonts => vec![Place::under("/var/cache/fontconfig")],
            Self::Icons => Self::themes(image)
                .iter()
                .map(|theme| Place::path(format!("{theme}/icon-theme.cache")))
                .collect(),
            Self::Schemas => vec![Place::path("/usr/share/glib-2.0/schemas/gschemas.compiled")],
            Self::GioModules => vec![Place::path(format!("{GIO_MODULES}/giomodule.cache"))],
            Self::MimeTypes => vec![Place::under("/usr/share/mime")],
            Self::PixbufLoaders => vec![Place::path(format!("{PIXBUF_LOADERS}/loaders.cache"))],
        };
        Places::These(places.into_iter().collect())
    }

    /// Whether `path`, as the image keys it -- no leading `/` --, is of
    /// what it builds from ([`Cache::source`]): a builder reads its
    /// sources and changes nothing of them but a file one of the builders
    /// names among its [`Cache::outputs`] -- a theme's icon cache in the
    /// theme, the compiled schemas beside the schemas -- so that the MIME
    /// database, written below the directory its packages' definitions are
    /// in, leaves those as they were.
    fn builds_from(self, path: &str) -> bool {
        Place::under(self.source()).holds(path)
    }

    /// The image's caches made over `image`, the finished tree, by its own
    /// cache builders in `sandbox`: the step of the build's end, and the one
    /// way to its door (§15.18), given the sandbox, the tree and the moment and
    /// no program -- each program's path in the tree and its arguments are this
    /// type's, and the owner table holds the step to the engine's stage that
    /// makes the image's caches (`ci/owners.tsv`, CONTRIBUTING §7a rule 17), so
    /// that what runs is the finished image's own builders. Each of the seven
    /// that [runs in](Cache::runs_in) the tree runs once, in order, with
    /// [`SOURCE_DATE_EPOCH`] at `epoch` where the build has one, over the tree
    /// at the times it ships with ([`Grant::at_shipped_times`]), each
    /// writing beneath the directories of its own cache alone
    /// ([`Grant::writes`]), and the tree is held to what each that ran
    /// declares it writes ([`Cache::outputs`]). Where `ldconfig` ran, its
    /// auxiliary cache ([`LIBRARIES_AUXILIARY`]) is taken out again, as the
    /// package module empties `/var/cache/ldconfig` after an install; a
    /// file or a link in the place of its directory stops the build, named.
    /// Answers which ran.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: a builder could not run -- one that stopped where the
    /// kernel refused it a write outside its cache's directories among the
    /// ways, named by the sandbox --, a path changed that none of those that ran
    /// declares or one a builder builds from (the build stops, naming it
    /// and the builders that could write it), or the auxiliary cache could
    /// not be taken out.
    pub fn made(
        sandbox: &dyn Sandbox,
        image: &mut Rootfs,
        epoch: Option<u64>,
    ) -> Result<Vec<Self>, Refusal> {
        let ran = sandbox.caches(image, epoch)?;
        if ran.contains(&Self::Libraries) {
            image.remove(LIBRARIES_AUXILIARY).map_err(|error| {
                Refusal(format!(
                    "the linker's auxiliary cache, {LIBRARIES_AUXILIARY}, could not be taken out \
                     after ldconfig ran: {}",
                    atomos_error::said(&error)
                ))
            })?;
        }
        Ok(ran)
    }
}

/// What the package module asks of [`DPKG`]: the closed set of its grant
/// (§15.5), each with the options the package module fixes, so that no
/// argument a caller passes is an option of dpkg's. This crate's alone:
/// the dpkg step ([`crate::packages::Installation`]) makes each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Dpkg {
    /// `dpkg --install --force-confold` of `archives`, each by the absolute
    /// path the dpkg step put it at -- with `--force-depends` where
    /// `depends_forced`, for the essential packages, which depend on each
    /// other in a circle: keeping a configuration file this project wrote
    /// before the package arrived, which dpkg does anyway when nobody can be
    /// asked, said so that it is a decision and not a default nobody wrote
    /// down.
    Install {
        /// The packages' files, where the sandbox handed them over or the
        /// step laid them.
        archives: Vec<String>,
        /// Whether a package is installed before what it depends on.
        depends_forced: bool,
    },
    /// `dpkg --audit`: that no package is half installed.
    Audit,
}

impl Dpkg {
    /// The command line, [`DPKG`] first.
    fn command(&self) -> Vec<String> {
        let mut command = vec![DPKG.to_owned()];
        match self {
            Self::Install {
                archives,
                depends_forced,
            } => {
                command.extend(["--install".to_owned(), "--force-confold".to_owned()]);
                if *depends_forced {
                    command.push("--force-depends".to_owned());
                }
                command.extend(archives.iter().cloned());
            }
            Self::Audit => command.push("--audit".to_owned()),
        }
        command
    }
}

/// The grant a program runs under in the build sandbox: what
/// [`Sandbox::run`] and [`Sandbox::ask`] take, and all they take of what to
/// run -- the commands and their variables are the grant's, made by this
/// crate alone, at its three doors, which this crate alone calls: `dpkg`
/// for the package module, the image's dpkg with one of the closed set of
/// what it is asked, from the dpkg step ([`crate::packages::Installation`]);
/// `caches` for the build's end, the image's cache builders of the closed
/// set of [`Cache`], from their step ([`Cache::made`]); the facility's
/// `run`, `ask` and `build` for the build facility, from the closed list of
/// recipes ([`crate::recipes`]), in the environment or over the recipe it
/// gives. A sandbox
/// that passes on the grant it is given passes on those commands and no
/// others, and keeps none: it is lent, never handed over.
///
/// Another crate names it, and reads it:
///
/// ```
/// use atomos_modulekit::sandbox::{Grant, Holder};
///
/// fn dpkg_s(grant: &Grant) -> bool {
///     grant.holder() == Holder::PackageModule
///         && grant
///             .commands()
///             .iter()
///             .all(|command| command.first().map(String::as_str) == Some("/usr/bin/dpkg"))
/// }
/// ```
///
/// but cannot make one, of its own commands or of a holder's -- a grant for
/// a program of a crate's own choosing does not compile:
///
/// ```compile_fail,E0451
/// use std::collections::BTreeMap;
/// use atomos_modulekit::sandbox::{Grant, Holder};
///
/// let _ = Grant {
///     holder: Holder::PackageModule,
///     commands: vec![vec!["/bin/sh".to_owned()]],
///     variables: BTreeMap::new(),
/// };
/// ```
///
/// nor take the facility's maker for its own, to hand a sandbox a recipe's
/// commands past the facility's door:
///
/// ```compile_fail,E0624
/// use std::collections::BTreeMap;
/// use atomos_modulekit::facility::Recipe;
/// use atomos_modulekit::rootfs::Rootfs;
/// use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
///
/// fn built(sandbox: &dyn Sandbox, recipe: &Recipe<'_>) -> Result<Rootfs, Refusal> {
///     let grant = Grant::build_facility(vec![vec!["/bin/sh".to_owned()]], &BTreeMap::new());
///     sandbox.build(recipe, &grant)
/// }
/// ```
///
/// where a sandbox that passes on the grant it was lent does:
///
/// ```
/// use atomos_modulekit::facility::Recipe;
/// use atomos_modulekit::rootfs::Rootfs;
/// use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
///
/// fn built(sandbox: &dyn Sandbox, recipe: &Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
///     sandbox.build(recipe, grant)
/// }
/// ```
///
/// nor have the package module's door make one -- dpkg, with whatever a
/// module would hand it, does not compile outside this crate, whose dpkg
/// step alone calls it:
///
/// ```compile_fail,E0624
/// use std::collections::BTreeMap;
/// use atomos_modulekit::rootfs::Rootfs;
/// use atomos_modulekit::sandbox::{Refusing, Sandbox};
///
/// let sandbox: &dyn Sandbox = &Refusing;
/// let _ = sandbox.dpkg(&mut Rootfs::new(), &[], &BTreeMap::new());
/// ```
///
/// nor run the image's cache builders but through their step -- the build's
/// end's door, over whatever tree a crate would hand it, does not compile
/// outside this crate, whose [`Cache::made`] alone calls it:
///
/// ```compile_fail,E0624
/// use atomos_modulekit::rootfs::Rootfs;
/// use atomos_modulekit::sandbox::{Refusing, Sandbox};
///
/// let sandbox: &dyn Sandbox = &Refusing;
/// let _ = sandbox.caches(&mut Rootfs::new(), None);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Grant {
    /// Whose it is.
    holder: Holder,
    /// What it runs, in order, each a program by its path and its
    /// arguments.
    commands: Vec<Vec<String>>,
    /// The variables they run with, and no others.
    variables: BTreeMap<String, String>,
    /// How much they may write, where whoever lends the grant has said:
    /// the room of the step it is lent for ([`Grant::within`]).
    room: Option<Room>,
    /// What each of them may write in the tree, one for each of
    /// `commands`, in their order ([`Grant::writes`]).
    writes: Vec<Places>,
}

impl Grant {
    /// The build facility's, for `commands` with `variables`: for
    /// [`crate::facility`]'s door alone. Each may write the whole tree --
    /// in the environment a recipe's `run` and `ask` are given, or in the
    /// places a recipe's `build` lays, which are the sandbox's.
    pub(crate) fn build_facility(
        commands: Vec<Vec<String>>,
        variables: &BTreeMap<String, String>,
    ) -> Self {
        Self {
            holder: Holder::BuildFacility,
            writes: vec![Places::Everything; commands.len()],
            commands,
            variables: variables.clone(),
            room: None,
        }
    }

    /// Whose grant it is.
    #[must_use]
    pub fn holder(&self) -> Holder {
        self.holder
    }

    /// The programs it runs, in order, each by its path and its arguments.
    #[must_use]
    pub fn commands(&self) -> &[Vec<String>] {
        &self.commands
    }

    /// The one program a question is asked of, by its path and its
    /// arguments ([`Sandbox::ask`]): the first of [`Grant::commands`], the
    /// only one the doors that ask give.
    #[must_use]
    pub fn asked(&self) -> &[String] {
        self.commands.first().map_or(&[], Vec::as_slice)
    }

    /// The variables the programs run with.
    #[must_use]
    pub fn variables(&self) -> &BTreeMap<String, String> {
        &self.variables
    }

    /// What each of its programs may write in the tree, one for each of
    /// [`Grant::commands`], in their order (decision 0326 point 12; the
    /// study `confinementwhole`'s G-23): [`Places::Everything`] for dpkg
    /// and its packages' scripts and for a recipe's commands, and for a
    /// cache builder its cache ([`Cache::outputs`]). A sandbox lets each
    /// write beneath the directories of the tree that hold it and nowhere
    /// else ([`writable`]).
    #[must_use]
    pub fn writes(&self) -> &[Places] {
        &self.writes
    }

    /// Whether its programs see the tree at the times it ships with -- every
    /// path's time 0, as the packer stamps it -- rather than when its files
    /// were laid out: the cache builders' (§15.18), whose caches record the
    /// times of what they were built from, and whose readers compare them
    /// with the shipped tree's.
    #[must_use]
    pub fn at_shipped_times(&self) -> bool {
        self.holder == Holder::CacheBuilders
    }

    /// This grant, its programs given the moment to stamp what they make
    /// with, [`SOURCE_DATE_EPOCH`], at `epoch` -- where they were given none
    /// of their own: the one thing a sandbox that passes a grant on adds to
    /// it, a number, which no program runs.
    #[must_use]
    pub fn dated(&self, epoch: u64) -> Self {
        let mut variables = self.variables.clone();
        variables
            .entry(SOURCE_DATE_EPOCH.to_owned())
            .or_insert_with(|| epoch.to_string());
        Self {
            holder: self.holder,
            commands: self.commands.clone(),
            variables,
            room: self.room,
            writes: self.writes.clone(),
        }
    }

    /// This grant, its programs held to `room` (Q-308): the room of the
    /// step it is lent for, which the engine gives every grant a step's
    /// programs run under -- what their upper layer may hold, and nothing a
    /// program runs. In place of any room it was given before: a grant is
    /// held to the step it is lent for.
    #[must_use]
    pub fn within(&self, room: Room) -> Self {
        Self {
            holder: self.holder,
            commands: self.commands.clone(),
            variables: self.variables.clone(),
            room: Some(room),
            writes: self.writes.clone(),
        }
    }

    /// How much its programs may write: none said, for a grant no step was
    /// lent -- which no sandbox runs.
    #[must_use]
    pub fn room(&self) -> Option<Room> {
        self.room
    }
}

impl fmt::Display for Grant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.holder {
            Holder::PackageModule => "the package module's grant (CONTRIBUTING §15.5)",
            Holder::BuildFacility => "the build facility's grant (CONTRIBUTING §15.11)",
            Holder::CacheBuilders => "the cache builders' grant (CONTRIBUTING §15.18)",
        })
    }
}

/// What a sandbox could not do, in the words it said it in.
///
/// One variant, because a module's answer to all of them is the same: the step
/// failed, and this is what to tell the person.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Refusal(pub String);

/// A file the programs are about to install from, as they name it: where it
/// is, the name it is kept under, and how large it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    /// Its path below the root of Debian's archives, as the index names
    /// it: `debian/pool/main/v/vim/vim_9.1.1230-2_amd64.deb`. Which host
    /// serves it is the build machine's fact.
    pub path: String,
    /// The name the programs look for it under where downloads are kept.
    pub file: String,
    /// Its size in bytes.
    pub size: u64,
}

/// A place to run a program against the image.
pub trait Sandbox: Sync {
    /// Run the programs `grant` holds, in order, with its variables, and
    /// make the image what they left behind.
    ///
    /// A list rather than one, because the work is usually a sequence — update
    /// the index, then install — and carrying the tree in and out once for
    /// each of them would cost more than the work does. The first one that
    /// fails is the answer; the rest do not run, and the image is as it was.
    ///
    /// What comes back is what the programs changed, as the filesystem they
    /// ran on recorded it (Q-117) — the kernel's account of their work, not
    /// the sandbox's opinion of it — and the image
    /// [undergoes](Rootfs::undergo) it.
    ///
    /// What runs is the grant's, which no caller makes but at its door
    /// ([`Grant`]).
    ///
    /// # Errors
    ///
    /// [`Refusal`], which says whether the sandbox could not be made, a
    /// program refused, or the tree could not be carried across.
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal>;

    /// Whether this sandbox could run anything at all, asked before a build
    /// that needs one starts.
    ///
    /// An image's build holds the answer against its first step the cache
    /// does not hold that installs packages -- once the archive said which
    /// those are, before a package of it is fetched -- and builds what the
    /// cache holds without the sandbox all the same (decision 0055). A build
    /// that runs in the sandbox whatever the cache holds, the programs',
    /// refuses at once (§13: both paths). What it cannot tell without
    /// running something, it does not claim: ready is not a promise.
    ///
    /// # Errors
    ///
    /// [`Refusal`], saying what is missing and how to get it.
    fn ready(&self) -> Result<(), Refusal> {
        Ok(())
    }

    /// Where the packages its programs install are kept from one run to the
    /// next -- `pool/`, the files by their hash -- since the programs reach
    /// no network (§15.5). None for a sandbox that runs no such program.
    fn kept_packages(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// Where its programs find the files they install from: a directory of
    /// this build's alone, which the build fills from the pool in
    /// [`Sandbox::kept_packages`] before they run. None for a sandbox that
    /// runs no such program.
    fn archives(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// Run the one program `grant` asks ([`Grant::asked`]), with its
    /// variables, and answer what it wrote on its standard output: a
    /// question asked of the image, such as which files an install would
    /// fetch. What it changed of the image is kept, as for [`Sandbox::run`].
    ///
    /// A sandbox that cannot hear what a program says answers nothing --
    /// which, asked what an install would fetch, is nothing to fetch.
    ///
    /// # Errors
    ///
    /// As [`Sandbox::run`].
    fn ask(&self, _: &mut Rootfs, _: &Grant) -> Result<Vec<u8>, Refusal> {
        Ok(Vec::new())
    }

    /// Fetch for the programs, which reach no network, the files they are
    /// about to install from: each into the pool in
    /// [`Sandbox::kept_packages`], held to what the indexes the build
    /// verified say of it (§15.5), and handed to them in
    /// [`Sandbox::archives`].
    ///
    /// # Errors
    ///
    /// [`Refusal`], naming a file no verified index names, one that could not
    /// be fetched, or one that is not the file named.
    fn fetch(&self, _: &[Wanted]) -> Result<(), Refusal> {
        Ok(())
    }

    /// What other builds left beside this sandbox that it could not take
    /// away, each a warning of the catalogue (decision 0042) the build says
    /// with its own; none for a sandbox that keeps nothing on disk.
    fn left_behind(&self) -> Vec<atomos_config::warnings::Warning> {
        Vec::new()
    }

    /// Hand `with` the processes its runs in progress started, and its
    /// siblings' -- by their ids as this process sees them, none of which
    /// ends and is forgotten until `with` returns, so that an id it is handed
    /// is never another process's by then. What a step past its limit ends
    /// (decision 0051); none for a sandbox that starts none.
    fn running(&self, with: &mut dyn FnMut(&[u32])) {
        with(&[]);
    }

    /// Build `recipe` by the programs `grant` holds, in order, with its
    /// variables: the facility's
    /// [`build`](../facility/trait.Facility.html#method.build), what the
    /// engine's sandbox does in a namespace of the builder's own id over the
    /// recipe's root, read-only, answering what
    /// [`DESTINATION_DIRECTORY`](crate::facility::DESTINATION_DIRECTORY) holds
    /// afterwards. A sandbox that builds nothing refuses, naming the first
    /// program.
    ///
    /// What runs is the grant's, which no caller makes but at its door
    /// ([`Grant`]); the recipe holds what the programs run over, never a
    /// program.
    ///
    /// # Errors
    ///
    /// [`Refusal`], as the facility's
    /// [`build`](../facility/trait.Facility.html#method.build) says.
    fn build(&self, _: &Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
        Err(Refusal(format!(
            "this sandbox builds no recipe, so {} cannot be run",
            first_program(grant.commands())
        )))
    }

    /// What the programs of its runs so far left running as each ended,
    /// each said in a sentence -- the program, and the process by its
    /// command line -- and ended with the program: what the build raises
    /// as `command-left-a-process` (roadmap M15.93, the study's D-17). None for a
    /// sandbox that runs nothing.
    fn left_running(&self) -> Vec<String> {
        Vec::new()
    }

    /// The build facility a recipe is built with ([`crate::facility`]):
    /// none for a sandbox that a build gives nothing more than itself.
    fn facility(&self) -> Option<&dyn Facility> {
        None
    }

    /// The extractor ([`crate::packages`]): which packages, in which order,
    /// and the essential ones' files laid out. None for a sandbox a build
    /// gave no verified index, which has nothing to choose a package from.
    fn packages(&self) -> Option<&dyn Packages> {
        None
    }

    /// The downloads of the step being run ([`crate::download`]): none for
    /// a sandbox a build gives no step a download through.
    fn downloads(&self) -> Option<&dyn Downloads> {
        None
    }

    /// The moment the build stamps for now, in seconds since 1970: the
    /// date of the archive's state it installs from (Q-277), which its
    /// programs are handed as `SOURCE_DATE_EPOCH` -- the image's date, for
    /// a module that writes it into the image. None for a sandbox a build
    /// gave no state.
    fn moment(&self) -> Option<u64> {
        None
    }
}

impl dyn Sandbox + '_ {
    /// Run [`DPKG`] in the image, once for each of `asked`, with
    /// `variables`: the package module's door, and the one program, with
    /// the closed set of what is asked of it, its grant is for (§15.5). The
    /// image is what dpkg left, as for [`Sandbox::run`]. This crate's alone:
    /// the dpkg step ([`crate::packages::Installation`]) calls it.
    ///
    /// # Errors
    ///
    /// As [`Sandbox::run`].
    pub(crate) fn dpkg(
        &self,
        image: &mut Rootfs,
        asked: &[Dpkg],
        variables: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        let commands: Vec<Vec<String>> = asked.iter().map(Dpkg::command).collect();
        let grant = Grant {
            holder: Holder::PackageModule,
            // dpkg and its packages' scripts write wherever the packages
            // put their files.
            writes: vec![Places::Everything; commands.len()],
            commands,
            variables: variables.clone(),
            room: None,
        };
        self.run(image, &grant)
    }

    /// Run the image's cache builders over `image`, the finished tree, once:
    /// each [`Cache`] that [runs in](Cache::runs_in) it, in order, with
    /// [`SOURCE_DATE_EPOCH`] at `epoch` where the build has one, over the
    /// tree at the times it ships with ([`Grant::at_shipped_times`]), each
    /// program let write what its cache is ([`Cache::outputs`]) and nothing
    /// else ([`Grant::writes`]) -- the build's end's door, and the closed
    /// set of its grant (§15.18). The image is what they left, as for
    /// [`Sandbox::run`], held to what each that ran declares it writes, and
    /// what each builds from to what it was but for the files they name in
    /// it. Answers which ran; where `ldconfig` did, its auxiliary cache is
    /// left for the step to take out ([`LIBRARIES_AUXILIARY`]). This crate's
    /// alone: the cache builders' step ([`Cache::made`]) calls it.
    ///
    /// # Errors
    ///
    /// As [`Sandbox::run`]; and a path changed that none of the builders
    /// that ran declares, or one a builder builds from, named with the
    /// builders whose directories hold it: the build stops.
    pub(crate) fn caches(
        &self,
        image: &mut Rootfs,
        epoch: Option<u64>,
    ) -> Result<Vec<Cache>, Refusal> {
        let ran: Vec<(Cache, Places)> = Cache::ALL
            .into_iter()
            .filter(|cache| cache.runs_in(image))
            .map(|cache| (cache, cache.outputs(image)))
            .collect();
        if ran.is_empty() {
            return Ok(Vec::new());
        }
        let (mut commands, mut writes) = (Vec::new(), Vec::new());
        for (cache, outputs) in &ran {
            for command in cache.commands(image) {
                commands.push(command);
                writes.push(outputs.clone());
            }
        }
        let grant = Grant {
            holder: Holder::CacheBuilders,
            commands,
            variables: epoch
                .map(|epoch| (SOURCE_DATE_EPOCH.to_owned(), epoch.to_string()))
                .into_iter()
                .collect(),
            // The build's end is no module's step, so no engine lends this
            // grant a room. Its own door says the room.
            room: Some(CACHES_ROOM),
            writes,
        };
        // Where each could write, as the tree is before they run.
        let directories: Vec<(Cache, Vec<String>)> = ran
            .iter()
            .map(|(cache, outputs)| (*cache, writable(outputs, image)))
            .collect();
        let before = image.mark();
        self.run(image, &grant)?;
        let changed = image.since(before).unwrap_or_default();
        let declared = |path: &str| ran.iter().any(|(_, outputs)| outputs.holds(path));
        let named = |path: &str| {
            let path = Place::Path(path.to_owned());
            ran.iter().any(
                |(_, outputs)| matches!(outputs, Places::These(places) if places.contains(&path)),
            )
        };
        let built_from = |path: &str| ran.iter().any(|(cache, _)| cache.builds_from(path));
        if let Some(stray) = changed
            .iter()
            .find(|path| !declared(path) || (built_from(path) && !named(path)))
        {
            let could: Vec<&str> = directories
                .iter()
                .filter(|(_, held)| held.iter().any(|place| Place::under(place).holds(stray)))
                .map(|(cache, _)| cache.program())
                .collect();
            return Err(Refusal(format!(
                "the image's cache builders changed /{stray}, which {}, so the build stops; of \
                 those that ran, {} could write there: {grant}",
                if declared(stray) {
                    "is what a builder that ran builds from"
                } else {
                    "none of those that ran declares it writes"
                },
                if could.is_empty() {
                    "none".to_owned()
                } else {
                    could.join(", ")
                }
            )));
        }
        Ok(ran.into_iter().map(|(cache, _)| cache).collect())
    }
}

/// The directories of `image` beneath which a program that may write
/// `places` is let write ([`Grant::writes`]): the root for
/// [`Places::Everything`]; for a path, the directory it is in, as each
/// cache builder writes its file beside itself and renames it over; for a
/// directory and everything below it, the directory. Each the deepest of
/// its way that is a directory of the image, reached through directories
/// alone -- one not there yet, or a link, file or anything else on the
/// way, gives the directory above it --, so that no link the tree holds
/// widens where a program may write, and the place is there to be named
/// when the sandbox lays it. In the order of their names, none twice,
/// none below another; each absolute.
#[must_use]
pub fn writable(places: &Places, image: &Rootfs) -> Vec<String> {
    let Places::These(places) = places else {
        return vec!["/".to_owned()];
    };
    let mut directories: BTreeSet<String> = places
        .iter()
        .map(|place| {
            let way = match place {
                Place::Path(path) => path.rsplit_once('/').map_or("", |(directory, _)| directory),
                Place::Under(directory) => directory.as_str(),
            };
            let mut reached = String::new();
            for component in way.split('/').filter(|component| !component.is_empty()) {
                let next = if reached.is_empty() {
                    component.to_owned()
                } else {
                    format!("{reached}/{component}")
                };
                match image.entries().get(&next) {
                    Some(entry) if entry.content == Content::Directory => reached = next,
                    _ => break,
                }
            }
            format!("/{reached}")
        })
        .collect();
    let all: Vec<String> = directories.iter().cloned().collect();
    directories.retain(|directory| {
        !all.iter()
            .any(|other| other != directory && Place::under(other).holds(&directory[1..]))
    });
    directories.into_iter().collect()
}

/// The first program of `commands`, as a refusal names it: `a program` for
/// none.
fn first_program(commands: &[Vec<String>]) -> &str {
    commands
        .first()
        .and_then(|command| command.first())
        .map_or("a program", String::as_str)
}

/// The sandbox a build has when it has none.
///
/// Every module that does not run programs is unaffected, and the one that
/// does gets a sentence saying so rather than a step that quietly did nothing
/// (§6a).
#[derive(Debug, Default)]
pub struct Refusing;

impl Sandbox for Refusing {
    fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        let commands = grant.commands();
        Err(Refusal(format!(
            "this build has no sandbox, so {} cannot be run. A build that installs packages \
             needs one; one that does not, does not",
            first_program(commands)
        )))
    }

    fn ready(&self) -> Result<(), Refusal> {
        Err(Refusal(
            "this build has no sandbox, and a step installs packages: a build that installs \
             packages needs one"
                .to_owned(),
        ))
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the cache builders' step's own tests run it, in sandboxes that record what they are asked (§7a rule 17)"
)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::{
        CACHES_ROOM, Cache, DPKG, Dpkg, Grant, Holder, LIBRARIES_AUXILIARY, Refusal, Refusing,
        SOURCE_DATE_EPOCH, Sandbox, writable,
    };
    use crate::effects::{Place, Places};
    use crate::rootfs::{Owner, Rootfs};

    /// A sandbox that runs everything it is given, and says nothing more of
    /// itself than a sandbox has to -- but what it ran, with which
    /// variables, and under whose grant.
    #[derive(Default)]
    struct Willing {
        ran: Mutex<Vec<Ran>>,
    }

    /// What a sandbox ran: under whose grant, the commands, the variables.
    type Ran = (Holder, Vec<Vec<String>>, BTreeMap<String, String>);

    impl Sandbox for Willing {
        fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            self.ran.lock().expect("nothing else holds it").push((
                grant.holder(),
                grant.commands().to_vec(),
                grant.variables().clone(),
            ));
            Ok(())
        }
    }

    #[test]
    fn a_sandbox_that_says_nothing_more_is_ready_and_fetches_nothing() {
        let willing = Willing::default();
        assert!(willing.ready().is_ok());
        assert!(willing.fetch(&[]).is_ok());
        assert_eq!(willing.archives(), None);
        assert!(willing.facility().is_none(), "nothing more than a sandbox");
        assert!(willing.packages().is_none(), "no index to choose from");
        assert!(willing.downloads().is_none(), "no download to give");
        assert_eq!(willing.moment(), None, "no state of the archive to date");
        let mut started = None;
        willing.running(&mut |ids| started = Some(ids.to_vec()));
        assert_eq!(started, Some(Vec::new()));
        // Asked, it hears nothing: there is nothing to fetch.
        let asked = Grant::build_facility(vec![vec!["/usr/bin/true".to_owned()]], &BTreeMap::new());
        let answered = willing.ask(&mut Rootfs::new(), &asked);
        assert_eq!(answered.ok(), Some(Vec::new()));
        // The one a build has when it has none refuses even to be ready.
        assert!(Refusing.ready().is_err());
    }

    /// Verifies: the package module's door runs the image's dpkg, with
    /// each of the closed set of what is asked of it and the variables
    /// given, and nothing else, under its grant. Technique:
    /// specification-based, an equivalence class per action. Oracle:
    /// CONTRIBUTING §15.5 -- dpkg, from the image, by its path.
    #[test]
    fn the_package_module_s_door_runs_the_image_s_dpkg_with_each_action_under_its_grant() {
        let willing = Willing::default();
        let sandbox: &dyn Sandbox = &willing;
        let variables = BTreeMap::from([("LC_ALL".to_owned(), "C.UTF-8".to_owned())]);
        sandbox
            .dpkg(
                &mut Rootfs::new(),
                &[
                    Dpkg::Install {
                        archives: vec!["/handed/a.deb".to_owned(), "/handed/b.deb".to_owned()],
                        depends_forced: true,
                    },
                    Dpkg::Install {
                        archives: vec!["/handed/c.deb".to_owned()],
                        depends_forced: false,
                    },
                    Dpkg::Audit,
                ],
                &variables,
            )
            .expect("ran");
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(
            willing.ran.into_inner().expect("nothing else holds it"),
            [(
                Holder::PackageModule,
                vec![
                    words(
                        "/usr/bin/dpkg --install --force-confold --force-depends /handed/a.deb \
                         /handed/b.deb"
                    ),
                    words("/usr/bin/dpkg --install --force-confold /handed/c.deb"),
                    words("/usr/bin/dpkg --audit"),
                ],
                variables,
            )]
        );
        assert_eq!(DPKG, "/usr/bin/dpkg");
    }

    /// Verifies: each grant says whose it is, in the build's words, and
    /// what it asks. Technique: equivalence classes, one per holder, and
    /// the boundary of a grant of no command.
    #[test]
    fn a_grant_says_whose_it_is_the_exception_that_grants_it_and_what_it_asks() {
        let facility = Grant::build_facility(
            vec![vec!["date".to_owned()], vec!["true".to_owned()]],
            &BTreeMap::new(),
        );
        assert_eq!(
            facility.to_string(),
            "the build facility's grant (CONTRIBUTING §15.11)"
        );
        assert_eq!(facility.holder(), Holder::BuildFacility);
        assert_eq!(facility.asked(), ["date"]);
        let package = Grant {
            holder: Holder::PackageModule,
            commands: Vec::new(),
            variables: BTreeMap::new(),
            room: None,
            writes: Vec::new(),
        };
        assert_eq!(
            package.to_string(),
            "the package module's grant (CONTRIBUTING §15.5)"
        );
        assert_eq!(package.asked(), [] as [String; 0]);
    }

    /// Verifies: a grant dated keeps its holder and commands, gains the
    /// moment where it had none, and keeps its own where it had one.
    /// Technique: equivalence classes. Oracle: the reproducible-builds
    /// specification, whose variable a step may set itself.
    #[test]
    fn a_grant_dated_gains_the_moment_where_its_programs_were_given_none() {
        let undated = Grant::build_facility(vec![vec!["true".to_owned()]], &BTreeMap::new());
        let dated = undated.dated(1_796_774_400);
        assert_eq!(dated.holder(), Holder::BuildFacility);
        assert_eq!(dated.commands(), undated.commands());
        assert_eq!(
            dated.variables(),
            &BTreeMap::from([(SOURCE_DATE_EPOCH.to_owned(), "1796774400".to_owned())])
        );
        let own = BTreeMap::from([(SOURCE_DATE_EPOCH.to_owned(), "0".to_owned())]);
        let kept = Grant::build_facility(Vec::new(), &own).dated(1_796_774_400);
        assert_eq!(kept.variables(), &own);
    }

    /// A sandbox that is not the engine's builds no recipe, and says which
    /// program of the grant it did not run, running none (requirement
    /// M24.6; technique: example per equivalence class, a program and none;
    /// oracle: the trait's contract, a refusal naming the program).
    #[test]
    fn a_sandbox_that_builds_no_recipe_refuses_naming_its_first_program() {
        let (root, declared) = (Rootfs::new(), BTreeMap::new());
        let recipe = crate::facility::Recipe {
            root: &root,
            sources: &[],
            declared: &declared,
        };
        let willing = Willing::default();
        let refused = |commands: Vec<Vec<String>>| {
            let grant = Grant::build_facility(commands, &BTreeMap::new());
            let Err(Refusal(why)) = willing.build(&recipe, &grant) else {
                panic!("a sandbox that builds nothing built {:?}", grant.commands());
            };
            why
        };
        let why = refused(vec![vec!["make".to_owned()]]);
        assert_eq!(why, "this sandbox builds no recipe, so make cannot be run");
        let why = refused(Vec::new());
        assert!(why.ends_with("so a program cannot be run"), "{why}");
        assert_eq!(
            willing.ran.into_inner().expect("nothing else holds it"),
            Vec::<Ran>::new()
        );
    }

    /// Verifies: Q-308. Technique: state transition (made, lent, lent again, dated). Oracle: specification (the room given last).
    /// A grant made at a door has no room; lent for a step it has the step's,
    /// in place of any before, keeps it when dated, and runs the same commands
    /// with the same variables.
    #[test]
    fn a_grant_lent_for_a_step_is_held_to_the_step_s_room() {
        let made = Grant::build_facility(vec![vec!["true".to_owned()]], &BTreeMap::new());
        assert_eq!(made.room(), None);
        let (first, second) = (
            crate::room::Room::mebibytes(8, 64),
            crate::room::Room::mebibytes(16, 128),
        );
        let lent = made.within(first).within(second);
        assert_eq!(lent.room(), Some(second));
        assert_eq!(lent.commands(), made.commands());
        assert_eq!(lent.variables(), made.variables());
        assert_eq!(lent.holder(), made.holder());
        assert_eq!(lent.dated(1).room(), Some(second));
    }

    #[test]
    fn the_sandbox_a_build_has_when_it_has_none_names_what_it_was_asked_to_run() {
        let refused = |asked: &[Dpkg]| {
            let sandbox: &dyn Sandbox = &Refusing;
            let Err(Refusal(why)) = sandbox.dpkg(&mut Rootfs::new(), asked, &BTreeMap::new())
            else {
                panic!("a build with no sandbox ran {asked:?}");
            };
            why
        };
        let why = refused(&[Dpkg::Audit]);
        assert!(why.contains("so /usr/bin/dpkg cannot be run"), "{why}");
        let why = refused(&[]);
        assert!(why.contains("so a program cannot be run"), "{why}");
    }

    /// An image holding every cache builder's program and what it builds
    /// from, two icon themes and a directory of icons that is no theme.
    fn finished() -> Rootfs {
        let mut image = Rootfs::new();
        for cache in Cache::ALL {
            image
                .write(cache.program(), b"a program", 0o755)
                .expect("written");
            if cache != Cache::Libraries {
                image
                    .write(&format!("{}/a", cache.source()), b"a source", 0o644)
                    .expect("written");
            }
        }
        image
            .write(
                "/etc/ld.so.conf",
                b"include /etc/ld.so.conf.d/*.conf\n",
                0o644,
            )
            .expect("written");
        for theme in ["hicolor", "Adwaita"] {
            image
                .write(
                    &format!("/usr/share/icons/{theme}/index.theme"),
                    b"[Icon Theme]\n",
                    0o644,
                )
                .expect("written");
        }
        image
            .write("/usr/share/icons/no-theme/scalable/a.svg", b"<svg/>", 0o644)
            .expect("written");
        // The directories of the caches below /var, as their packages
        // (libc-bin, fontconfig-config) ship them.
        for directory in ["/var/cache/ldconfig", "/var/cache/fontconfig"] {
            image
                .directory(directory, 0o755, Owner::ROOT)
                .expect("made");
        }
        image
    }

    /// A sandbox that writes `paths` into the image as the builders would,
    /// and records whose grant it ran under.
    struct Building {
        paths: Vec<&'static str>,
        under: Mutex<Option<(Holder, bool)>>,
    }

    impl Sandbox for Building {
        fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            *self.under.lock().expect("nothing else holds it") =
                Some((grant.holder(), grant.at_shipped_times()));
            for path in &self.paths {
                image
                    .write(path, b"built", 0o644)
                    .map_err(|error| Refusal(atomos_error::said(&error)))?;
            }
            Ok(())
        }
    }

    /// Verifies: the build's end runs each of the seven cache builders the
    /// image holds, once, in order, by its path in the image with the
    /// arguments its type fixes -- the icons' for each theme -- under the
    /// cache builders' grant, at the shipped times, dated, and nothing
    /// else. Technique: specification-based, one class per builder; the
    /// boundary of a directory of icons that is no theme. Oracle:
    /// CONTRIBUTING §15.18; Debian's triggers of the same programs.
    #[test]
    fn the_build_s_end_runs_each_cache_builder_the_image_holds_once_under_its_grant() {
        let willing = Willing::default();
        let sandbox: &dyn Sandbox = &willing;
        let mut image = finished();
        let ran = sandbox
            .caches(&mut image, Some(1_796_774_400))
            .expect("ran");
        assert_eq!(ran, Cache::ALL);
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(
            willing.ran.into_inner().expect("nothing else holds it"),
            [(
                Holder::CacheBuilders,
                vec![
                    words("/usr/sbin/ldconfig -X"),
                    words("/usr/bin/fc-cache --system-only --really-force"),
                    words(
                        "/usr/bin/gtk4-update-icon-cache --force --quiet /usr/share/icons/Adwaita"
                    ),
                    words(
                        "/usr/bin/gtk4-update-icon-cache --force --quiet /usr/share/icons/hicolor"
                    ),
                    words(
                        "/usr/lib/x86_64-linux-gnu/glib-2.0/glib-compile-schemas \
                         /usr/share/glib-2.0/schemas"
                    ),
                    words(
                        "/usr/lib/x86_64-linux-gnu/glib-2.0/gio-querymodules \
                         /usr/lib/x86_64-linux-gnu/gio/modules"
                    ),
                    words("/usr/bin/update-mime-database /usr/share/mime"),
                    words(
                        "/usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/gdk-pixbuf-query-loaders \
                         --update-cache"
                    ),
                ],
                BTreeMap::from([(SOURCE_DATE_EPOCH.to_owned(), "1796774400".to_owned())]),
            )]
        );
        // Their grant's programs see the tree at the times it ships with;
        // no other grant's do.
        let grant = Grant {
            holder: Holder::CacheBuilders,
            commands: Vec::new(),
            variables: BTreeMap::new(),
            room: Some(CACHES_ROOM),
            writes: Vec::new(),
        };
        assert!(grant.at_shipped_times());
        assert_eq!(
            grant.to_string(),
            "the cache builders' grant (CONTRIBUTING §15.18)"
        );
        assert!(!Grant::build_facility(Vec::new(), &BTreeMap::new()).at_shipped_times());
    }

    /// Verifies: Q-308. The cache builders' grant comes with its own room,
    /// [`CACHES_ROOM`], since no step lends one to the build's end, and a
    /// sandbox that holds its programs to a room refuses a grant that has
    /// none. Technique: specification-based. Oracle: Q-308 ("a step
    /// without a room is an error").
    #[test]
    fn the_cache_builders_grant_says_its_own_room() {
        struct Roomed(Mutex<Vec<Option<crate::room::Room>>>);
        impl Sandbox for Roomed {
            fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
                self.0
                    .lock()
                    .expect("nothing else holds it")
                    .push(grant.room());
                Ok(())
            }
        }
        let roomed = Roomed(Mutex::new(Vec::new()));
        let sandbox: &dyn Sandbox = &roomed;
        sandbox.caches(&mut finished(), None).expect("ran");
        assert_eq!(
            roomed.0.into_inner().expect("nothing else holds it"),
            [Some(CACHES_ROOM)]
        );
    }

    /// Verifies: the set is closed at exactly the seven programs the owner
    /// granted, each by its path in the image, never from a `PATH`.
    /// Technique: specification-based, the whole set. Oracle: Q-664 and
    /// D-20261224-1427, the seven by name -- `gtk-update-icon-cache` as
    /// GTK 4 names it.
    #[test]
    fn the_cache_builders_are_exactly_the_seven_the_owner_granted() {
        let names: Vec<&str> = Cache::ALL
            .iter()
            .map(|cache| {
                let program = cache.program();
                assert!(program.starts_with('/'), "{program} by no path");
                program.rsplit('/').next().unwrap_or(program)
            })
            .collect();
        assert_eq!(
            names,
            [
                "ldconfig",
                "fc-cache",
                "gtk4-update-icon-cache",
                "glib-compile-schemas",
                "gio-querymodules",
                "update-mime-database",
                "gdk-pixbuf-query-loaders",
            ]
        );
    }

    /// Verifies: a builder runs only where the image holds both its
    /// program and what it builds from, and an image that holds none runs
    /// nothing at all. Technique: decision table, program and source each
    /// there or not. Oracle: Q-664's scope, "only where the image holds its
    /// program's package and data".
    #[test]
    fn a_cache_builder_runs_only_where_the_image_holds_its_program_and_its_source() {
        let willing = Willing::default();
        let sandbox: &dyn Sandbox = &willing;
        assert_eq!(
            sandbox
                .caches(&mut Rootfs::new(), None)
                .expect("nothing to run"),
            []
        );
        assert!(
            willing
                .ran
                .lock()
                .expect("nothing else holds it")
                .is_empty()
        );
        let mut image = Rootfs::new();
        // fontconfig's program without fonts; fonts without update-mime-database's
        // program; the linker's program and its configuration.
        image
            .write(Cache::Fonts.program(), b"a program", 0o755)
            .expect("written");
        image
            .write("/usr/share/mime/packages/a.xml", b"<a/>", 0o644)
            .expect("written");
        image
            .write(Cache::Libraries.program(), b"a program", 0o755)
            .expect("written");
        image
            .write(Cache::Libraries.source(), b"", 0o644)
            .expect("written");
        assert!(!Cache::Fonts.runs_in(&image));
        assert!(!Cache::MimeTypes.runs_in(&image));
        assert_eq!(
            sandbox.caches(&mut image, None).expect("ran"),
            [Cache::Libraries]
        );
        let ran = willing.ran.into_inner().expect("nothing else holds it");
        assert_eq!(ran.len(), 1);
        assert_eq!(ran[0].1, [["/usr/sbin/ldconfig", "-X"]]);
        assert!(ran[0].2.is_empty(), "no moment, none given: {:?}", ran[0].2);
    }

    /// Verifies: each builder declares the paths it writes, and no other --
    /// the compared tree's allowance and its programs' write set. Technique:
    /// equivalence classes and boundaries per builder: the cache, a path
    /// beside it, a path below the source, another theme's directory.
    /// Oracle: each program's output as Debian's triggers name it.
    #[test]
    fn each_cache_builder_declares_the_paths_it_writes_and_no_other() {
        let table: [(Cache, &[&str], &[&str]); 7] = [
            (
                Cache::Libraries,
                &["etc/ld.so.cache", "var/cache/ldconfig/aux-cache"],
                &[
                    "etc/ld.so.conf",
                    "usr/lib/x86_64-linux-gnu/libz.so.1",
                    "var/cache/ldconfig/other",
                ],
            ),
            (
                Cache::Fonts,
                &[
                    "var/cache/fontconfig/abc-le64.cache-9",
                    "var/cache/fontconfig/CACHEDIR.TAG",
                    "var/cache/fontconfig",
                ],
                &["var/cache", "usr/share/fonts/a.ttf", "etc/fonts/fonts.conf"],
            ),
            (
                Cache::Icons,
                &[
                    "usr/share/icons/hicolor/icon-theme.cache",
                    "usr/share/icons/Adwaita/icon-theme.cache",
                ],
                &[
                    "usr/share/icons/icon-theme.cache",
                    "usr/share/icons/hicolor/index.theme",
                    "usr/share/icons/hicolor/48x48/icon-theme.cache",
                    "usr/share/icons/no-theme/icon-theme.cache",
                ],
            ),
            (
                Cache::Schemas,
                &["usr/share/glib-2.0/schemas/gschemas.compiled"],
                &["usr/share/glib-2.0/schemas/a.gschema.xml"],
            ),
            (
                Cache::GioModules,
                &["usr/lib/x86_64-linux-gnu/gio/modules/giomodule.cache"],
                &["usr/lib/x86_64-linux-gnu/gio/modules/libdconfsettings.so"],
            ),
            (
                Cache::MimeTypes,
                &["usr/share/mime/mime.cache", "usr/share/mime/text/plain.xml"],
                &["usr/share/mimeinfo"],
            ),
            (
                Cache::PixbufLoaders,
                &["usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders.cache"],
                &["usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-svg.so"],
            ),
        ];
        let image = finished();
        for (cache, written, not) in table {
            let outputs = cache.outputs(&image);
            for path in written {
                assert!(outputs.holds(path), "{cache:?} writes {path}");
            }
            for path in not {
                assert!(!outputs.holds(path), "{cache:?} does not write {path}");
            }
        }
        // The one directory below its own a builder writes into that it
        // builds from: the MIME database's packages' definitions.
        assert!(
            Cache::MimeTypes
                .outputs(&image)
                .holds("usr/share/mime/packages/a.xml")
        );
        assert!(Cache::MimeTypes.builds_from("usr/share/mime/packages/a.xml"));
        assert!(!Cache::MimeTypes.builds_from("usr/share/mime/mime.cache"));
    }

    /// Verifies: the tree is compared before and after -- what the
    /// builders wrote where they declare it is kept; a path none of them
    /// declares stops the
    /// build, named. Technique: error guessing, a builder writing beside
    /// its cache. Oracle: CONTRIBUTING §15.18, "a change outside the
    /// caches' declared paths stops the build, naming it".
    #[test]
    fn what_the_cache_builders_change_is_held_to_what_they_declare() {
        let declared = Building {
            paths: vec![
                "/etc/ld.so.cache",
                LIBRARIES_AUXILIARY,
                "/var/cache/fontconfig/abc-le64.cache-9",
                "/usr/share/icons/hicolor/icon-theme.cache",
            ],
            under: Mutex::new(None),
        };
        let sandbox: &dyn Sandbox = &declared;
        let mut image = finished();
        sandbox.caches(&mut image, None).expect("held");
        assert_eq!(
            *declared.under.lock().expect("nothing else holds it"),
            Some((Holder::CacheBuilders, true))
        );
        assert!(image.exists("/etc/ld.so.cache"));
        assert!(image.exists("/var/cache/fontconfig/abc-le64.cache-9"));
        assert!(
            image.exists(LIBRARIES_AUXILIARY),
            "the auxiliary cache is the step's to take out"
        );

        let beside = Building {
            paths: vec!["/usr/share/icons/hicolor/icon-theme.cache", "/etc/passwd"],
            under: Mutex::new(None),
        };
        let sandbox: &dyn Sandbox = &beside;
        let Err(Refusal(why)) = sandbox.caches(&mut finished(), None) else {
            panic!("a builder wrote /etc/passwd and the build went on");
        };
        assert_eq!(
            why,
            "the image's cache builders changed /etc/passwd, which none of those that ran \
             declares it writes, so the build stops; of those that ran, /usr/sbin/ldconfig \
             could write there: the cache builders' grant (CONTRIBUTING §15.18)"
        );

        // What a builder builds from, below the directory it writes: the
        // MIME database's packages' definitions stay as they were.
        let sources = Building {
            paths: vec!["/usr/share/mime/packages/a"],
            under: Mutex::new(None),
        };
        let sandbox: &dyn Sandbox = &sources;
        let Refusal(why) = sandbox
            .caches(&mut finished(), None)
            .expect_err("a builder changed what it builds from and the build went on");
        assert_eq!(
            why,
            "the image's cache builders changed /usr/share/mime/packages/a, which is what a \
             builder that ran builds from, so the build stops; of those that ran, \
             /usr/bin/update-mime-database could write there: the cache builders' grant \
             (CONTRIBUTING §15.18)"
        );

        // A path no builder's directories hold, which the kernel refuses
        // them all: none could.
        let nowhere = Building {
            paths: vec!["/home/a"],
            under: Mutex::new(None),
        };
        let sandbox: &dyn Sandbox = &nowhere;
        let Refusal(why) = sandbox
            .caches(&mut finished(), None)
            .expect_err("a builder wrote /home/a and the build went on");
        assert!(
            why.contains("of those that ran, none could write there"),
            "{why}"
        );

        // A builder the image does not hold declares nothing: fontconfig's
        // cache written where fontconfig did not run stops the build too.
        let mut image = finished();
        image.remove(Cache::Fonts.program()).expect("taken out");
        let fonts = Building {
            paths: vec!["/var/cache/fontconfig/abc-le64.cache-9"],
            under: Mutex::new(None),
        };
        let sandbox: &dyn Sandbox = &fonts;
        assert!(sandbox.caches(&mut image, None).is_err());
    }

    /// A sandbox that records what each program of a grant may write.
    #[derive(Default)]
    struct Writing(Mutex<Vec<(Vec<String>, Places)>>);

    impl Sandbox for Writing {
        fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            assert_eq!(grant.writes().len(), grant.commands().len());
            self.0.lock().expect("nothing else holds it").extend(
                grant
                    .commands()
                    .iter()
                    .cloned()
                    .zip(grant.writes().iter().cloned()),
            );
            Ok(())
        }
    }

    /// Verifies: each program of a grant may write what its door says and
    /// nothing else -- each cache builder its cache, both icon caches the
    /// icons' builder for each theme; dpkg and a recipe's commands the
    /// tree -- and a grant lent or dated keeps it. Technique: equivalence
    /// classes, one per door, and every builder. Oracle: decision 0326
    /// point 12; the study `confinementwhole`'s G-23 (a builder writes one
    /// place).
    #[test]
    fn each_program_of_a_grant_may_write_what_its_door_says() {
        let writing = Writing::default();
        let sandbox: &dyn Sandbox = &writing;
        let image = finished();
        sandbox.caches(&mut finished(), None).expect("ran");
        let written = writing.0.into_inner().expect("nothing else holds it");
        let by_program = |program: &str| -> Vec<Places> {
            written
                .iter()
                .filter(|(command, _)| command[0] == program)
                .map(|(_, places)| places.clone())
                .collect()
        };
        for cache in Cache::ALL {
            let each = by_program(cache.program());
            assert!(!each.is_empty(), "{cache:?} ran");
            assert!(
                each.iter().all(|places| *places == cache.outputs(&image)),
                "{cache:?}: {each:?}"
            );
        }
        assert_eq!(by_program(Cache::Icons.program()).len(), 2, "one a theme");
        assert_eq!(
            Cache::Icons.outputs(&image),
            Places::These(
                [
                    Place::path("/usr/share/icons/Adwaita/icon-theme.cache"),
                    Place::path("/usr/share/icons/hicolor/icon-theme.cache"),
                ]
                .into()
            )
        );

        let writing = Writing::default();
        let sandbox: &dyn Sandbox = &writing;
        sandbox
            .dpkg(
                &mut Rootfs::new(),
                &[Dpkg::Audit, Dpkg::Audit],
                &BTreeMap::new(),
            )
            .expect("ran");
        let written = writing.0.into_inner().expect("nothing else holds it");
        assert_eq!(written.len(), 2);
        assert!(
            written
                .iter()
                .all(|(_, places)| *places == Places::Everything)
        );

        let facility = Grant::build_facility(
            vec![
                vec!["make".to_owned()],
                vec!["make".to_owned(), "install".to_owned()],
            ],
            &BTreeMap::new(),
        );
        assert_eq!(facility.writes(), [Places::Everything, Places::Everything]);
        let lent = facility
            .within(crate::room::Room::mebibytes(8, 64))
            .dated(1);
        assert_eq!(lent.writes(), facility.writes());
    }

    /// Verifies: where a program that may write some places is let write
    /// -- the root for the tree; a file's directory; a directory itself;
    /// the deepest directory of the way that the image holds, reached
    /// through directories alone, where one is missing, or is a link or a
    /// file; none twice and none below another. Technique: equivalence
    /// classes and the boundaries of the way (missing, a link, a file, the
    /// root). Oracle: Landlock's rules, which hold beneath a directory and
    /// are laid on the place as opened without following a link at its
    /// end (landlock(7)).
    #[test]
    fn a_program_is_let_write_beneath_the_directories_that_hold_its_places() {
        let mut image = Rootfs::new();
        for directory in ["/etc", "/var/cache/fontconfig", "/usr/share/mime", "/opt"] {
            image
                .directory(directory, 0o755, Owner::ROOT)
                .expect("made");
        }
        image.link("/var/run", "/run").expect("linked");
        image.write("/opt/file", b"a file", 0o644).expect("written");
        let these = |places: &[Place]| Places::These(places.iter().cloned().collect());
        assert_eq!(writable(&Places::Everything, &image), ["/"]);
        assert_eq!(writable(&Places::nothing(), &image), [] as [String; 0]);
        assert_eq!(
            writable(&these(&[Place::path("/etc/ld.so.cache")]), &image),
            ["/etc"]
        );
        assert_eq!(
            writable(&these(&[Place::under("/var/cache/fontconfig")]), &image),
            ["/var/cache/fontconfig"]
        );
        // Not there yet: the deepest directory there is on its way.
        assert_eq!(
            writable(
                &these(&[Place::path("/var/cache/ldconfig/aux-cache")]),
                &image
            ),
            ["/var/cache"]
        );
        // A link on the way is never followed: the directory before it.
        assert_eq!(
            writable(&these(&[Place::path("/var/run/a/b")]), &image),
            ["/var"]
        );
        // A file on the way: the directory it is in.
        assert_eq!(
            writable(&these(&[Place::under("/opt/file/below")]), &image),
            ["/opt"]
        );
        // A file at the root's top: the root.
        assert_eq!(writable(&these(&[Place::path("/top")]), &image), ["/"]);
        // One below another is held by it already.
        assert_eq!(
            writable(
                &these(&[
                    Place::under("/usr/share/mime"),
                    Place::path("/usr/share/mime/packages/a"),
                    Place::path("/etc/a"),
                ]),
                &image
            ),
            ["/etc", "/usr/share/mime"]
        );
    }

    /// Verifies: a sandbox that refuses refuses the builders too, and the
    /// image stays as it was. Technique: error guessing.
    #[test]
    fn a_sandbox_that_refuses_the_cache_builders_says_so() {
        let sandbox: &dyn Sandbox = &Refusing;
        let mut image = finished();
        let before = image.len();
        assert!(sandbox.caches(&mut image, None).is_err());
        assert_eq!(image.len(), before);
    }

    /// Verifies: the cache builders' step, given the finished tree and no
    /// program, runs through the build's end's door exactly what the door
    /// runs, dated, keeps each cache, and takes the linker's auxiliary cache out
    /// where `ldconfig` ran -- and only there: a file in its place where
    /// `ldconfig` did not run is no cache of this build's, and stays.
    /// Technique: equivalence classes, `ldconfig` among those that ran or
    /// not. Oracle: CONTRIBUTING §15.18; glibc's `ldconfig`, which writes
    /// the auxiliary cache whatever it is told (elf/ldconfig.c,
    /// `save_aux_cache`).
    #[test]
    fn the_cache_builders_step_runs_the_door_and_takes_the_linker_s_auxiliary_cache_out() {
        let building = Building {
            paths: vec![
                "/etc/ld.so.cache",
                LIBRARIES_AUXILIARY,
                "/usr/share/icons/hicolor/icon-theme.cache",
            ],
            under: Mutex::new(None),
        };
        let mut image = finished();
        let ran = Cache::made(&building, &mut image, Some(1_796_774_400)).expect("made");
        assert_eq!(ran, Cache::ALL);
        assert_eq!(
            *building.under.lock().expect("nothing else holds it"),
            Some((Holder::CacheBuilders, true))
        );
        assert_eq!(image.read("/etc/ld.so.cache"), Some(&b"built"[..]));
        assert_eq!(
            image.read("/usr/share/icons/hicolor/icon-theme.cache"),
            Some(&b"built"[..])
        );
        assert!(!image.exists(LIBRARIES_AUXILIARY), "taken out");
        assert!(
            image.exists("/var/cache/ldconfig"),
            "its directory, as libc-bin ships it, stays"
        );

        // What the step runs is the door's, command for command, under the
        // same grant, dated with the moment it is given.
        let through_step = Willing::default();
        Cache::made(&through_step, &mut finished(), Some(1_796_774_400)).expect("made");
        let through_door = Willing::default();
        let door: &dyn Sandbox = &through_door;
        door.caches(&mut finished(), Some(1_796_774_400))
            .expect("ran");
        let step_ran = through_step
            .ran
            .into_inner()
            .expect("nothing else holds it");
        assert_eq!(
            step_ran,
            through_door
                .ran
                .into_inner()
                .expect("nothing else holds it")
        );
        assert_eq!(
            step_ran[0].2,
            BTreeMap::from([(SOURCE_DATE_EPOCH.to_owned(), "1796774400".to_owned())])
        );

        // No linker's configuration: ldconfig does not run, and what is in
        // its auxiliary cache's place stays.
        let mut image = finished();
        image.remove(Cache::Libraries.source()).expect("taken out");
        image
            .write(LIBRARIES_AUXILIARY, b"inodes", 0o644)
            .expect("written");
        let icons = Building {
            paths: vec!["/usr/share/icons/hicolor/icon-theme.cache"],
            under: Mutex::new(None),
        };
        let ran = Cache::made(&icons, &mut image, None).expect("made");
        assert!(!ran.contains(&Cache::Libraries), "{ran:?}");
        assert_eq!(image.read(LIBRARIES_AUXILIARY), Some(&b"inodes"[..]));
    }

    /// Verifies: the step says what stopped it, in the build's words: the
    /// door's refusal as the door said it, and an auxiliary cache that
    /// cannot be taken out, named. Technique: fault injection, a sandbox
    /// that refuses and a file in the place of ldconfig's directory.
    /// Oracle: CONTRIBUTING §6a, every failure named.
    #[test]
    fn the_cache_builders_step_names_what_stopped_it() {
        let mut image = finished();
        let before = image.len();
        let Err(Refusal(why)) = Cache::made(&Refusing, &mut image, None) else {
            panic!("a build with no sandbox made the image's caches");
        };
        assert!(why.contains("so /usr/sbin/ldconfig cannot be run"), "{why}");
        assert_eq!(image.len(), before, "the image as it was");

        let mut image = finished();
        image.remove("/var/cache/ldconfig").expect("taken out");
        image
            .write("/var/cache/ldconfig", b"no directory", 0o644)
            .expect("written");
        let Err(Refusal(why)) = Cache::made(&Willing::default(), &mut image, None) else {
            panic!("an auxiliary cache below a file was taken out");
        };
        assert!(
            why.starts_with(
                "the linker's auxiliary cache, /var/cache/ldconfig/aux-cache, could not be \
                 taken out after ldconfig ran: "
            ),
            "{why}"
        );
    }
}

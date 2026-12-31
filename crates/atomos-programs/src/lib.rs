// SPDX-License-Identifier: Apache-2.0

//! atomos's own programs, each declared once, with its crate: the one table
//! every reader of them reads -- the command line that hands them to a
//! build, the engine that lays them, the release that builds and packs
//! them, and the programs that start one another.
//!
//! **Declared with the crate, derived, never typed by hand.** What a
//! program is -- the [`Role`] that starts it, the [`Datum`] kinds of data it carries, the
//! programs it [`needs`](Program::needs), the Debian packages of what it
//! links ([`packages`](Program::packages)), the [`Set`] an app is one of, whether an image carries it
//! yet, whether it is the Management Plane's -- is written once, in its crate's
//! manifest, as `[package.metadata.atomos]` (Cargo's place for what a tool
//! knows of a package). The table in this
//! crate is derived from those manifests, and the media types an app opens
//! ([`opens`](Program::opens)) from its desktop entry: every binary target of the
//! workspace's members, but the host's own programs, which declare
//! themselves so. The derivation is this crate's test (`tests/table.rs`),
//! through the workspace's one reader of manifests (`atomos-cargo`); it
//! writes the table again under `ATOMOS_BLESS=1` and holds it equal
//! otherwise, so that a program added, renamed or declared otherwise is a
//! difference of the table the change shows. Nothing reads a manifest when
//! a program runs: a program links the table, never the reader (decision
//! 0252's amendment).
//!
//! **Where a program lives is its role's** ([`Role::path`]), atomos's rule
//! (the coordinator's ruling of 2026-12-22, archreview-r16 A-3): a program
//! a unit, D-Bus activation or systemd as a generator
//! (systemd.generator(7)) starts is a service, in `/usr/lib/atomos`; one
//! only another program of atomos's starts is a helper, in
//! `/usr/libexec/atomos` -- the Filesystem Hierarchy Standard 3.0 (§4.7)
//! gives `/usr/libexec` to "internal binaries that are not intended to be
//! executed directly by users or shell scripts", and the split between the
//! two is atomos's, not the standard's --; one a person starts by name is
//! an app, in `/usr/bin`; and one a person types at a command line is a
//! command, in `/usr/libexec/atomos/commands`, which `atomos <noun>`
//! reaches -- each name the ruled tree keeps for it a hard link in
//! `/usr/bin` ([`Command`], decision 0409 point 7). Every place is
//! [`Program::path`], derived from the role and the name; none is written a
//! second time.
//!
//! **An app brings its commands** (D-20261227-1526-25): it recommends them
//! ([`Program::recommends`], decision 0264's `recommends`), and an image
//! that carries the app carries them unless it leaves one out; an image
//! will name a command alone by its word in `components` ([`COMPONENTS`]),
//! a key of the image file still to come with the first command (roadmap
//! M3.401); what it carries of them is the closure of those roots
//! ([`commands_of`]).
//!
//! **What an image carries is the closure of its roots** (decision 0264,
//! proposed), by need edges alone: a module instance names the program it
//! runs (CONTRIBUTING §5's architecture rule 2), the base of every image
//! takes what every machine runs ([`every_image`]), and the atomos Desktop
//! takes its session's own programs and the applications its block chooses
//! ([`desktop_of`]; every one, [`desktop`]), each with the programs it needs
//! that the base does not carry already. A program no root reaches yet says
//! so ([`Program::reach`]):
//! built, not yet carried, its absence stated rather than implied; one of
//! them a machine's test runs says that too ([`Reach::TestedOnMachines`]),
//! and the effect stage builds it as it would ship
//! ([`Program::built_for_machines`]). A program a release ships beside the
//! command line that only a test image's preview lays says that
//! ([`Program::preview`], decision 0338): no ordinary image's root reaches
//! it until the roadmap row that ends the preview. A component of the
//! atomos Management Plane says so too ([`Program::plane`]): the plane's
//! machine carries it alone, and the build refuses to lay it anywhere
//! else (Q-511, roadmap M9.61). A tool of the build host's has no role
//! and no image carries it; one a machine's test runs declares
//! `tested_on_machines` beside `host = "tool"`, and the table holds it
//! apart from the programs ([`Tool`], [`TESTED_TOOLS`]), built by the
//! effect stage as they are.
//!
//! **A unit's name is systemd's escape** ([`unit_name::escaped`]): a string
//! or a path written into a part of a unit's name as `systemd-escape`
//! writes it, once, so that every program that names a unit after one
//! names the unit systemd has.
//!
//! **Every program is built by one command** ([`BUILT_BY`], decision
//! 0318), and the words it takes are declared once ([`built_by::FLAGS`])
//! and read by the one reader of command lines: in the CI's driver, which
//! runs it, and in the README's test, which holds every such command to it
//! ([`built_by::read`]). What it lays beside
//! the programs is named once too ([`DESKTOP`], [`MANUAL`]): for the driver
//! that lays it and for `atomos`, which reads it.
//!
//! The crate depends on nothing but two leaves: the namespace, on nothing,
//! which an app's identifier in the table is built from (decision 0319),
//! and the one reader of command lines, on thiserror alone, by which the
//! build's words are read -- so that every program may link it -- the
//! atomos Desktop's GPL crates too (CONTRIBUTING §11: an Apache crate may be
//! combined into a GPL work).

#![forbid(unsafe_code)]

mod acts;
// Generated by `tests/table.rs`, in the shape it writes.
#[rustfmt::skip]
mod table;

use atomos_namespace::ReverseDomainName;

pub use acts::{Act, Change};
pub use table::*;

pub mod built_by;
pub mod settings;
pub mod unit_name;

/// How far a program reaches yet: into an image, into a machine's test
/// alone, or into neither -- three states, as its crate's manifest declares
/// them by two facts, `carried` and `tested_on_machines`, of which a program
/// an image carries declares only the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reach {
    /// An image carries it.
    Carried,
    /// No image carries it yet, and a machine's test runs it: the effect
    /// stage builds it as it would ship ([`Program::built_for_machines`]).
    TestedOnMachines,
    /// Built and tested in the workspace alone, which no root reaches until
    /// its row lays it.
    BuiltOnly,
}

/// Who starts a program, which decides where it lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// Started by a unit, by D-Bus activation or by systemd as a generator:
    /// `/usr/lib/atomos`, with the command line that lays it
    /// (decision 0069).
    Service,
    /// Started only by another program of atomos's, never by a person or a
    /// unit: `/usr/libexec/atomos` (the Filesystem Hierarchy Standard 3.0,
    /// §4.7).
    Helper,
    /// Started by a person, by its name: `/usr/bin`.
    App,
    /// Typed by a person at a command line, never a window: reached as
    /// `atomos <noun>` by the root's exec of its one path beneath
    /// `/usr/libexec/atomos/commands` (CLI-174, R1: every command of
    /// atomos's own is `atomos ...`), and typed by its own names only where
    /// R1 (a) or (c) keeps them, each a hard link in `/usr/bin`
    /// ([`Command::names`]). An app recommends it, or an image will name
    /// it alone, by its word in `components` (decision 0409 point 7).
    Command,
}

impl Role {
    /// Every role, in the order they are declared.
    pub const ALL: [Self; 4] = [Self::Service, Self::Helper, Self::App, Self::Command];

    /// The directory a program of this role lives in.
    #[must_use]
    pub const fn directory(self) -> &'static str {
        match self {
            Self::Service => "/usr/lib/atomos",
            Self::Helper => "/usr/libexec/atomos",
            Self::App => BINARIES,
            Self::Command => "/usr/libexec/atomos/commands",
        }
    }

    /// Where a program of this role named `name` lives.
    #[must_use]
    pub fn path(self, name: &str) -> String {
        format!("{}/{name}", self.directory())
    }

    /// The role as a manifest declares it: `service`, `helper`, `app`,
    /// `command`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Helper => "helper",
            Self::App => "app",
            Self::Command => "command",
        }
    }
}

/// Where a person's programs are typed from: the directory of a person's
/// commands on `PATH` (the Filesystem Hierarchy Standard 3.0, §4.4) -- an
/// app's, and each name a command answers to ([`Command::names`]).
pub const BINARIES: &str = "/usr/bin";

/// Where the atomos Shell finds the completions programs bring, one file a
/// name, `<name>.fish`: the vendor directory of `/usr/share` its
/// `config.fish` searches, `$XDG_DATA_DIRS`' `fish/vendor_completions.d`,
/// naming no directory of its own (programs install where fish's upstream
/// ones do). On an image the one shell is the atomos Shell
/// (D-20261223-0301), and a name a person types lays its completion there
/// alone (CLI-129).
pub const COMPLETIONS: &str = "/usr/share/fish/vendor_completions.d";

/// The area a command of `atomos` is shown in (CLI-178, R6 of the ruled
/// tree, D-20261229-2331): `atomos --help` lists in full the areas usable
/// where it runs, and every other in one line of its words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Area {
    /// What an administrator does with a project.
    Project,
    /// The project's machines and what they hold.
    Fleet,
    /// What a machine says of itself.
    State,
    /// The machine a person sits at.
    ThisMachine,
    /// A person's files and what is made of them.
    Files,
    /// A person's everyday tools.
    Everyday,
    /// Development environments (decision 0298).
    Development,
    /// `atomos` itself.
    ThisTool,
}

impl Area {
    /// Every area, in the order `--help` lists them (CLI-178's table).
    pub const ALL: [Self; 8] = [
        Self::Project,
        Self::Fleet,
        Self::State,
        Self::ThisMachine,
        Self::Files,
        Self::Everyday,
        Self::Development,
        Self::ThisTool,
    ];

    /// The area as a manifest declares it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Fleet => "fleet",
            Self::State => "state",
            Self::ThisMachine => "this-machine",
            Self::Files => "files",
            Self::Everyday => "everyday",
            Self::Development => "development",
            Self::ThisTool => "this-tool",
        }
    }

    /// Its title, as `--help` heads it (CLI-178's table).
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Project => "Project",
            Self::Fleet => "Fleet",
            Self::State => "State",
            Self::ThisMachine => "This machine",
            Self::Files => "Files",
            Self::Everyday => "Everyday",
            Self::Development => "Development",
            Self::ThisTool => "This tool",
        }
    }
}

/// What a program of the role [`Role::Command`] is to the command line: the
/// row of the index of carried commands that `atomos --help`, its
/// completion and the root's exec read (04-commanddispatch), and the names
/// a person types it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Command {
    /// The noun `atomos <noun>` reaches it by, with the area it is shown
    /// in; none for a command typed by its names alone.
    pub noun: Option<(&'static str, Area)>,
    /// What it does, one phrase: the help of its row in `--help` and of its
    /// component ([`Component::help`]).
    pub summary: &'static str,
    /// The names a person types it by, each a hard link in [`BINARIES`] to
    /// its one file, only where R1 (a) or (c) of the ruled tree keeps one
    /// (CLI-174): a name a standard or the platform's reference tool
    /// defines, or one a foreign program calls -- a multi-call program's
    /// every name, dispatched on the name it was started by.
    pub names: &'static [&'static str],
}

impl Command {
    /// Where each of its names is: a hard link in [`BINARIES`].
    #[must_use]
    pub fn named(&self) -> Vec<String> {
        self.names
            .iter()
            .map(|name| format!("{BINARIES}/{name}"))
            .collect()
    }

    /// Where the completion of each of its names is ([`COMPLETIONS`]). A
    /// command reached as `atomos <noun>` alone lays none: the root
    /// completes the noun and asks the noun's program for every word after
    /// it (CLI-129, 04-machinecli).
    #[must_use]
    pub fn completions(&self) -> Vec<String> {
        self.names
            .iter()
            .map(|name| format!("{COMPLETIONS}/{name}.fish"))
            .collect()
    }
}

/// A component an image file will name in `components`, as the table's
/// generator writes it ([`COMPONENTS`]): a command an image may carry
/// alone, without the app that recommends it (decision 0409 point 7; the
/// word of the project's layout, decision 0282). Its word and its help are
/// the one list's, for the configuration's schema, its reader and its
/// refusals to read once the image file has the key (roadmap M3.401).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Component {
    /// The word an image file names it by: its program's one word
    /// ([`Program::word`]) in `snake_case`.
    pub word: &'static str,
    /// What it is: its command's summary.
    pub help: &'static str,
    /// The program.
    pub program: &'static Program,
}

/// The set of applications an app of the atomos Desktop is one of, as its
/// manifest declares it (`set`): what a desktop that chooses no
/// applications takes whole, and what `without` leaves some of out, so
/// that an app atomos adds later comes where its set says (roadmap
/// M22.298). Every app but the session's own declares one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Set {
    /// The atomos Desktop Utilities: every app a person uses beside the
    /// session -- Files, the Text Editor, the Calculator and the others.
    Utilities,
}

impl Set {
    /// Every set, in the order they are declared.
    pub const ALL: [Self; 1] = [Self::Utilities];

    /// The set as a manifest declares it: `utilities`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Utilities => "utilities",
        }
    }
}

/// Where a program runs, as its manifest declares it (`session`) and its
/// settings need it said (decision 0410 point 1, [`settings`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Session {
    /// In a person's session, as the person: an app, or a part of the
    /// session.
    Persons,
    /// Outside every person's session: a system service, or a helper of
    /// one.
    Outside,
}

impl Session {
    /// Every session, in the order they are declared.
    pub const ALL: [Self; 2] = [Self::Persons, Self::Outside];

    /// The session as a manifest declares it: `persons`, `outside`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Persons => "persons",
            Self::Outside => "outside",
        }
    }
}

/// A kind of data a program carries beside its binary, each laid where the
/// freedesktop.org specifications have a session read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Datum {
    /// Its desktop entry, `data/<identifier>.desktop.in` merged with every
    /// language it ships (the Desktop Entry Specification), at
    /// [`Program::entry`].
    Entry,
    /// Its icons, `data/icons/hicolor` as it is, in the `hicolor` theme,
    /// each named by its identifier (the Icon Theme Specification).
    Icons,
    /// Its settings schema, `data/<identifier>.gschema.xml`.
    Schema,
    /// Its message catalogues, of every language `po/LINGUAS` names, in the
    /// domain of its name (decision 0105), at [`Program::catalogue`].
    Catalogue,
    /// Its D-Bus activation file, `data/<identifier>.service`, at
    /// [`Program::activation`] (the D-Bus Specification, "Message Bus
    /// Starting Services").
    Activation,
}

impl Datum {
    /// Every kind, in the order a manifest's `data` lists them.
    pub const ALL: [Self; 5] = [
        Self::Entry,
        Self::Icons,
        Self::Schema,
        Self::Catalogue,
        Self::Activation,
    ];

    /// The kind as a manifest's `data` names it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Entry => "entry",
            Self::Icons => "icons",
            Self::Schema => "schema",
            Self::Catalogue => "catalogue",
            Self::Activation => "activation",
        }
    }
}

/// A program of atomos's own: one binary target of the workspace, as its
/// crate's manifest declares it.
#[expect(
    clippy::struct_excessive_bools,
    reason = "a program's declared facts, each said in its manifest or not: the desktop's, the Management Plane's, undumpable, opening beneath its root"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Program {
    /// Its name, as it is installed: the binary target's.
    pub name: &'static str,
    /// The package that builds it, under `crates/`.
    pub package: &'static str,
    /// Who starts it.
    pub role: Role,
    /// Where it lives: [`Role::path`] of its name.
    pub path: &'static str,
    /// Its application identifier, where it has one (the Desktop Entry
    /// Specification's "D-Bus service name"): its desktop entry's, its
    /// icons', its settings schema's and its name on the session bus, made
    /// by `atomos_namespace::name!`. An identifier written as text is none:
    ///
    /// ```compile_fail,E0308
    /// const CLOCKS: atomos_programs::Program = atomos_programs::Program {
    ///     identifier: Some("de.ts13.atomos.Clocks"),
    ///     ..atomos_programs::CLOCKS
    /// };
    /// ```
    pub identifier: Option<ReverseDomainName>,
    /// The kinds of data it carries beside its binary, in [`Datum::ALL`]'s
    /// order.
    pub data: &'static [Datum],
    /// Whether every atomos Desktop takes it, whatever applications are
    /// chosen ([`applications`]): a service of the person's session (the
    /// compositor), the Settings app a person sets the machine up by, or
    /// one of the machine's that the session's apps ask (the scan service).
    pub desktop: bool,
    /// The set of applications it is one of, where it is an app that is no
    /// part of the session ([`Set`]); none for every other program.
    pub set: Option<Set>,
    /// The programs it needs where it is carried: the helpers it starts and
    /// the services it asks -- its need edges.
    pub needs: &'static [&'static Program],
    /// The commands of its functions, where it is an app: each comes with
    /// it where an image carries it, unless the image leaves it out --
    /// decision 0264's `recommends`, followed one level from what a person
    /// chooses (decision 0409 point 7; [`commands_of`]).
    pub recommends: &'static [&'static Program],
    /// What it is to the command line, where its role is
    /// [`Role::Command`]; none for every other program.
    pub command: Option<Command>,
    /// The Debian packages it needs beyond the atomos Desktop's toolkit,
    /// which every desktop installs: the libraries it links and the data of
    /// theirs it reads (libgweather's catalogues, the Clocks'), each named by
    /// its package, which an app's about dialog reads to credit them -- its typed
    /// needs on packages (decision 0264's `typed-need`), installed where it
    /// is carried; another part of the image may need one too (GStreamer,
    /// which every desktop's sound plays through).
    pub packages: &'static [&'static str],
    /// The media types it opens, as its desktop entry's `MimeType` names
    /// them, read from the entry by the table's derivation: where it is
    /// not carried, `validate` says which of them no application of the
    /// image opens.
    pub opens: &'static [&'static str],
    /// How far it reaches yet: whether an image carries it, and where none
    /// does, whether a machine's test runs it.
    pub reach: Reach,
    /// The roadmap row until which only a test image's preview carries it
    /// (decision 0338's parameter of the test world), its set `preview`: a
    /// release ships it beside the command line ([`beside`]), and no
    /// ordinary image's root reaches it -- a program an ordinary image
    /// carries `waits` for it, never `needs` it (C-SHIPPING-1). `None` for
    /// every other program.
    pub preview: Option<&'static str>,
    /// Whether it is a component of the atomos Management Plane, which
    /// the plane's machine carries alone (Q-511): never a consumer's, nor a
    /// machine's of an image project, which has no plane -- the build lays
    /// it nowhere else (roadmap M9.61, `plane:consumers-lean`).
    pub plane: bool,
    /// The cargo profile the release builds it with: `release`, or one its
    /// panic strategy needs (a profile's, never a package's).
    pub profile: &'static str,
    /// Whether its process is undumpable from its `execve(2)` on, before
    /// its first instruction: no other process of the user it runs as may
    /// trace it, read or write its memory, or open its descriptors anew
    /// through its `/proc/<pid>/fd` -- not even in the moment before it
    /// could make itself so (`PR_SET_DUMPABLE`). It is laid executable and
    /// not readable by those who run it ([`Program::mode`]): the kernel
    /// starts a program its user may not read undumpable (`would_dump` in
    /// `fs/exec.c`; `prctl(2)`, `PR_SET_DUMPABLE`). The compositor, which is
    /// handed the lock's record at its start (`atomos_compositor::lock_record`).
    pub undumpable: bool,
    /// Whether it opens files beneath a directory with `openat2(2)`
    /// (`RESOLVE_BENEATH`, through no link: decisions 0114 and 0205) -- in
    /// its own crate or in one it links. Declared as `opens_beneath`, and
    /// held to what its crates' code calls by atomos-conformance's
    /// C-HARDENING-4: the unit builders read it, as systemd's
    /// `RestrictSUIDSGID=` answers that call `ENOSYS` whole (its seccomp
    /// rule cannot read the flags `openat2` holds in a struct,
    /// systemd.exec(5)).
    pub opens_beneath: bool,
    /// Where it runs, where its manifest says so (`session`): a program
    /// that declares settings says it ([`settings::refusals`]); none where
    /// it is not said.
    pub session: Option<Session>,
    /// The owner's acts it does by itself ([`Act`]), in [`Act::ALL`]'s
    /// order: what its code changes of the machine's persistent state where
    /// no person asked, each granted as that act.
    pub acts: &'static [Act],
    /// The other kinds of change of persistent state its code holds beside
    /// creation ([`Change`]), in [`Change::ALL`]'s order.
    pub changes: &'static [Change],
}

/// The one command that builds every program as a release builds it
/// (decision 0318): the command line, every program beside it, the tools a
/// release is made with and the atomos Desktop's, in one set, each with its
/// profile, the revision stated and the source paths written as neutral
/// ones, and the Desktop's tree gathered beside them in
/// `target/release/desktop` and the atomos Manual built in
/// `target/release/manual`. The effect stage, the release step and the
/// README build with it, and every hint that tells a working copy how to
/// build a program names it, by this constant: a program built alone would
/// be resolved with other features than the release's (CONTRIBUTING §5,
/// "One build for every image"). The CI's driver holds that it is its own
/// task's command line.
pub const BUILT_BY: &str = "cargo xtask build programs";

/// The directory of the target's `release` the one build of the programs
/// ([`BUILT_BY`]) gathers the atomos Desktop's tree into, and the one
/// `atomos` reads it from beside its programs: in the Debian package, the
/// directory itself. Named once, for the driver that lays it and the
/// program that reads it.
pub const DESKTOP: &str = "desktop";

/// And the one it builds the atomos Manual's HTML into, which `atomos` lays
/// into a desktop image: in the Debian package, a link to the directory it
/// is installed in.
pub const MANUAL: &str = "manual";

/// A tool of the build host's that a machine's test runs: the binary target
/// of a crate that declares `host = "tool"` and `tested_on_machines = true`.
/// No image carries it and no role starts it, so it has no place in an
/// image: the test that runs it puts it on its machine for the run, and the
/// effect stage builds it as it builds every program a machine's test runs,
/// with the release's flags. A tool no machine's test runs is the host's
/// alone and in no table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tool {
    /// Its name: the binary target's.
    pub name: &'static str,
    /// The package that builds it, under `crates/`.
    pub package: &'static str,
    /// The cargo profile the effect stage builds it with: `release`.
    pub profile: &'static str,
}

/// An application of the atomos Desktop a configuration names, as the
/// table's generator writes it ([`APPLICATIONS`]): an app an image carries
/// whose manifest puts it in the atomos Desktop Utilities ([`Set::Utilities`]).
/// Its word and its help are the one list's, which the configuration's
/// schema, its reader and its refusals all read (the coordinator,
/// 2026-12-27, ruling on Application's closed list).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Application {
    /// The word a configuration names it by: its program's one word
    /// ([`Program::word`]) in `snake_case`, as every value of the file is
    /// written -- `text_editor` for `atomos-text-editor`.
    pub word: &'static str,
    /// What it is, as its desktop entry says: its `Name` and its `Comment`.
    pub help: &'static str,
    /// The program.
    pub program: &'static Program,
}

/// Where the icons of the `hicolor` theme are (the Icon Theme
/// Specification's fallback theme).
pub const ICONS: &str = "/usr/share/icons/hicolor";

/// The libraries with a message domain of their own, whose catalogues every
/// image with the atomos Desktop carries beside its programs' (roadmap
/// M22.628), as GNOME's own libraries keep theirs: each a crate of the
/// workspace, its `po/` shipped as a program's is, in the domain of the
/// crate's name, at [`catalogue_place`]. One line each, so that a library
/// joins in a line of its own.
pub const CATALOGUE_LIBRARIES: &[&str] = &[
    // The desktop's one writer of quantities (CONTRIBUTING §5d rule 55).
    "atomos-quantity-notation",
];

/// The place of `domain`'s message catalogue of `language`, where the C
/// library looks it up (decision 0105).
#[must_use]
pub fn catalogue_place(domain: &str, language: &str) -> String {
    format!("/usr/share/locale/{language}/LC_MESSAGES/{domain}.mo")
}

/// Where the build lays what each program may do, its listing beside its
/// unit (decision 0411 item 5), which a refusal of the program names
/// (rule 12): named once, for the unit writer that lays it and the access
/// record that names it, neither of which links the other.
pub const RIGHTS_LISTINGS: &str = "/usr/share/doc/atomos/rights";

/// The listing of what the program `name` may do, by its unit's name
/// without `.service`: `<RIGHTS_LISTINGS>/<name>.md`.
#[must_use]
pub fn rights_listing(name: &str) -> String {
    format!("{RIGHTS_LISTINGS}/{name}.md")
}

/// The shell's parts, the roles [`SHELL`] plays, by their words: one
/// process each, started by a system unit of its own with the person's
/// session -- `<program>-<word>.service`, [`SHELL_UNITS`] -- and granted its role by that
/// unit (the compositor's `shell::grant`, D-20261222-2030): the top bar;
/// the overview's search, workspaces, window captions and dock; the
/// window switcher's popup, a process of its own so that Alt+Tab is shown
/// while the overview's process is down; and the close dialog over a
/// window whose client does not answer, a process of its own so that it is
/// shown whatever another part does. The image's units and the
/// compositor's grant are each written from this list; each word is a role
/// of the private protocol's (`atomos_wayland_protocols::role::ShellRole`).
pub const SHELL_PARTS: [&str; 4] = ["panel", "overview", "switcher", "close-dialog"];

/// The `case` pattern of the units of [`SHELL`]'s parts ([`SHELL_PARTS`]),
/// `<program>-*.service`, made from the program's name as the program is
/// compiled: a list that names the parts' units by it follows the program's
/// name wherever the name goes (the program is to be renamed by a change of
/// its own after the repository's move, roadmap M22.262 and M3.380), as the
/// units themselves do.
pub const SHELL_UNITS: &str = {
    const JOINED: [u8; SHELL.name.len() + UNITS.len()] = joined(SHELL.name, UNITS);
    match core::str::from_utf8(&JOINED) {
        Ok(pattern) => pattern,
        Err(_) => panic!("two texts joined are a text"),
    }
};

/// What the pattern of a program's parts' units ends in, after the
/// program's name ([`SHELL_UNITS`]).
const UNITS: &str = "-*.service";

/// `first` and then `second`, as the program is compiled.
///
/// # Panics
///
/// Where `LENGTH` is not their lengths together: a programming error,
/// which in a constant is the compiler's error.
const fn joined<const LENGTH: usize>(first: &str, second: &str) -> [u8; LENGTH] {
    assert!(
        first.len() + second.len() == LENGTH,
        "the array holds the two texts exactly"
    );
    let mut bytes = [0; LENGTH];
    let mut index = 0;
    while index < first.len() {
        bytes[index] = first.as_bytes()[index];
        index += 1;
    }
    while index < LENGTH {
        bytes[index] = second.as_bytes()[index - first.len()];
        index += 1;
    }
    bytes
}

/// The base directory of the XDG Base Directory Specification a place of a
/// person's home is below ([`HomePlace`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeBase {
    /// The person's settings: `$XDG_CONFIG_HOME`, `~/.config`.
    Config,
    /// The person's caches: `$XDG_CACHE_HOME`, `~/.cache`.
    Cache,
    /// What a program keeps of its own between its runs, and nothing the
    /// person would back up or carry to another machine as settings:
    /// `$XDG_STATE_HOME`, `~/.local/state`.
    State,
}

impl HomeBase {
    /// Its directory in a home, the specification's default.
    #[must_use]
    pub const fn directory(self) -> &'static str {
        match self {
            Self::Config => ".config",
            Self::Cache => ".cache",
            Self::State => ".local/state",
        }
    }

    /// The variable a program finds it by.
    #[must_use]
    pub const fn variable(self) -> &'static str {
        match self {
            Self::Config => "XDG_CONFIG_HOME",
            Self::Cache => "XDG_CACHE_HOME",
            Self::State => "XDG_STATE_HOME",
        }
    }

    /// Its word: the directory a program that sees a person's places below
    /// a directory of its own finds it as.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Cache => "cache",
            Self::State => "state",
        }
    }
}

/// A place of a person's home a program of the person's session reads or
/// writes: a directory, `<home>/<base's directory>/<name>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HomePlace {
    /// The base it is below.
    pub base: HomeBase,
    /// Its name below the base.
    pub name: &'static str,
    /// Whether the program writes there, not only reads.
    pub writes: bool,
}

impl HomePlace {
    /// Where it is in `home`.
    #[must_use]
    pub fn path(self, home: &str) -> String {
        format!("{home}/{}/{}", self.base.directory(), self.name)
    }

    /// The directories of `home` made for it, each in the one before: every
    /// directory of its base's path below the home, then the place itself
    /// -- `~/.local`, `~/.local/state` and the place, for one below the
    /// state's base -- so that none is made by another than the person.
    #[must_use]
    pub fn made(self, home: &str) -> Vec<String> {
        let mut made: Vec<String> = Vec::new();
        for directory in self.base.directory().split('/') {
            let above = made.last().map_or(home, String::as_str);
            made.push(format!("{above}/{directory}"));
        }
        made.push(self.path(home));
        made
    }

    /// Where a program that sees it below `at`, a directory of its own,
    /// finds it: `<at>/<base's word>/<name>`.
    #[must_use]
    pub fn seen_below(self, at: &str) -> String {
        format!("{at}/{}/{}", self.base.word(), self.name)
    }
}

/// The places of the person's home [`SHELL_PARTS`] see: dconf's database of
/// the person's settings, read, which the bar follows as the person changes
/// it -- and no other: the fonts the parts draw with are the image's, and no
/// cache of the home, which every process of the person's may fill, is read
/// by a part (the coordinator's ruling of 2026-12-24 on review finding 4):
/// the image's own font cache is, built last over the finished image
/// (CONTRIBUTING §15.18). The units' binds and the rule that
/// makes each place, the person's and `0700`, before the session starts are
/// each written from this list (the coordinator's ruling (b) of
/// 2026-12-23), so that no place is bound that is not made.
pub const SHELL_HOME_PLACES: [HomePlace; 1] = [HomePlace {
    base: HomeBase::Config,
    name: "dconf",
    writes: false,
}];

/// The runtime directory, under `/run`, in which the overview -- the part of
/// [`SHELL_PARTS`] whose first picture is drawn unseen at its start -- of
/// `person`'s session keeps the shaders Mesa compiled for that picture, so
/// that a later start takes them rather than compile them again: a start
/// without them spends 1.47 times the processor time (measurement 0588).
/// Its unit keeps it past each run and withholds it from every other process
/// of the person's -- no cache of the home, which every one of them may
/// fill, as [`SHELL_HOME_PLACES`] says --, bounded in size; in memory, as
/// `/run` is, and so made again at each boot. A directory of each person's
/// own, named by the person, which systemd makes and gives to the person the
/// unit runs as and to no other: what one person's overview compiled is
/// never another person's, in the same boot as well. The hardware harness's
/// claim `overview-shaders` reads it ([`overview_shaders_private`]).
#[must_use]
pub fn overview_shaders(person: &str) -> String {
    format!("atomos-overview-shaders-{person}")
}

/// Where [`overview_shaders`] lies as the overview's unit sees it, and
/// Mesa is told: `/run/<name>`, the link systemd lays to its private place.
#[must_use]
pub fn overview_shaders_kept(person: &str) -> String {
    format!("/run/{}", overview_shaders(person))
}

/// Where [`overview_shaders`] lies itself: below `/run/private`, root's
/// alone and `0700`, which systemd keeps a preserved runtime directory of a
/// user of the moment in -- the place root reads, the person's processes
/// never passing into it.
#[must_use]
pub fn overview_shaders_private(person: &str) -> String {
    format!("/run/private/{}", overview_shaders(person))
}

/// The places of the person's home [`COMPOSITOR`] sees: the directory it
/// keeps the places of the person's windows in, written (decision 0361) --
/// below the state's base, what a program keeps of its own between its
/// runs. Its unit's bind and the rule that makes it, the person's and
/// `0700`, before the session starts are written from this list, as the
/// shell's parts' are from theirs ([`SESSION_HOME_PLACES`]).
pub const COMPOSITOR_HOME_PLACES: [HomePlace; 1] = [HomePlace {
    base: HomeBase::State,
    name: "atomos-compositor",
    writes: true,
}];

/// Every list of the places of a person's home a program of the person's
/// session sees, one a program: the places the storage module makes, the
/// person's and `0700`, before the session starts.
pub const SESSION_HOME_PLACES: [&[HomePlace]; 2] = [&SHELL_HOME_PLACES, &COMPOSITOR_HOME_PLACES];

/// The places of the person's home the sound stack's session manager,
/// WirePlumber, sees: its state -- the devices and volumes the person
/// chose -- written, and no other (decision 0220). Its unit's binds and the
/// rule that makes the place, the person's and `0700`, before the person's
/// first login are each written from this list, as [`SHELL_HOME_PLACES`]'.
pub const SOUND_HOME_PLACES: [HomePlace; 1] = [HomePlace {
    base: HomeBase::State,
    name: "wireplumber",
    writes: true,
}];

impl Program {
    /// Whether the effect stage builds it for a machine's test, the way it
    /// ships: every program an image carries, and one not carried yet that
    /// declares itself tested on machines.
    #[must_use]
    pub const fn built_for_machines(&self) -> bool {
        !matches!(self.reach, Reach::BuiltOnly)
    }

    /// Whether an image carries it ([`Reach::Carried`]).
    #[must_use]
    pub const fn carried(&self) -> bool {
        matches!(self.reach, Reach::Carried)
    }

    /// The permission bits its file is laid with, owned by root: `0711`,
    /// executable alone by those who run it, where it is
    /// [`undumpable`](Program::undumpable); `0755` otherwise.
    #[must_use]
    pub const fn mode(&self) -> u32 {
        if self.undumpable { 0o711 } else { 0o755 }
    }

    /// The program's one word: its name without `atomos-`, `text-editor`
    /// for `atomos-text-editor`, which a configuration writes as its values
    /// are written, in `snake_case` (`text_editor`).
    #[must_use]
    pub fn word(&self) -> &'static str {
        self.name.strip_prefix("atomos-").unwrap_or(self.name)
    }

    /// Whether it carries data of `kind`.
    #[must_use]
    pub fn carries(&self, kind: Datum) -> bool {
        self.data.contains(&kind)
    }

    /// Its desktop entry's place, where it carries one.
    #[must_use]
    pub fn entry(&self) -> Option<String> {
        self.carries(Datum::Entry)
            .then_some(self.identifier)
            .flatten()
            .map(|identifier| format!("/usr/share/applications/{identifier}.desktop"))
    }

    /// Its D-Bus activation file's place on the session bus, where it
    /// carries one.
    #[must_use]
    pub fn activation(&self) -> Option<String> {
        self.carries(Datum::Activation)
            .then_some(self.identifier)
            .flatten()
            .map(|identifier| format!("/usr/share/dbus-1/services/{identifier}.service"))
    }

    /// Its settings schema's file name, where it carries one, in the
    /// directory of the desktop's schemas.
    #[must_use]
    pub fn schema(&self) -> Option<String> {
        self.carries(Datum::Schema)
            .then_some(self.identifier)
            .flatten()
            .map(|identifier| format!("{identifier}.gschema.xml"))
    }

    /// Its message catalogue of `language`'s place, where it carries them.
    #[must_use]
    pub fn catalogue(&self, language: &str) -> Option<String> {
        self.carries(Datum::Catalogue)
            .then(|| catalogue_place(self.name, language))
    }

    /// Whether `file`, a file name, is one of its icons: named by its
    /// identifier, then a `.` or a `-` (`<identifier>.svg`,
    /// `<identifier>-symbolic.svg`).
    #[must_use]
    pub fn names_icon(&self, file: &str) -> bool {
        self.carries(Datum::Icons)
            && self.identifier.is_some_and(|identifier| {
                file.strip_prefix(identifier.word())
                    .is_some_and(|rest| rest.starts_with(['.', '-']))
            })
    }
}

/// The name of the table's constant of the program or tool named `name`:
/// its name without `atomos-`, in capitals, `-` as `_` --
/// `atomos-picture-loader`'s is `PICTURE_LOADER`. The table's
/// derivation names each constant by it, and the CI's driver knows a
/// constant of the table by it.
#[must_use]
pub fn constant(name: &str) -> String {
    name.strip_prefix("atomos-")
        .unwrap_or(name)
        .to_uppercase()
        .replace('-', "_")
}

/// The program named `name`, where atomos has one.
#[must_use]
pub fn program(name: &str) -> Option<&'static Program> {
    PROGRAMS.iter().find(|program| program.name == name)
}

/// What an image carries of the commands, in the table's order: the
/// closure of its roots -- each command `named` alone, and each command one
/// of `apps` recommends that `without` does not leave out, its direct
/// recommendation followed one level and never further (decision 0264's
/// policy for what a person chooses, Q-646's Q1 (a)) -- along the need
/// edges, through commands and helpers: each command and every helper it
/// starts, which the image lays with it, and each service it asks, which
/// is not laid by it -- a service is the machine's or the session's, laid
/// and run by its own root with what it needs, so a walk stops at one
/// ([`Role::Service`]). The image carries a command only where each such
/// service is carried by another root, which the configuration's check
/// holds. `named` and `without` are the image file's `components` and its
/// own `without`, which come with the first command (roadmap M3.401);
/// until then every caller hands none.
///
/// Walked as [`closure`] is, by the one walk of the need edges, until
/// decision 0264's graph draws atomos's own programs as packages (roadmap
/// M15.64), which replaces both.
#[must_use]
pub fn commands_of(
    named: impl IntoIterator<Item = &'static Program>,
    apps: impl IntoIterator<Item = &'static Program>,
    without: &[&Program],
) -> Vec<&'static Program> {
    let recommended = apps
        .into_iter()
        .flat_map(|app| app.recommends.iter().copied())
        .filter(|command| !without.contains(command));
    let mut reached = walked(named.into_iter().chain(recommended), |program| {
        program.role != Role::Service
    });
    // In the table's order, which is its names'.
    reached.sort_unstable_by_key(|program| program.name);
    reached
}

/// The programs reached from `roots` along the need edges, once each, in
/// the order reached: the edges of a program `through` holds followed, a
/// program it does not hold reached and left there.
fn walked<'a>(
    roots: impl IntoIterator<Item = &'a Program>,
    through: impl Fn(&Program) -> bool,
) -> Vec<&'a Program> {
    let mut reached: Vec<&'a Program> = Vec::new();
    let mut open: Vec<&'a Program> = roots.into_iter().collect();
    while let Some(next) = open.pop() {
        if !reached.iter().any(|known| known.name == next.name) {
            reached.push(next);
            if through(next) {
                open.extend(next.needs.iter().copied());
            }
        }
    }
    reached
}

/// The tool of the build host's named `name` that a machine's test runs,
/// where atomos has one.
#[must_use]
pub fn tested_tool(name: &str) -> Option<&'static Tool> {
    TESTED_TOOLS.iter().find(|tool| tool.name == name)
}

/// The closure of `roots` along the programs' need edges, in the table's
/// order: each root, and everything it needs, once.
#[must_use]
pub fn closure<'a>(roots: impl IntoIterator<Item = &'a Program>) -> Vec<&'static Program> {
    let reached = walked(roots, |_| true);
    PROGRAMS
        .iter()
        .filter(|program| reached.iter().any(|known| known.name == program.name))
        .collect()
}

/// The applications a desktop's configuration chooses among, in the
/// table's order: every app an image carries whose manifest puts it in
/// the atomos Desktop Utilities ([`Set::Utilities`]), which a desktop takes
/// whole unless its configuration names fewer. An app added to the table
/// in that set reaches every desktop that did not name its own list (the
/// owner, 2026-12-22). Read from [`APPLICATIONS`], the one list.
#[must_use]
pub fn applications() -> Vec<&'static Program> {
    APPLICATIONS
        .iter()
        .map(|application| application.program)
        .collect()
}

/// What the atomos Desktop root takes with `chosen` applications: its
/// session's own programs and each application chosen, with everything
/// each needs -- the closure of those roots along the need edges, in the
/// table's order. A program no root reaches is not taken: an application
/// not chosen leaves nothing behind.
///
/// But what every image carries ([`every_image`]): a need of the
/// desktop's that the base of every image meets already -- the power
/// service the Settings and the settings daemon ask (roadmap M12.104) --
/// is the base's, shipped beside the command line ([`beside`]), never a
/// second time with the desktop.
#[must_use]
pub fn desktop_of<'a>(chosen: impl IntoIterator<Item = &'a Program>) -> Vec<&'static Program> {
    let base = every_image();
    closure(
        PROGRAMS
            .iter()
            .filter(|program| program.carried() && program.desktop)
            .chain(chosen),
    )
    .into_iter()
    .filter(|program| !base.contains(program))
    .collect()
}

/// What the atomos Desktop root takes at its fullest, every application
/// chosen ([`desktop_of`] of [`applications`]): what a release builds and
/// ships as the atomos Desktop, of which each image takes its own part.
#[must_use]
pub fn desktop() -> Vec<&'static Program> {
    desktop_of(applications())
}

/// The programs a release ships beside the command line, in
/// `/usr/lib/atomos` (decision 0069): every program an image carries that
/// the Desktop root does not take ([`desktop`]) -- those the machine's
/// modules run, every image's base among them, the init, and the test
/// daemon a test lays.
#[must_use]
pub fn beside() -> Vec<&'static Program> {
    let desktop = desktop();
    PROGRAMS
        .iter()
        .filter(|program| program.carried() && !desktop.contains(program))
        .collect()
}

/// The programs of atomos's own every image carries, whatever its
/// configuration: the init, which the engine lays into every initramfs,
/// the time service, whose module runs on every machine (decision 0207),
/// atomos Setup's install program, which the setup module lays into every
/// image (roadmap M8.29), the power service, whose module runs on every
/// machine too: power managed by what the hardware has, never by a
/// machine's role (Q-631, decision 0202, roadmap M12.104), the health
/// watch, which watches every machine's hardware (roadmap M7.16), and the
/// agent, which judges every machine and answers its status (decision 0302,
/// roadmap M17.45).
#[must_use]
pub fn every_image() -> [&'static Program; 6] {
    [&INIT, &TIME, &SETUP, &POWER, &NODE_HEALTH, &NODE]
}

/// The programs of atomos's own only a test's image carries: the test
/// daemon, which a build for a test lays over the image and a release
/// never ships beside the command line. What it changes of a machine's
/// state it changes on a test's order (CONTRIBUTING §3, "a test's
/// breaker").
#[must_use]
pub fn only_in_tests() -> [&'static Program; 1] {
    [&TESTD]
}

#[cfg(test)]
mod tests {
    use super::{
        Area, CLOCKS, COMPOSITOR_HOME_PLACES, Command, Datum, HomeBase, POWER, Program,
        RIGHTS_LISTINGS, Reach, Role, SETTINGSD, SHELL, SHELL_HOME_PLACES, SHELL_PARTS,
        SHELL_UNITS, SOUND_HOME_PLACES, SYSTEM_SETTINGS, TEXT_EDITOR, UNITS, applications, beside,
        closure, commands_of, constant, desktop, desktop_of, every_image, joined, program,
        rights_listing,
    };

    /// A program of the test's own: an internal service of the session with
    /// an identifier, a catalogue, a schema and an activation file.
    const SERVICE: Program = Program {
        name: "atomos-example",
        package: "atomos-example",
        role: Role::Service,
        path: "/usr/lib/atomos/atomos-example",
        identifier: Some(atomos_namespace::name!("Test", "Example")),
        data: &[Datum::Schema, Datum::Catalogue, Datum::Activation],
        desktop: true,
        set: None,
        needs: &[],
        recommends: &[],
        command: None,
        packages: &[],
        opens: &[],
        reach: Reach::Carried,
        preview: None,
        plane: false,
        profile: "release",
        undumpable: false,
        opens_beneath: false,
        session: None,
        acts: &[],
        changes: &[],
    };

    /// A helper of the test's own, which a command and a service start.
    const HELPER: Program = Program {
        name: "atomos-example-helper",
        role: Role::Helper,
        path: "/usr/libexec/atomos/atomos-example-helper",
        identifier: None,
        data: &[],
        desktop: false,
        ..SERVICE
    };

    /// The service a command of the test's asks, which starts its own
    /// helper: the session's.
    const ASKED: Program = Program {
        name: "atomos-example-asked",
        needs: &[&HELPER_OF_THE_SERVICE],
        ..SERVICE
    };

    /// The helper only the asked service starts.
    const HELPER_OF_THE_SERVICE: Program = Program {
        name: "atomos-example-served",
        ..HELPER
    };

    /// A command of the test's own, reached as `atomos pack`, which starts
    /// a helper and asks a service.
    const PACK: Program = Program {
        name: "atomos-pack",
        role: Role::Command,
        path: "/usr/libexec/atomos/commands/atomos-pack",
        needs: &[&HELPER, &ASKED],
        command: Some(Command {
            noun: Some(("pack", Area::Files)),
            summary: "Pack files into an archive",
            names: &[],
        }),
        ..HELPER
    };

    /// A command of the test's own typed by two names of its own.
    const OPEN: Program = Program {
        name: "atomos-open",
        path: "/usr/libexec/atomos/commands/atomos-open",
        needs: &[],
        command: Some(Command {
            noun: None,
            summary: "Open a file with its application",
            names: &["xdg-open", "open"],
        }),
        ..PACK
    };

    /// An app of the test's own that recommends both commands.
    const APP: Program = Program {
        name: "atomos-files-example",
        role: Role::App,
        path: "/usr/bin/atomos-files-example",
        needs: &[],
        recommends: &[&PACK, &OPEN],
        command: None,
        ..HELPER
    };

    /// Requirement: a command is a row of the one table, laid beneath
    /// `/usr/libexec/atomos/commands` and typed by its names alone where it
    /// has some, each a hard link in `/usr/bin` with its completion for the
    /// atomos Shell; a command reached as `atomos <noun>` lays no
    /// completion of its own (CLI-174, CLI-129, decision 0409 point 7).
    /// Technique: equivalence classes -- a noun's command, a named one.
    /// Oracle: the FHS's `/usr/bin`, the vendor directory the atomos
    /// Shell's `config.fish` searches (`/usr/share/fish/vendor_completions.d`,
    /// of `$XDG_DATA_DIRS`), and the rule's text.
    #[test]
    fn a_command_lives_beneath_the_commands_and_its_names_in_the_binaries() {
        assert_eq!(
            Role::Command.path("atomos-pack"),
            "/usr/libexec/atomos/commands/atomos-pack"
        );
        let [pack, open] = [PACK, OPEN].map(|program| program.command.expect("a command"));
        assert_eq!(pack.named(), Vec::<String>::new());
        assert_eq!(pack.completions(), Vec::<String>::new());
        assert_eq!(pack.noun, Some(("pack", Area::Files)));
        assert_eq!(open.named(), ["/usr/bin/xdg-open", "/usr/bin/open"]);
        assert_eq!(
            open.completions(),
            [
                "/usr/share/fish/vendor_completions.d/xdg-open.fish",
                "/usr/share/fish/vendor_completions.d/open.fish"
            ]
        );
    }

    /// Requirement: the eight areas of the ruled tree, in the order help
    /// lists them, each with its word and its title (CLI-178). Technique:
    /// one case an area. Oracle: CLI-178's table of areas.
    #[test]
    fn each_area_says_its_word_and_its_title_in_the_order_help_lists_them() {
        assert_eq!(
            Area::ALL.map(|area| (area.word(), area.title())),
            [
                ("project", "Project"),
                ("fleet", "Fleet"),
                ("state", "State"),
                ("this-machine", "This machine"),
                ("files", "Files"),
                ("everyday", "Everyday"),
                ("development", "Development"),
                ("this-tool", "This tool"),
            ]
        );
        let mut sorted = Area::ALL;
        sorted.sort_unstable();
        assert_eq!(sorted, Area::ALL);
    }

    /// Requirement: an image carries the commands it names alone and those
    /// its apps recommend but those it leaves out, each with the helpers it
    /// starts and the services it asks -- a service's own needs are its
    /// root's, never laid by a command (decision 0264's `recommends`, one
    /// level; decision 0409 point 7). Technique: equivalence classes --
    /// nothing, named alone, recommended, recommended and left out, named
    /// twice. Oracle: the fixtures' declared edges.
    #[test]
    fn an_image_carries_the_commands_named_and_recommended_with_what_they_need() {
        let names = |programs: Vec<&Program>| -> Vec<&str> {
            programs.into_iter().map(|program| program.name).collect()
        };
        assert_eq!(names(commands_of([], [], &[])), Vec::<&str>::new());
        assert_eq!(names(commands_of([&OPEN], [], &[])), ["atomos-open"]);
        assert_eq!(
            names(commands_of([], [&APP], &[])),
            [
                "atomos-example-asked",
                "atomos-example-helper",
                "atomos-open",
                "atomos-pack"
            ]
        );
        assert_eq!(names(commands_of([], [&APP], &[&PACK])), ["atomos-open"]);
        assert_eq!(
            names(commands_of([&PACK, &PACK], [&APP], &[&OPEN, &PACK])),
            [
                "atomos-example-asked",
                "atomos-example-helper",
                "atomos-pack"
            ]
        );
        // The app itself, a root of the desktop's, is no command.
        assert!(!commands_of([], [&APP], &[]).contains(&&APP));
    }

    /// Requirement: each kind of data a program carries is laid where the
    /// freedesktop.org specifications have a session read it. Technique:
    /// equivalence classes -- each kind carried, and not carried. Oracle:
    /// the Desktop Entry, Icon Theme and D-Bus specifications' places and
    /// GNU gettext's catalogue layout.
    #[test]
    fn each_kind_of_data_has_its_specification_s_place() {
        assert_eq!(SERVICE.entry(), None);
        assert_eq!(
            SERVICE.activation().as_deref(),
            Some("/usr/share/dbus-1/services/de.ts13.atomos.Test.Example.service")
        );
        assert_eq!(
            SERVICE.schema().as_deref(),
            Some("de.ts13.atomos.Test.Example.gschema.xml")
        );
        assert_eq!(
            SERVICE.catalogue("de").as_deref(),
            Some("/usr/share/locale/de/LC_MESSAGES/atomos-example.mo")
        );
        assert!(!SERVICE.names_icon("de.ts13.atomos.Test.Example.svg"));
        assert_eq!(
            CLOCKS.entry().as_deref(),
            Some("/usr/share/applications/de.ts13.atomos.Clocks.desktop")
        );
        assert_eq!(CLOCKS.activation(), None);
        assert!(CLOCKS.names_icon("de.ts13.atomos.Clocks.svg"));
        assert!(CLOCKS.names_icon("de.ts13.atomos.Clocks-symbolic.svg"));
        assert!(!CLOCKS.names_icon("de.ts13.atomos.ClocksOther.svg"));
        assert!(!CLOCKS.names_icon("de.ts13.atomos.Clock.svg"));
    }

    /// Requirement: each place of a person's home the shell's parts see is
    /// where the XDG Base Directory Specification has it, and found by its
    /// variable. Technique: one case a base, each place of the list.
    /// Oracle: the specification's defaults and variables.
    #[test]
    fn each_place_of_the_home_is_below_its_base_directory() {
        assert_eq!(
            SHELL_HOME_PLACES.map(|place| (
                place.path("/home/ada"),
                place.base.variable(),
                place.base.word(),
                place.writes
            )),
            [(
                "/home/ada/.config/dconf".to_owned(),
                "XDG_CONFIG_HOME",
                "config",
                false
            ),]
        );
        assert_eq!(HomeBase::Config.directory(), ".config");
        assert_eq!(
            (
                HomeBase::Cache.directory(),
                HomeBase::Cache.variable(),
                HomeBase::Cache.word()
            ),
            (".cache", "XDG_CACHE_HOME", "cache")
        );
        // The compositor's own, below the state's base, written; each
        // directory of its path made, the base's two among them, and found
        // below a directory of the program's own by the base's word.
        let [state] = COMPOSITOR_HOME_PLACES;
        assert_eq!(
            (state.path("/home/ada"), state.base.variable(), state.writes),
            (
                "/home/ada/.local/state/atomos-compositor".to_owned(),
                "XDG_STATE_HOME",
                true
            )
        );
        assert_eq!(
            state.made("/home/ada"),
            [
                "/home/ada/.local",
                "/home/ada/.local/state",
                "/home/ada/.local/state/atomos-compositor"
            ]
        );
        assert_eq!(
            SHELL_HOME_PLACES[0].made("/home/ada"),
            ["/home/ada/.config", "/home/ada/.config/dconf"]
        );
        assert_eq!(
            state.seen_below("/run/atomos-desktop"),
            "/run/atomos-desktop/state/atomos-compositor"
        );
        assert_eq!(
            SOUND_HOME_PLACES.map(|place| (
                place.path("/home/ada"),
                place.base.variable(),
                place.base.word(),
                place.writes
            )),
            [(
                "/home/ada/.local/state/wireplumber".to_owned(),
                "XDG_STATE_HOME",
                "state",
                true
            )]
        );
    }

    /// Requirement: the four directories of atomos's rule. Technique: one
    /// case a role. Oracle: the rule's text.
    #[test]
    fn each_role_says_its_directory_and_its_word() {
        assert_eq!(
            Role::ALL.map(|role| (role.word(), role.path("atomos-a"))),
            [
                ("service", "/usr/lib/atomos/atomos-a".to_owned()),
                ("helper", "/usr/libexec/atomos/atomos-a".to_owned()),
                ("app", "/usr/bin/atomos-a".to_owned()),
                (
                    "command",
                    "/usr/libexec/atomos/commands/atomos-a".to_owned()
                ),
            ]
        );
    }

    /// Requirement: the Desktop root takes its session's services and its
    /// apps with everything they need (decision 0264; the owner's 20:19
    /// "desktop in sensible blocks"); a program needed twice is taken once.
    /// Technique: the closure of the Clocks against its declared needs.
    /// Oracle: the Clocks' manifest -- the alarm service and the broker
    /// that wakes the machine (decision 0138).
    #[test]
    fn the_desktop_takes_each_app_with_what_it_needs_once() {
        let clocks = closure([&CLOCKS, &CLOCKS]);
        assert_eq!(
            clocks
                .iter()
                .map(|program| program.name)
                .collect::<Vec<_>>(),
            ["atomos-clocks", "atomos-clocks-alarms", "atomos-wake"]
        );
        let desktop = desktop();
        for taken in clocks {
            assert!(desktop.contains(&taken), "{taken:?}");
        }
        assert!(desktop.iter().all(|program| program.carried()));
        assert!(beside().iter().all(|program| !desktop.contains(program)));
        assert_eq!(program(CLOCKS.name), Some(&CLOCKS));
    }

    /// Requirement: a need of the desktop's that every image's base meets
    /// already is the base's, shipped beside the command line once and
    /// never with the desktop (Q-631, roadmap M12.104): the power service,
    /// which the Settings and the settings daemon need. Technique: the
    /// Settings' closure against the Desktop root's and the base's.
    /// Oracle: the Settings' and the settings daemon's manifests, which
    /// name the power service among their needs.
    #[test]
    fn a_need_every_image_meets_is_the_base_s_and_never_the_desktop_s() {
        assert!(SYSTEM_SETTINGS.needs.contains(&&POWER));
        assert!(SETTINGSD.needs.contains(&&POWER));
        assert!(closure([&SYSTEM_SETTINGS]).contains(&&POWER));
        let desktop = desktop();
        assert!(desktop.contains(&&SYSTEM_SETTINGS));
        let base = every_image();
        assert!(base.contains(&&POWER));
        for carried in base {
            assert!(!desktop.contains(&carried), "{}", carried.name);
            assert!(beside().contains(&carried), "{}", carried.name);
        }
    }

    /// Requirement: each program's constant in the table is named by its
    /// name, by one rule its derivation and the CI's driver share.
    /// Technique: partition (a name of one word and of several after
    /// `atomos-`, and one without it). Oracle: the table's constants
    /// `PICTURE_LOADER` and `INIT`.
    #[test]
    fn a_program_s_constant_is_its_name_in_capitals_without_atomos() {
        assert_eq!(constant("atomos-picture-loader"), "PICTURE_LOADER");
        assert_eq!(constant("atomos-init"), "INIT");
        assert_eq!(constant("example-tool"), "EXAMPLE_TOOL");
    }

    /// Requirement: the effect stage builds for machines' tests every
    /// program an image carries and those not carried that declare
    /// themselves tested on machines, and no other. Technique: decision
    /// table over the three reaches. Oracle: the rule as `Program`'s
    /// documentation states it, and the table's rows of `atomos-testd`
    /// (carried), `atomos-device-signer` (tested on machines) and
    /// `atomos-weather` (neither).
    #[test]
    fn the_effect_stage_builds_a_program_carried_or_tested_on_machines() {
        for (reach, built) in [
            (Reach::Carried, true),
            (Reach::TestedOnMachines, true),
            (Reach::BuiltOnly, false),
        ] {
            let program = Program { reach, ..SERVICE };
            assert_eq!(program.built_for_machines(), built, "{program:?}");
        }
        for (name, built) in [
            ("atomos-testd", true),
            ("atomos-device-signer", true),
            ("atomos-weather", false),
        ] {
            assert_eq!(
                program(name).map(Program::built_for_machines),
                Some(built),
                "{name}"
            );
        }
    }

    /// Requirement: a desktop takes its session's own programs whatever
    /// is chosen -- its login screen and the login daemon among them --,
    /// and of the applications those chosen, each with what it
    /// needs -- nothing of one not chosen (the owner, 2026-12-22: the
    /// desktop in sensible blocks). Technique: equivalence classes -- no
    /// application, one with needs, every one. Oracle: the manifests'
    /// `session` facts and the Clocks' needs (decision 0138).
    #[test]
    fn a_desktop_takes_its_session_and_the_applications_chosen_and_nothing_else() {
        let names = |programs: Vec<&Program>| -> Vec<&str> {
            programs.into_iter().map(|program| program.name).collect()
        };
        assert_eq!(
            names(desktop_of([])),
            [
                "atomos-clipboard-history",
                "atomos-compositor",
                "atomos-greeter",
                "atomos-login",
                "atomos-operations",
                "atomos-picture-loader",
                "atomos-realtime",
                "atomos-search",
                "atomos-search-feed",
                "atomos-secret-service",
                "atomos-session-manager",
                "atomos-shell",
                "atomos-system-settings"
            ]
        );
        assert_eq!(
            names(desktop_of([&CLOCKS])),
            [
                "atomos-clipboard-history",
                "atomos-clocks",
                "atomos-clocks-alarms",
                "atomos-compositor",
                "atomos-greeter",
                "atomos-login",
                "atomos-operations",
                "atomos-picture-loader",
                "atomos-realtime",
                "atomos-search",
                "atomos-search-feed",
                "atomos-secret-service",
                "atomos-session-manager",
                "atomos-shell",
                "atomos-system-settings",
                "atomos-wake"
            ]
        );
        assert_eq!(desktop(), desktop_of(applications()));
        assert!(
            applications()
                .iter()
                .all(|program| program.role == Role::App && program.carried() && !program.desktop)
        );
    }

    /// Requirement: a program's one word is its name without `atomos-`.
    /// Technique: equivalence classes. Oracle: the table's names.
    #[test]
    fn a_program_s_word_is_its_name_without_atomos() {
        assert_eq!(TEXT_EDITOR.word(), "text-editor");
        assert_eq!(SYSTEM_SETTINGS.word(), "system-settings");
    }

    /// Requirement: the units of the shell's parts are named by a list that
    /// follows the program's name (roadmap M22.262 and M3.380: the program
    /// is to be renamed after the repository's move, and the units with it).
    /// Technique: the pattern
    /// read against each part's unit, `<program>-<part>.service`, and
    /// against units of other programs; and the joining that makes it, run
    /// as the program runs, of the program's name after the move, and of a
    /// length that is not the two texts' together, refused. Oracle:
    /// systemd's unit names of a session's parts
    /// (`atomos_peer::unit::session_part`'s form) and POSIX `case` patterns,
    /// `*` any text.
    #[test]
    fn the_pattern_of_the_shell_s_units_is_made_of_its_program_s_name() {
        assert_eq!(SHELL_UNITS, format!("{}-*.service", SHELL.name));
        let case =
            |unit: &str| atomos_fnmatch::matches(SHELL_UNITS, unit, atomos_fnmatch::Flags::NONE);
        for part in SHELL_PARTS {
            let unit = format!("{}-{part}.service", SHELL.name);
            assert!(case(&unit), "{unit}");
        }
        assert!(!case("atomos-session-manager.service"));
        let moved: [u8; 30] = joined("atomos-desktop-shell", UNITS);
        assert_eq!(&moved, b"atomos-desktop-shell-*.service");
        assert!(std::panic::catch_unwind(|| joined::<29>("atomos-desktop-shell", UNITS)).is_err());
    }

    /// Requirement: every image carries the init, the time service
    /// (decision 0207), atomos Setup's install program (roadmap M8.29), the
    /// power service (roadmap M12.104), the health watch (roadmap M7.16) and
    /// the agent (decision 0302, roadmap M17.45), whatever its
    /// configuration, each a program of the crate's own list that an image
    /// carries. Technique: one case a program. Oracle: the six programs, by
    /// name.
    #[test]
    fn every_image_carries_the_init_time_setup_power_health_and_agent_of_the_list() {
        let every = every_image();
        assert_eq!(
            every.map(|carried| carried.name),
            [
                "atomos-init",
                "atomos-time",
                "atomos-setup",
                "atomos-power",
                "atomos-node-health",
                "atomos-node"
            ]
        );
        for carried in every {
            assert_eq!(program(carried.name), Some(carried), "{carried:?}");
            assert!(carried.carried(), "{carried:?}");
        }
    }

    /// A table of the property's own, `roles` long: program `n` of the
    /// role `roles[n]`, needing each earlier program `needs` marks for it,
    /// and an app recommending each command `recommends` marks for it --
    /// leaked, as the table's rows are `'static`.
    fn generated(
        roles: &[Role],
        needs: &[Vec<bool>],
        recommends: &[Vec<bool>],
    ) -> Vec<&'static Program> {
        let mut made: Vec<&'static Program> = Vec::new();
        for (at, role) in roles.iter().enumerate() {
            let earlier = |marks: &[Vec<bool>],
                           wanted: fn(&Program) -> bool|
             -> &'static [&'static Program] {
                let picked: Vec<&'static Program> = made
                    .iter()
                    .zip(&marks[at])
                    .filter(|(program, marked)| **marked && wanted(program))
                    .map(|(program, _)| *program)
                    .collect();
                Vec::leak(picked)
            };
            let program = Program {
                name: String::leak(format!("atomos-{at:02}")),
                role: *role,
                needs: earlier(needs, |_| true),
                recommends: if *role == Role::App {
                    earlier(recommends, |program| program.role == Role::Command)
                } else {
                    &[]
                },
                ..HELPER
            };
            made.push(Box::leak(Box::new(program)));
        }
        made
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: what an image carries of the commands is the
        /// closure of its roots -- the commands it names, and those its
        /// apps recommend but those it leaves out -- along the need edges
        /// through every program but a service, and never another set
        /// (decision 0264's `recommends`, one level; decision 0409 point
        /// 7). Technique: property test over generated tables and choices
        /// of roots, apps and programs left out. Oracle: the closure's
        /// definition, as a fixpoint computed here apart.
        #[test]
        fn the_commands_carried_are_the_closure_of_the_roots_and_followed_recommends(
            roles in proptest::collection::vec(
                proptest::sample::select(Role::ALL.to_vec()), 1..12),
            needs in proptest::collection::vec(proptest::collection::vec(proptest::bool::ANY, 12), 12),
            recommends in proptest::collection::vec(proptest::collection::vec(proptest::bool::ANY, 12), 12),
            chosen in proptest::collection::vec(0..3_u8, 12),
        ) {
            let table = generated(&roles, &needs, &recommends);
            let pick = |wanted: u8| -> Vec<&'static Program> {
                table.iter().zip(&chosen).filter(|(_, mark)| **mark == wanted).map(|(program, _)| *program).collect()
            };
            let (named, apps, without) = (pick(0), pick(1), pick(2));
            let carried = commands_of(named.iter().copied(), apps.iter().copied(), &without);
            let mut fixpoint: Vec<&str> = named.iter().map(|program| program.name).collect();
            for app in &apps {
                for command in app.recommends {
                    if !without.contains(command) {
                        fixpoint.push(command.name);
                    }
                }
            }
            loop {
                let more: Vec<&str> = table
                    .iter()
                    .filter(|program| fixpoint.contains(&program.name) && program.role != Role::Service)
                    .flat_map(|program| program.needs.iter().map(|need| need.name))
                    .filter(|name| !fixpoint.contains(name))
                    .collect();
                if more.is_empty() {
                    break;
                }
                fixpoint.extend(more);
            }
            fixpoint.sort_unstable();
            fixpoint.dedup();
            let names: Vec<&str> = carried.iter().map(|program| program.name).collect();
            proptest::prop_assert_eq!(names, fixpoint);
        }
    }

    /// Requirement: a program's listing lies under the one directory of
    /// listings by its unit's name without `.service` (decision 0411 item
    /// 5). Technique: one case a form of name, a program's and a shell
    /// part's. Oracle: the paths written out.
    #[test]
    fn a_program_s_listing_lies_under_the_listings_by_its_unit_s_name() {
        assert_eq!(
            rights_listing("atomos-time"),
            "/usr/share/doc/atomos/rights/atomos-time.md"
        );
        let part = rights_listing("atomos-desktop-shell-panel");
        assert!(part.starts_with(&format!("{RIGHTS_LISTINGS}/")), "{part}");
        assert!(part.ends_with("/atomos-desktop-shell-panel.md"), "{part}");
    }
}

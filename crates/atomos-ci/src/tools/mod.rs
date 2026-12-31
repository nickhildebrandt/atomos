// SPDX-License-Identifier: Apache-2.0

//! What a machine needs to develop and test atomos, in one list,
//! `ci/tools.tsv`: every Debian package, every program installed by cargo
//! or a script of the repository's own, every device, every setting and the
//! memory the machine must have, each with the stages that need it and why (the owner, 2026-12-20;
//! decision 0200).
//!
//! Three things are made of the one list:
//!
//! - **the preflight**: before a run starts any job, every row its stages
//!   need is looked at, and a run that lacks one stops at once, naming
//!   each missing row and how to have it -- never a tool found missing
//!   halfway through a run ([`missing`]);
//! - **the setup**, `cargo xtask setup`: what is missing installed, the
//!   packages, Vale, `ProVerif`, the devices' access and the settings by
//!   `ci/host-setup.sh` as root -- the one part that needs it -- and the
//!   cargo programs as the person, at the versions the list pins
//!   ([`setup`]);
//! - **the page**, `docs/host-tools.md`, written from it ([`page`]).
//!
//! A row is six fields, tab-separated: its kind, its name, its version or
//! `-` -- a cargo program's and a script's program's always pinned, a
//! Debian package's pinned where its version moves what a stage judges (a
//! Debian version, kept verbatim, which the package must be installed at),
//! no other kind's -- the stages that need it -- stage names, `all`, `compile` for every
//! stage that compiles, `workspace` for those that compile every crate,
//! the atomos Desktop's among them, `tests` for the stages that run the
//! tests of crates, and `by-hand` for none: a tool of a measurement done by
//! hand, which `ci/host-setup.sh` installs with every row and no preflight
//! asks for -- comma-separated, the file that starts or uses it, which the
//! lists' rule C-LISTS-3 holds to the tree and nothing here reads, and why.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_accounts::subid;
use atomos_debian::status;
use atomos_directories::{Base, Directories};
use atomos_output::Output;
use atomos_syscall_process::process::Signal;

use crate::model::Stage;
use crate::process::Program;

/// The list, from the repository's root.
pub const LIST: &str = "ci/tools.tsv";

/// The script that installs what needs root.
pub const HOST_SETUP: &str = "ci/host-setup.sh";

/// The page written from the list, from the repository's root.
pub const PAGE: &str = "docs/host-tools.md";

/// What a row is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A Debian package, installed by `ci/host-setup.sh`: at the version
    /// pinned, where one is.
    Package,
    /// A program cargo installs, at the version pinned.
    Cargo,
    /// A program a script of the repository installs, at the version
    /// pinned: Vale.
    Program,
    /// A device the person must be able to read and write.
    Device,
    /// A target of the pinned toolchain, its standard library added by
    /// rustup as the person (`rustup target add`).
    Target,
    /// A setting of the machine `ci/host-setup.sh` makes.
    Setting,
    /// Memory the machine must have, which no setup can give it: the room
    /// for the biggest single guest beside what the host keeps
    /// ([`GUESTS`]).
    Memory,
    /// The release of Rust the checkout pins (`rust-toolchain.toml`), which
    /// rustup installs, as the person, from that file itself.
    Toolchain,
}

impl Kind {
    /// Every kind, in the order the page lists them.
    pub const ALL: [Self; 8] = [
        Self::Toolchain,
        Self::Package,
        Self::Cargo,
        Self::Program,
        Self::Device,
        Self::Setting,
        Self::Target,
        Self::Memory,
    ];

    /// The word the kind is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Package => "package",
            Self::Cargo => "cargo",
            Self::Program => "program",
            Self::Device => "device",
            Self::Setting => "setting",
            Self::Target => "target",
            Self::Memory => "memory",
            Self::Toolchain => "toolchain",
        }
    }

    /// Whether only root installs it: `ci/host-setup.sh`'s part. The
    /// toolchain, its targets and the cargo programs are the person's, and
    /// a device and the memory are no installer's.
    #[must_use]
    pub fn by_root(self) -> bool {
        matches!(self, Self::Package | Self::Program | Self::Setting)
    }
}

/// The toolchains a row names: Rust's, whose release the checkout's pin
/// says, never the list.
pub const TOOLCHAINS: [&str; 1] = ["rust"];

/// The cargo program that keeps a part of its own for each release of
/// Rust: cargo-afl, whose AFL++ runtime is built for the compiler that
/// builds the fuzz targets and refuses to build them without it.
const AFL: &str = "cargo-afl";

/// What builds AFL++'s runtime for the release that runs it, as cargo
/// starts it: `cargo afl config --build`.
const AFL_RUNTIME_BUILT: [&str; 3] = ["afl", "config", "--build"];

/// The most of the clock rustup may take to install the release the
/// checkout pins, with its components and targets: about forty times the
/// 13.6 s a fresh install of 1.101.0 took on a build machine at a load of
/// three to four per core (2026-12-28), almost all of it the download, in
/// whole five minutes up -- a line forty times slower still installs it.
const TOOLCHAIN_INSTALLED: Duration = Duration::from_mins(10);

/// The most of the clock `cargo install` may take for one program: about
/// forty times the 51 s cargo-afl 0.18.2 took, fetched and built with an
/// empty cargo home on the same machine at the same load, in whole five
/// minutes up.
const PROGRAM_INSTALLED: Duration = Duration::from_mins(35);

/// The most of the clock `cargo afl config --build` may take: about forty
/// times the 31 s it took to build AFL++'s runtime for 1.101.0 again
/// (`--force`) on the same machine at the same load, in whole five minutes
/// up.
const RUNTIME_BUILT: Duration = Duration::from_mins(25);

/// The runtime's file cargo-afl looks for before it builds anything, under
/// its directory of the release and of its own version
/// (`cargo-afl-common`'s `object_file_path`).
const AFL_RUNTIME: &str = "afl-llvm/afl-compiler-rt.o";

/// What the pin of a checkout names, as a look at the machine read it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Pin {
    /// No checkout's pin was read: a look at the machine alone.
    #[default]
    Unread,
    /// What it names for rustup to install: the release, and its
    /// components, targets and profile.
    Release(atomos_toolchain_file::Pin),
    /// Why it names none: it could not be read, or its one reader refuses
    /// it.
    Refused(String),
}

impl Pin {
    /// The pin of the checkout at `root`, read by the workspace's one
    /// reader of it ([`atomos_toolchain_file::read`]) from the file rustup
    /// reads: the working tree's.
    #[must_use]
    pub fn of(root: &Path) -> Self {
        let path = root.join(crate::toolchain::PIN);
        match std::fs::read_to_string(&path) {
            Ok(text) => match atomos_toolchain_file::pin(&text) {
                Ok(pinned) => Self::Release(pinned),
                Err(why) => Self::Refused(format!(
                    "{} is refused: {}",
                    crate::toolchain::PIN,
                    atomos_error::said(&why)
                )),
            },
            Err(error) => Self::Refused(format!(
                "{} could not be read: {}",
                path.display(),
                atomos_error::said(&error)
            )),
        }
    }

    /// The release, where it names one.
    #[must_use]
    pub fn release(&self) -> Option<&str> {
        match self {
            Self::Release(pinned) => Some(&pinned.release),
            Self::Unread | Self::Refused(_) => None,
        }
    }

    /// Why it names no release, where it names none.
    fn unnamed(&self) -> Option<String> {
        match self {
            Self::Release(_) => None,
            Self::Unread => Some(format!(
                "no checkout's {} was read, so no release is known",
                crate::toolchain::PIN
            )),
            Self::Refused(why) => Some(why.clone()),
        }
    }
}

/// The settings `ci/host-setup.sh` makes, by the names the list gives them.
pub const SETTINGS: [&str; 6] = [
    "subordinate-ids",
    "pipewire-session",
    "perf-events",
    "dirty-ceiling",
    "ptrace-scope",
    "render-node",
];

/// Yama's scope of `ptrace(2)`, which the setting `ptrace-scope` sets to 1
/// on a gate host: a process traces its descendants alone.
const PTRACE_SCOPE: &str = "/proc/sys/kernel/yama/ptrace_scope";

/// vgem's render node, as udev names it by its device's path (systemd's
/// `60-drm.rules`: `dri/by-path/$env{ID_PATH}-render`), which the setting
/// `render-node` holds where it opens for reading and writing. vgem has no
/// hardware: it registers a platform device of its own, `vgem`
/// (`platform_device_register_simple`, Linux 6.12's `vgem_drv.c`), bound to
/// no platform driver, so its node is known by that device's path --
/// `platform-vgem`, as udev made it on a build VM booted on Debian's generic
/// kernel with vgem loaded (vgemroute, 2026-12-24) -- and not by a driver's
/// link in sysfs, which it has none of.
pub const VGEM_RENDER_NODE: &str = "/dev/dri/by-path/platform-vgem-render";

/// The one row of memory the list may name: the room for the biggest single
/// guest a tier boots beside what the host keeps
/// (`crate::admission::room::Kept::least`).
pub const GUESTS: &str = "guests";

/// The kernel's bounds of the data waiting to be written back, which the
/// setting `dirty-ceiling` sets in bytes: `vm.dirty_bytes` and
/// `vm.dirty_background_bytes` (`proc_sys_vm(5)`).
const WRITEBACK: [&str; 2] = [
    "/proc/sys/vm/dirty_bytes",
    "/proc/sys/vm/dirty_background_bytes",
];

/// The kernel's files what the host keeps beside its guests is read from
/// (`crate::admission::room::Kept::read`): its memory, its zones, and its
/// settings `dirty_bytes` and `dirty_ratio`.
pub const MEMORY: [&str; 4] = [
    "/proc/meminfo",
    "/proc/zoneinfo",
    "/proc/sys/vm/dirty_bytes",
    "/proc/sys/vm/dirty_ratio",
];

/// The running kernel's release, as `uname -r` says it.
const KERNEL: &str = "/proc/sys/kernel/osrelease";

/// PipeWire's session socket, as Debian installs it.
const SESSION_DAEMON: &str = "/usr/lib/systemd/user/pipewire.socket";

/// Where `systemctl --global mask` masks PipeWire's session units, the
/// socket and the service: each a link to `/dev/null`.
const SESSION_DAEMON_MASKS: [&str; 2] = [
    "/etc/systemd/user/pipewire.socket",
    "/etc/systemd/user/pipewire.service",
];

/// The socket PipeWire's session daemon serves, in the user's runtime
/// directory (`XDG_RUNTIME_DIR`).
const SESSION_DAEMON_SOCKET: &str = "pipewire-0";

/// The kernel's table of the Unix sockets of this network namespace.
const UNIX_SOCKETS: &str = "/proc/net/unix";

/// The flag of a listening socket in [`UNIX_SOCKETS`] (`__SO_ACCEPTCON`).
const LISTENING: &str = "00010000";

/// The group of a gate host's slots, which `ci/host-setup.sh --slots`
/// makes: the machine's declared role.
const GATE_HOST_GROUP: &str = "lanes";

/// The packages whose program a test starts inside a root of its own,
/// which holds no library, each with that program: installed, the program
/// must be linked statically. Debian's `busybox` is linked dynamically and
/// replaces `busybox-static`'s program; the sandbox's and the policy's
/// tests then cannot start it.
pub const STATICALLY_LINKED: [(&str, &str); 1] = [("busybox-static", "/usr/bin/busybox")];

/// The cargo packages whose program is named otherwise, each with that
/// program: `cargo install bindgen-cli` installs `bindgen`.
pub const PROGRAMS: [(&str, &str); 1] = [("bindgen-cli", "bindgen")];

/// The programs that are asked their version otherwise than by
/// `--version`, each with what they are asked: `ProVerif` knows no
/// `--version`, and names its version in the first line of its help,
/// "Proverif 2.05. Cryptographic protocol verifier, ...".
pub const VERSION_ASKED: [(&str, &str); 1] = [("proverif", "-help")];

/// How a program is linked, as its ELF header says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Linked {
    /// No program interpreter asked for: it runs with no library.
    Statically,
    /// A program interpreter asked for (`PT_INTERP`): the dynamic loader and
    /// the libraries it loads must be there.
    Dynamically,
    /// No program for this machine the one reader of ELF reads, or nothing
    /// at all: why.
    Unreadable(atomos_elf::Error),
}

/// How the ELF program `program` is linked: whether it names a program
/// interpreter, as the one reader of ELF reads it ([`atomos_elf::read`]) --
/// a program for x86-64, the machines the CI runs on.
#[must_use]
pub fn linking(program: &[u8]) -> Linked {
    match atomos_elf::read(program) {
        Ok(object) if object.interpreter.is_some() => Linked::Dynamically,
        Ok(_) => Linked::Statically,
        Err(error) => Linked::Unreadable(error),
    }
}

/// A row of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    /// What it is.
    pub kind: Kind,
    /// Its name: a package's, a program's, a device's path, a setting's.
    pub name: String,
    /// The version pinned, where one is.
    pub version: Option<String>,
    /// The stages that need it.
    pub stages: Vec<Stage>,
    /// The stages as the list writes them.
    pub written: String,
    /// The file that uses it, as the list writes it: a path, and the word
    /// it names there in parentheses where it names one.
    pub used_by: String,
    /// Why it is needed.
    pub why: String,
}

impl Tool {
    /// The program the row is looked for as along `PATH`: a cargo
    /// package's program where [`PROGRAMS`] names it otherwise, or the
    /// row's name.
    #[must_use]
    pub fn program(&self) -> &str {
        PROGRAMS
            .iter()
            .find(|(package, _)| self.kind == Kind::Cargo && *package == self.name)
            .map_or(self.name.as_str(), |(_, program)| program)
    }

    /// How a person has it.
    #[must_use]
    pub fn install(&self) -> String {
        match self.kind {
            Kind::Cargo => format!(
                "cargo install --locked {} --version {}",
                self.name,
                self.version.as_deref().unwrap_or_default()
            ),
            Kind::Package | Kind::Program | Kind::Setting => format!("sudo bash {HOST_SETUP}"),
            Kind::Device | Kind::Memory => "the machine has to offer it: no setup can".to_owned(),
            Kind::Target => format!("rustup target add {}", self.name),
            Kind::Toolchain => format!(
                "cargo xtask setup, which hands rustup the release {} names by name, with what it names besides",
                crate::toolchain::PIN
            ),
        }
    }
}

/// A list out of its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{LIST}, line {line}: {why}")]
pub struct Malformed {
    /// The line, from one.
    pub line: usize,
    /// What is wrong with it.
    pub why: String,
}

/// `stages` by their words, as a sentence lists them: `a, b and c`.
fn words(stages: &[Stage]) -> String {
    let words: Vec<&str> = stages.iter().map(|stage| stage.word()).collect();
    match words.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => words.concat(),
    }
}

/// The stages of a group the list names.
fn group(word: &str) -> Option<Vec<Stage>> {
    match word {
        "all" => Some(Stage::ALL.to_vec()),
        "compile" => Some(
            Stage::ALL
                .into_iter()
                .filter(|stage| stage.compiles())
                .collect(),
        ),
        // The stages that compile every crate of the workspace, the
        // Desktop's apps among them; `contract` compiles the command line's
        // tests alone, and the release stages the programs a release ships.
        "workspace" => Some(vec![
            Stage::Clippy,
            Stage::Docbuild,
            Stage::Replay,
            Stage::Affected,
            Stage::Mechanism,
            Stage::Coverage,
            Stage::Flakes,
            Stage::Fuzz,
            Stage::Mutation,
            Stage::Budgets,
            Stage::Sanitizers,
        ]),
        // A tool of a measurement done by hand: no stage asks for it, and
        // `ci/host-setup.sh` installs it with every row.
        "by-hand" => Some(Vec::new()),
        // The stages that run the crates' tests, the oracles among them:
        // the flakes stage runs the tests in rounds, the mutation stage once
        // on the unchanged workspace -- cargo-mutants' baseline, which
        // fails every mutant of the run where one test fails -- and again
        // for every mutant, the budgets stage the absolute budgets'
        // programs it builds as the flakes stage built them, and the
        // sanitizers' stage those of the crates its decision table chooses,
        // the Desktop's apps among them.
        "tests" => Some(vec![
            Stage::Affected,
            Stage::Mechanism,
            Stage::Coverage,
            Stage::Flakes,
            Stage::Mutation,
            Stage::Budgets,
            Stage::Sanitizers,
        ]),
        _ => None,
    }
}

/// The stages `words` name, comma-separated, each a stage or a group of
/// the list (`all`, `compile`, `workspace`, `tests`, `by-hand`): what `setup --for`
/// sets up for, in the pipeline's order, each once.
///
/// # Errors
///
/// A word that names neither.
pub fn scope(words: &str) -> Result<Vec<Stage>, crate::model::Unstaged> {
    let mut named: Vec<Stage> = Vec::new();
    for word in words.split(',') {
        match group(word) {
            Some(stages) => named.extend(stages),
            None => named.push(word.parse::<Stage>()?),
        }
    }
    Ok(Stage::ALL
        .into_iter()
        .filter(|stage| named.contains(stage))
        .collect())
}

/// The columns of a row of the list, as its header declares them.
/// `used by` names the file that starts or uses the tool, which the lists'
/// rule C-LISTS-3 holds to the tree (`# subjects:`); nothing here reads it.
const TOOLS_FORM: atomos_tsv::Form<6> =
    atomos_tsv::Form::new(["kind", "name", "version", "stages", "used by", "why"]);

/// The list's text read: its rows, in order. A line that starts with `#`
/// and a blank line are no row.
///
/// # Errors
///
/// A row out of the form: a column missing, empty or one too many, an
/// unknown kind, stage, setting or toolchain, a cargo program or a program
/// without a version, a row of another kind than those and a package with
/// one, a package's version that is no Debian version (Debian Policy
/// 5.6.12, as [`atomos_debian::version::read`] reads it), a name twice.
pub fn read(text: &str) -> Result<Vec<Tool>, Malformed> {
    let mut tools: Vec<Tool> = Vec::new();
    for row in TOOLS_FORM.rows(text) {
        let row = row.map_err(|refused| Malformed {
            line: refused.line,
            why: atomos_error::said(&refused.misfit),
        })?;
        let wrong = |why: String| Malformed {
            line: row.line,
            why,
        };
        let [kind, name, version, stages, used_by, why] = &row.values;
        let kind = Kind::ALL
            .into_iter()
            .find(|known| known.word() == *kind)
            .ok_or_else(|| wrong(format!("unknown kind {kind:?}")))?;
        let version = (*version != "-").then(|| (*version).to_owned());
        // A cargo program and a script's program are always pinned, a
        // Debian package where its row pins it, nothing else ever.
        match (kind, &version) {
            (Kind::Cargo | Kind::Program, None) => {
                return Err(wrong(format!("a {} row names its version", kind.word())));
            }
            (Kind::Package, Some(pinned)) => {
                if let Err(refused) = atomos_debian::version::read(pinned) {
                    return Err(wrong(format!(
                        "a package row pins no Debian version: {}",
                        atomos_error::said(&refused)
                    )));
                }
            }
            (Kind::Cargo | Kind::Program, Some(_)) | (_, None) => {}
            (_, Some(_)) => {
                return Err(wrong(format!(
                    "a {} row names no version, but -",
                    kind.word()
                )));
            }
        }
        if kind == Kind::Setting && !SETTINGS.contains(name) {
            return Err(wrong(format!("unknown setting {name:?}")));
        }
        if kind == Kind::Memory && *name != GUESTS {
            return Err(wrong(format!("unknown memory {name:?}, not {GUESTS:?}")));
        }
        if kind == Kind::Toolchain && !TOOLCHAINS.contains(name) {
            return Err(wrong(format!("unknown toolchain {name:?}")));
        }
        let mut needed: Vec<Stage> = Vec::new();
        for word in stages.split(',') {
            let more = match group(word) {
                Some(stages) => stages,
                None => vec![
                    word.parse::<Stage>()
                        .map_err(|error| wrong(atomos_error::said(&error)))?,
                ],
            };
            for stage in more {
                if !needed.contains(&stage) {
                    needed.push(stage);
                }
            }
        }
        if tools
            .iter()
            .any(|tool| tool.kind == kind && tool.name == *name)
        {
            return Err(wrong(format!("{} {name} is listed twice", kind.word())));
        }
        tools.push(Tool {
            kind,
            name: (*name).to_owned(),
            version,
            stages: needed,
            written: (*stages).to_owned(),
            used_by: (*used_by).to_owned(),
            why: (*why).to_owned(),
        });
    }
    Ok(tools)
}

/// Why the list could not be had.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It could not be read.
    #[error("{} could not be read", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// It is out of its form.
    #[error(transparent)]
    Malformed(#[from] Malformed),
    /// Its header does not declare the columns a row is read by.
    #[error("{LIST} does not declare the columns a row is read by")]
    Undeclared(#[source] atomos_tsv::Undeclared),
    /// A program the setup runs is not on the machine.
    #[error("{program}, which the setup runs, is not found along PATH")]
    Uninstalled {
        /// Its name.
        program: &'static str,
    },
    /// A program the setup runs could not be started or waited for.
    #[error(transparent)]
    Program(#[from] crate::process::Error),
}

/// The list in `path`, read.
///
/// # Errors
///
/// It could not be read, is out of its form, or its header declares other
/// columns than a row's.
pub fn read_file(path: &Path) -> Result<Vec<Tool>, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })?;
    let tools = read(&text)?;
    TOOLS_FORM.declared(&text).map_err(Error::Undeclared)?;
    Ok(tools)
}

/// What the machine has, as the preflight looks at it.
#[derive(Debug, Clone, Default)]
pub struct Host {
    /// The Debian packages installed, each with its version, as dpkg's
    /// status says them ([`installed`]).
    pub packages: BTreeMap<String, String>,
    /// Why dpkg's status does not read, where it does not.
    pub unread: Option<status::Error>,
    /// The directories a program is found in, in order: `PATH`.
    pub path: Vec<PathBuf>,
    /// The person's name.
    pub user: String,
    /// `/etc/subuid` and `/etc/subgid`.
    pub subordinate: (String, String),
    /// `/etc/nsswitch.conf`, whose `subid:` line names where the ranges
    /// are given.
    pub nsswitch: String,
    /// `/etc/passwd`, which gives the person's user id and every other name
    /// of it.
    pub passwd: String,
    /// How each program of [`STATICALLY_LINKED`] is linked.
    pub linked: BTreeMap<PathBuf, Linked>,
    /// Whether the machine is a gate host: its group of slots there.
    pub gate_host: bool,
    /// PipeWire's session units: none where they are not installed, else
    /// whether they are masked, the socket and the service.
    pub session_daemon_masked: Option<bool>,
    /// The session daemon's socket in this user's runtime directory, where
    /// a listening socket is there: this user's manager serves PipeWire.
    pub session_daemon_served: Option<PathBuf>,
    /// What `/proc/sys/vm/dirty_bytes` and
    /// `/proc/sys/vm/dirty_background_bytes` say, in that order.
    pub writeback: [String; 2],
    /// What Yama's `/proc/sys/kernel/yama/ptrace_scope` says: empty where
    /// the kernel has no Yama.
    pub ptrace_scope: String,
    /// What [`MEMORY`]'s files say, in their order: what the host keeps
    /// beside its guests is read from them.
    pub memory: [String; 4],
    /// The running kernel's release, as `/proc/sys/kernel/osrelease` says
    /// it.
    pub kernel: String,
    /// The size of a page in bytes, which `/proc/zoneinfo` counts in: none
    /// where the C library could not say it.
    pub page: Option<u64>,
    /// What the pin of the checkout looked at from names.
    pub pin: Pin,
    /// Where rustup keeps its toolchains: `RUSTUP_HOME` where it is set,
    /// else `.rustup` in the home -- none where the one read names no
    /// absolute path.
    pub rustup_home: Option<PathBuf>,
    /// The person's data directory (`XDG_DATA_HOME`, else
    /// `~/.local/share`), where cargo-afl keeps its runtime of each release.
    pub data_home: Option<PathBuf>,
}

impl Host {
    /// This machine, and the pin of the checkout at `root` that a run is
    /// to build: what a preflight and a setup look at.
    #[must_use]
    pub fn of(root: &Path) -> Self {
        Self {
            pin: Pin::of(root),
            ..Self::this()
        }
    }

    /// This machine, as its files say it.
    #[must_use]
    pub fn this() -> Self {
        Self::read(
            &|path| std::fs::read(path).unwrap_or_default(),
            &|path| std::fs::read_link(path).ok(),
            &|name| std::env::var_os(name),
        )
    }

    /// The machine whose files `read` gives, whose symbolic links `link`
    /// reads and whose environment `variable` gives; the size of its pages
    /// asked of the C library.
    #[must_use]
    pub fn read(
        read: &dyn Fn(&str) -> Vec<u8>,
        link: &dyn Fn(&str) -> Option<PathBuf>,
        variable: &dyn Fn(&str) -> Option<OsString>,
    ) -> Self {
        let text = |path: &str| String::from_utf8_lossy(&read(path)).into_owned();
        let directories = Directories::of(|name| variable(name.word()));
        let (packages, unread) = match installed(&text(status::PATH)) {
            Ok(packages) => (packages, None),
            Err(why) => (BTreeMap::new(), Some(why)),
        };
        Self {
            packages,
            unread,
            path: variable("PATH")
                .map_or_else(Vec::new, |path| std::env::split_paths(&path).collect()),
            user: variable("USER")
                .or_else(|| variable("LOGNAME"))
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
            subordinate: (text(subid::SUBUID), text(subid::SUBGID)),
            nsswitch: text(subid::NSSWITCH),
            passwd: text("/etc/passwd"),
            linked: STATICALLY_LINKED
                .iter()
                .map(|(_, program)| (PathBuf::from(program), linking(&read(program))))
                .collect(),
            gate_host: text("/etc/group")
                .lines()
                .any(|line| line.split(':').next() == Some(GATE_HOST_GROUP)),
            session_daemon_masked: (!read(SESSION_DAEMON).is_empty()).then(|| {
                SESSION_DAEMON_MASKS
                    .iter()
                    .all(|mask| link(mask).is_some_and(|to| to == Path::new("/dev/null")))
            }),
            session_daemon_served: variable("XDG_RUNTIME_DIR")
                .map(|runtime| PathBuf::from(runtime).join(SESSION_DAEMON_SOCKET))
                .filter(|socket| listening(&text(UNIX_SOCKETS), socket)),
            writeback: WRITEBACK.map(|file| text(file).trim().to_owned()),
            ptrace_scope: text(PTRACE_SCOPE).trim().to_owned(),
            memory: MEMORY.map(text),
            kernel: text(KERNEL).trim().to_owned(),
            page: atomos_syscall_process::memory::page_size()
                .ok()
                .and_then(|page| u64::try_from(page).ok()),
            pin: Pin::Unread,
            // rustup's own variable where it is set, unknown where it names
            // no absolute path -- never the home's in its place, which
            // rustup does not read then.
            rustup_home: match variable("RUSTUP_HOME") {
                Some(named) => Some(PathBuf::from(named)).filter(|path| path.is_absolute()),
                None => directories.home().ok().map(|home| home.join(".rustup")),
            },
            data_home: directories.base(Base::Data).ok().map(Path::to_owned),
        }
    }

    /// Where `program` is along the path.
    #[must_use]
    pub fn find(&self, program: &str) -> Option<PathBuf> {
        self.path
            .iter()
            .map(|directory| directory.join(program))
            .find(|candidate| candidate.is_file())
    }
}

/// Whether the kernel's table of Unix sockets, `table`, holds a listening
/// socket bound to `path`: a line of `Num RefCount Protocol Flags Type St
/// Inode Path` whose flags are [`LISTENING`].
fn listening(table: &str, path: &Path) -> bool {
    table.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.get(3) == Some(&LISTENING) && fields.get(7).map(Path::new) == Some(path)
    })
}

/// The packages dpkg's status file says are installed and settled
/// ([`status::Status::settled`]): one on hold as much as any other, as
/// atomos-debian reads the file (decision 0273) -- each with its version as
/// the file writes it, empty where its paragraph names none.
///
/// # Errors
///
/// [`status::Error`], for a status file that does not read.
pub fn installed(text: &str) -> Result<BTreeMap<String, String>, status::Error> {
    Ok(status::read(text)?
        .into_iter()
        .filter(|package| package.status.settled())
        .map(|package| {
            (
                package.name.to_owned(),
                package.version().unwrap_or_default().to_owned(),
            )
        })
        .collect())
}

/// A row the machine lacks, and what it found instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// The row.
    pub tool: Tool,
    /// What the machine has instead.
    pub found: String,
}

/// Every row of `tools` one of `stages` needs that `host` lacks, in the
/// list's order: a program's version is asked of the program, all at once.
#[must_use]
pub fn lacking(tools: &[Tool], stages: &[Stage], host: &Host) -> Vec<Missing> {
    let needed: Vec<&Tool> = tools
        .iter()
        .filter(|tool| tool.stages.iter().any(|stage| stages.contains(stage)))
        .collect();
    // Each looked at on a thread of its own, a program's `--version` beside
    // the others'; a look that panicked panics the preflight with it.
    let mut looked: Vec<Option<String>> = vec![None; needed.len()];
    std::thread::scope(|scope| {
        for (found, tool) in looked.iter_mut().zip(&needed) {
            scope.spawn(move || *found = lacks(tool, host));
        }
    });
    needed
        .into_iter()
        .zip(looked)
        .filter_map(|(tool, found)| {
            found.map(|found| Missing {
                tool: tool.clone(),
                found,
            })
        })
        .collect()
}

/// What `host` has instead of `tool`, where it lacks it.
fn lacks(tool: &Tool, host: &Host) -> Option<String> {
    match tool.kind {
        Kind::Package => {
            if let Some(error) = &host.unread {
                return Some(format!(
                    "dpkg's status does not read: {}",
                    atomos_error::said(error)
                ));
            }
            let Some(installed) = host.packages.get(&tool.name) else {
                return Some("not installed".to_owned());
            };
            // A pinned package at its version, as dpkg writes it: the
            // version is kept verbatim, as apt installs it by name.
            if let Some(pinned) = &tool.version
                && installed != pinned
            {
                return Some(format!("installed at {installed}, pinned {pinned}"));
            }
            let (_, program) = STATICALLY_LINKED
                .iter()
                .find(|(package, _)| *package == tool.name)?;
            match host.linked.get(Path::new(program)) {
                Some(Linked::Statically) => None,
                Some(Linked::Dynamically) => Some(format!(
                    "installed, and {program} is linked dynamically: a test starts it in a root that holds no library"
                )),
                Some(Linked::Unreadable(error)) => Some(format!(
                    "installed, and {program} cannot be read as a program: {}",
                    atomos_error::said(error)
                )),
                None => Some(format!("installed, and {program} was not looked at")),
            }
        }
        Kind::Cargo | Kind::Program => {
            program_lacks(tool, host).or_else(|| runtime_lacks(tool, host))
        }
        Kind::Toolchain => toolchain_lacks(host),
        Kind::Device => {
            let opened = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&tool.name);
            opened.err().map(|error| {
                format!(
                    "not to be opened for reading and writing: {}",
                    atomos_error::said(&error)
                )
            })
        }
        Kind::Setting if tool.name == "subordinate-ids" => subordinate_ids(host),
        // On a gate host, PipeWire's session units masked where they are
        // installed, and served by no manager the run sees: the run's own.
        Kind::Setting if tool.name == "pipewire-session" => {
            if !host.gate_host {
                return None;
            }
            let mut unlike = Vec::new();
            if host.session_daemon_masked == Some(false) {
                unlike.push("PipeWire's session units are not masked".to_owned());
            }
            if let Some(socket) = &host.session_daemon_served {
                unlike.push(format!(
                    "this user's manager serves PipeWire at {}",
                    socket.display()
                ));
            }
            (!unlike.is_empty()).then(|| {
                format!(
                    "this machine is a gate host (its group {GATE_HOST_GROUP}), and {}",
                    unlike.join(", and ")
                )
            })
        }
        // The data waiting to be written back bounded in bytes, both its
        // ceiling and where writing begins: neither a share of the memory
        // that falls with it as a tier's guests fill the host.
        Kind::Setting if tool.name == "dirty-ceiling" => unbounded_writeback(host),
        // A gate host's runs trace their own descendants alone: the verdict
        // of a run is the exit of its runner, which no process the run
        // starts may steer (attack-r14-1).
        Kind::Setting if tool.name == "ptrace-scope" => wide_ptrace(host),
        // vgem's render node, which every machine with a screen is drawn
        // on, open to the person.
        Kind::Setting if tool.name == "render-node" => {
            render_node_lacks(Path::new(VGEM_RENDER_NODE), &host.kernel)
        }
        // perf-events: a setting of measurements done by hand, which no
        // stage asks for (`by-hand`).
        Kind::Setting => None,
        Kind::Target => target_lacking(&tool.name, host),
        Kind::Memory => short_of_memory(host),
    }
}

/// What `host` has instead of the target `target` of the pinned toolchain,
/// where it lacks it: the toolchain's `rustc` -- the one found along
/// `PATH`, rustup's, which picks the pin in the repository -- is asked
/// its sysroot, under which an installed target holds its standard
/// library, `lib/rustlib/<target>/lib`.
fn target_lacking(target: &str, host: &Host) -> Option<String> {
    let Some(rustc) = host.find("rustc") else {
        return Some("rustc is not found along PATH".to_owned());
    };
    match Program::new(&rustc)
        .args(["--print", "sysroot"])
        .output(Duration::from_secs(30))
    {
        Ok(said) if said.exit.success() => {
            let sysroot = PathBuf::from(String::from_utf8_lossy(&said.output).trim());
            let library = sysroot.join("lib/rustlib").join(target).join("lib");
            (!library.is_dir()).then(|| {
                format!(
                    "not installed for the toolchain of {}: no {}",
                    sysroot.display(),
                    library.display()
                )
            })
        }
        Ok(said) => Some(format!(
            "{} --print sysroot ended with status {}",
            rustc.display(),
            said.exit.status()
        )),
        Err(error) => Some(atomos_error::said(&error)),
    }
}

/// What `host` says where its memory is less than the least the biggest
/// single guest needs beside what the host keeps
/// (`crate::admission::room::Kept::least`), both figures and every term;
/// or what of its files does not say what the reckoning needs.
fn short_of_memory(host: &Host) -> Option<String> {
    use crate::admission::room::{self, BIGGEST_GUEST, Kept};
    let Some(page) = host.page else {
        return Some("the size of a page of memory could not be asked".to_owned());
    };
    let [meminfo, zoneinfo, bytes, ratio] = &host.memory;
    // The account read by its one parser (`atomos_syscall_process::meminfo`).
    let meminfo = match atomos_syscall_process::meminfo::read(meminfo.as_bytes()) {
        Ok(meminfo) => meminfo,
        Err(error) => {
            return Some(format!(
                "{} is not the kernel's account of the memory: {}",
                MEMORY[0],
                atomos_error::said(&error)
            ));
        }
    };
    let kept = match Kept::read(&meminfo, zoneinfo, (bytes, ratio), page) {
        Ok(kept) => kept,
        Err(unsaid) => {
            return Some(format!(
                "the kernel's files ({}) do not say {}",
                MEMORY.join(", "),
                unsaid.what()
            ));
        }
    };
    (kept.total < kept.least()).then(|| {
        format!(
            "this machine's memory, {}, is less than the {} the biggest single guest needs \
             beside what the host keeps: the guest, {}, {} of data waiting to be written, {} the \
             kernel holds and keeps free now, and {} the build's working set (measurement 0501)",
            room::had(kept.total),
            room::needed(kept.least()),
            room::had(BIGGEST_GUEST),
            room::had(kept.dirty),
            room::had(kept.kernel),
            room::had(kept.working),
        )
    })
}

/// What `host` says where it is a gate host whose processes may trace
/// more than their own descendants (the setting `ptrace-scope`): Yama's
/// scope below 1, or no Yama to read; none for another machine.
fn wide_ptrace(host: &Host) -> Option<String> {
    if !host.gate_host
        || host
            .ptrace_scope
            .parse::<u8>()
            .is_ok_and(|scope| scope >= 1)
    {
        return None;
    }
    let said = if host.ptrace_scope.is_empty() {
        format!("{PTRACE_SCOPE} cannot be read: the kernel has no Yama")
    } else {
        format!("{PTRACE_SCOPE} says {:?}", host.ptrace_scope)
    };
    Some(format!(
        "this machine is a gate host (its group {GATE_HOST_GROUP}), and a process of a run may \
         trace another than its own descendants: {said}"
    ))
}

/// What `host` says where it bounds the data waiting to be written back by
/// a share of the free memory rather than in bytes -- its ceiling or where
/// writing begins (the setting `dirty-ceiling`): neither may fall with the
/// free memory as a tier's guests fill the host.
fn unbounded_writeback(host: &Host) -> Option<String> {
    let unset: Vec<String> = WRITEBACK
        .iter()
        .zip(&host.writeback)
        .filter(|(_, said)| !said.parse::<u64>().is_ok_and(|bytes| bytes > 0))
        .map(|(file, said)| format!("{file} says {said:?}"))
        .collect();
    (!unset.is_empty()).then(|| {
        format!(
            "the data waiting to be written is bounded by a share of the free memory, not in \
             bytes: {}",
            unset.join(", and ")
        )
    })
}

/// What the machine has instead of vgem's render node at `node` open for
/// reading and writing (the setting `render-node`), where it lacks it, on
/// the running kernel `kernel`: the node there and refused -- the person
/// in no group `render` -- or not there, and what udev names beside it in
/// its directory, or that there is no such directory: no DRM device has a
/// node, as on Debian's cloud kernel, which has no DRM at all.
fn render_node_lacks(node: &Path, kernel: &str) -> Option<String> {
    let refused = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(node)
        .err()?;
    if refused.kind() != std::io::ErrorKind::NotFound {
        return Some(format!(
            "{} is there and not to be opened for reading and writing: {}",
            node.display(),
            atomos_error::said(&refused)
        ));
    }
    let directory = node.parent().unwrap_or(node);
    let mut beside: Vec<String> = std::fs::read_dir(directory).map_or_default(|entries| {
        entries
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect()
    });
    beside.sort();
    let there = if beside.is_empty() {
        format!(
            "{} names no device: no DRM device has a node",
            directory.display()
        )
    } else {
        format!("{} names {}", directory.display(), beside.join(", "))
    };
    Some(format!(
        "{} is not there: vgem is not loaded on the running kernel, {kernel}; {there}",
        node.display()
    ))
}

/// Every row of `tools` one of `stages` needs that this machine lacks.
/// What `host` has instead of `tool`'s program, a cargo program's or a
/// script's, at the version the list pins, where it lacks it.
fn program_lacks(tool: &Tool, host: &Host) -> Option<String> {
    let Some(program) = host.find(tool.program()) else {
        return Some("not found along PATH".to_owned());
    };
    let version = tool.version.as_deref().unwrap_or_default();
    // A cargo subcommand is asked as cargo starts it, its
    // subcommand's name first and `CARGO` set: each reads its
    // arguments so, and only so -- cargo-llvm-cov refuses
    // `--version` alone, and cargo-machete, `CARGO` set, takes the
    // first for the name. A program of its own, `bindgen`, is
    // asked `--version` alone, and would take a first word for a
    // header to read.
    let asked = match tool.program().strip_prefix("cargo-") {
        Some(subcommand) if tool.kind == Kind::Cargo => vec![subcommand, "--version"],
        _ => vec![
            VERSION_ASKED
                .iter()
                .find(|(program, _)| *program == tool.program())
                .map_or("--version", |(_, asked)| asked),
        ],
    };
    let said = Program::new(&program)
        .args(asked)
        .env("CARGO", "cargo")
        .output(Duration::from_secs(30))
        .map(|said| String::from_utf8_lossy(&said.output).trim().to_owned());
    match said {
        // A sentence's full stop after the version is not part of it:
        // "Proverif 2.05.".
        Ok(said)
            if said
                .split_whitespace()
                .any(|word| word == version || word.strip_suffix('.') == Some(version)) =>
        {
            None
        }
        Ok(said) => Some(format!(
            "{} says {said:?}, not {version}",
            program.display()
        )),
        Err(error) => Some(atomos_error::said(&error)),
    }
}

/// What `host` has instead of the part `tool` keeps for the release the
/// checkout pins, where it lacks it: AFL++'s runtime, which cargo-afl
/// builds for each release of Rust (`cargo afl config --build`) and keeps
/// in the person's data directory under the release as that release's
/// `rustc -vV` says it -- its version and its commit's first seven
/// digits -- and its own version, the version of the row: cargo-afl and
/// `cargo-afl-common`, which names the directory, are released together
/// at one version. Without it `cargo afl build` builds nothing, so a new
/// release stops every campaign until it is built. The release's
/// compiler is asked once rustup holds it: a release not yet installed is
/// the toolchain row's lack, and its runtime is looked at after.
fn runtime_lacks(tool: &Tool, host: &Host) -> Option<String> {
    if tool.kind != Kind::Cargo || tool.name != AFL {
        return None;
    }
    let version = tool.version.as_deref().unwrap_or_default();
    let lacking = |why: String| Some(format!("its AFL++ runtime is not known built: {why}"));
    let Some(release) = host.pin.release() else {
        return lacking(host.pin.unnamed().unwrap_or_default());
    };
    let Some(data) = &host.data_home else {
        return lacking("the person's data directory is unknown: neither XDG_DATA_HOME nor HOME names an absolute path".to_owned());
    };
    let Some(home) = &host.rustup_home else {
        return lacking(
            "rustup's home is unknown: neither RUSTUP_HOME nor HOME names an absolute path"
                .to_owned(),
        );
    };
    // The release's own compiler, by its path in rustup's home: no proxy
    // that could choose another, and none to install it on the way.
    let compiler = toolchain_directory(home, release).join("bin/rustc");
    let said = match Program::new(&compiler)
        .arg("-vV")
        .output(Duration::from_secs(30))
    {
        Ok(said) if said.exit.success() => String::from_utf8_lossy(&said.output).into_owned(),
        Ok(said) => {
            return lacking(format!(
                "rustc -vV of {release} ended with status {}: {}",
                said.exit.status(),
                String::from_utf8_lossy(&said.errors).trim()
            ));
        }
        Err(error) => return lacking(atomos_error::said(&error)),
    };
    let field = |name: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    let Some(built) = field("release:") else {
        return lacking(format!("rustc -vV of {release} names no release"));
    };
    let directory = match field("commit-hash:").and_then(|hash| hash.get(..7)) {
        Some(commit) if commit.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
            format!("rustc-{built}-{commit}")
        }
        _ => format!("rustc-{built}"),
    };
    let runtime = data
        .join("afl.rs")
        .join(directory)
        .join(format!("afl.rs-{version}"))
        .join(AFL_RUNTIME);
    (!runtime.is_file()).then(|| {
        format!(
            "its AFL++ runtime is not built for Rust {built}: {} is not there",
            runtime.display()
        )
    })
}

/// The directory rustup keeps the toolchain of `release` in, in its home
/// `home`: named by the release and the host's target.
fn toolchain_directory(home: &Path, release: &str) -> PathBuf {
    home.join("toolchains")
        .join(format!("{release}-{}", atomos_toolchain_file::TARGET))
}

/// A component's name as rustup's list of a toolchain's installed
/// components and as the pin write it alike: without the host's target
/// the list adds to most, and without the `-preview` some carry in one
/// and not the other (`clippy` installed as `clippy-preview`, and
/// `rustfmt` as `rustfmt-preview`).
fn component(name: &str) -> &str {
    let name = name
        .strip_suffix(atomos_toolchain_file::TARGET)
        .and_then(|name| name.strip_suffix('-'))
        .unwrap_or(name);
    name.strip_suffix("-preview").unwrap_or(name)
}

/// What `host` has instead of the release the checkout pins with the
/// components the pin names, where rustup does not hold it so: rustup
/// keeps each toolchain in a directory of its home
/// ([`toolchain_directory`]) and writes there the list of the components
/// it installed, the first being the compiler, once it is installed.
fn toolchain_lacks(host: &Host) -> Option<String> {
    let Pin::Release(atomos_toolchain_file::Pin {
        release,
        components,
        ..
    }) = &host.pin
    else {
        return host.pin.unnamed();
    };
    let Some(home) = &host.rustup_home else {
        return Some(
            "rustup's home is unknown: neither RUSTUP_HOME nor HOME names an absolute path"
                .to_owned(),
        );
    };
    let list = toolchain_directory(home, release).join("lib/rustlib/components");
    let Ok(installed) = std::fs::read_to_string(&list) else {
        return Some(format!(
            "rustup holds no toolchain {release}, the release {} pins: {} is not there",
            crate::toolchain::PIN,
            list.display()
        ));
    };
    let installed: BTreeSet<&str> = installed.lines().map(component).collect();
    let absent: Vec<&str> = components
        .iter()
        .map(String::as_str)
        .filter(|named| !installed.contains(component(named)))
        .collect();
    (!absent.is_empty()).then(|| {
        format!(
            "rustup holds {release} without the component(s) {} names: {}",
            crate::toolchain::PIN,
            absent.join(", ")
        )
    })
}

/// Every row of `tools` one of `stages` needs that this machine lacks to
/// build the checkout at `root`.
#[must_use]
pub fn missing(root: &Path, tools: &[Tool], stages: &[Stage]) -> Vec<Missing> {
    lacking(tools, stages, &Host::of(root))
}

/// What a run lacking `missing` says, at once, before any job.
#[must_use]
pub fn said_missing(missing: &[Missing]) -> String {
    let mut said = listed(
        &format!(
            "this machine lacks {} thing(s) the run needs, so it starts no job:",
            missing.len()
        ),
        missing,
    );
    said.push_str(
        "\n`cargo xtask setup` installs what can be installed: as root only what needs it, through ci/host-setup.sh",
    );
    said
}

/// `heading`, and a line under it for each of `missing`: what it is, what
/// was found, how it is had, and the stages that need it.
fn listed(heading: &str, missing: &[Missing]) -> String {
    let mut said = heading.to_owned();
    for lacked in missing {
        let _ = write!(
            said,
            "\n  {} {}{}: {} -- {}; needed by {}",
            lacked.tool.kind.word(),
            lacked.tool.name,
            lacked
                .tool
                .version
                .as_deref()
                .map_or_else(String::new, |version| format!(" {version}")),
            lacked.found,
            lacked.tool.install(),
            lacked.tool.written,
        );
    }
    said
}

/// What `host` lacks of the rows of `tools` one of `stages` needs, parted
/// into what a setup can give it and the devices and the memory only the
/// machine can offer.
fn parted(tools: &[Tool], stages: &[Stage], host: &Host) -> (Vec<Missing>, Vec<Missing>) {
    lacking(tools, stages, host)
        .into_iter()
        .partition(|lacked| !matches!(lacked.tool.kind, Kind::Device | Kind::Memory))
}

/// What a setup installs of what the machine lacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installs {
    /// Nothing: what is lacking only said (`cargo xtask setup --check`).
    Nothing,
    /// Everything a setup can give: the person's part and, through
    /// `ci/host-setup.sh` as root, the rest (`cargo xtask setup`).
    Everything,
    /// The person's part alone -- the release the checkout pins, the cargo
    /// programs at their versions, and what each keeps for that release --
    /// and what only root installs said as lacking: a scheduled job's,
    /// which never asks for root ([`provide`]).
    ThePersonsPart,
}

/// What a setup leaves ([`setup`]): what a setup can give that this
/// machine still lacks, and the installer that failed, where one did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Left {
    /// The rows still lacking, the devices apart, in the list's order.
    pub lacking: Vec<Missing>,
    /// The installer that ended with a status other than 0, and its status,
    /// said: what it did beyond the rows -- the slots, the devices' access,
    /// the kernel's settings -- no second look at the rows can see.
    pub failed: Option<String>,
}

/// Each of `missing` by its kind, name and version, in one line: what a
/// setup's closing error names.
#[must_use]
pub fn named(missing: &[Missing]) -> String {
    missing
        .iter()
        .map(|lacked| {
            let tool = &lacked.tool;
            match &tool.version {
                Some(version) => format!("{} {} {version}", tool.kind.word(), tool.name),
                None => format!("{} {}", tool.kind.word(), tool.name),
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// `cargo xtask setup`: what this machine lacks of the rows of the list
/// one of `stages` needs installed as `installs` says, or only said.
/// What is left at the end ([`Left`]): a device the
/// machine does not offer -- KVM on a machine that boots no virtual
/// machine -- is said, and the stages that need it refuse to start where
/// they are asked. The machine is looked at through `look`, before, again
/// once the release is installed, again once the programs are, and after.
/// The release the checkout pins goes first, handed to rustup by name with
/// its profile, components and targets as `rust-toolchain.toml` names them;
/// then root's part, through `ci/host-setup.sh`, handed the names of the
/// rows it is to set up and no others; then the cargo programs; then what
/// each builds for the release where it is still lacking, cargo run under
/// that release alone ([`Program::under_release`]). The installers --
/// `rustup`, `sudo` and `cargo` -- are the ones `look` finds along its
/// `PATH`, started by their whole path. Each of rustup's and cargo's steps
/// is held to a deadline drawn from its measured time; one that runs past
/// it is ended and fails the setup, said.
///
/// # Errors
///
/// The list could not be read, an installer could not be found, started or
/// waited for, or the driver was asked to end.
pub fn setup(
    root: &Path,
    installs: Installs,
    stages: &[Stage],
    output: &Output,
    look: &dyn Fn() -> Host,
) -> Result<Left, Error> {
    let tools = read_file(&root.join(LIST))?;
    let host = look();
    let (lacked, offered) = parted(&tools, stages, &host);
    if !offered.is_empty() {
        output.note(&listed(
            "this machine does not offer what no setup can give it, and the stages that need it do not start here:",
            &offered,
        ));
    }
    if lacked.is_empty() {
        output.note(&format!(
            "this machine has everything of {LIST} a setup can give"
        ));
        return Ok(Left::default());
    }
    output.note(&listed(
        &format!("this machine lacks {} thing(s):", lacked.len()),
        &lacked,
    ));
    if installs == Installs::Nothing {
        return Ok(Left {
            lacking: lacked,
            failed: None,
        });
    }
    // An installer that failed ends the setup, said in its closing lines
    // with what is still lacking ([`Left`]).
    let failed = |why: String| Left {
        lacking: parted(&tools, stages, &look()).0,
        failed: Some(why),
    };
    // The release first, and the machine looked at again with it: what a
    // cargo program builds for the release is known only once rustup holds
    // the release.
    let (host, lacked, offered) = match toolchain_step(root, &host, &lacked)? {
        Some(step) => {
            if let Some(why) = ran(&step, output)? {
                return Ok(failed(why));
            }
            let host = look();
            let (lacked, offered) = parted(&tools, stages, &host);
            (host, lacked, offered)
        }
        None => (host, lacked, offered),
    };
    for step in steps(root, installs, &host, &lacked, &offered)? {
        if let Some(why) = ran(&step, output)? {
            return Ok(failed(why));
        }
    }
    // What each program builds for the release, judged once the programs
    // are there: cargo-afl's install builds AFL++'s runtime for the release
    // it is built with, and refuses to build it again.
    let host = look();
    let (lacked, _) = parted(&tools, stages, &host);
    for step in runtimes(root, &host, &lacked)? {
        if let Some(why) = ran(&step, output)? {
            return Ok(failed(why));
        }
    }
    let (left, _) = parted(&tools, stages, &look());
    if left.is_empty() {
        output.note("this machine now has everything a setup can give");
    } else {
        output.note(&listed(
            match installs {
                Installs::ThePersonsPart => {
                    "the person's part is installed, and this machine still lacks, root's to install by `sudo bash ci/host-setup.sh`, or the person's that did not take:"
                }
                Installs::Nothing | Installs::Everything => {
                    "the setup ran, and this machine still lacks:"
                }
            },
            &left,
        ));
    }
    Ok(Left {
        lacking: left,
        failed: None,
    })
}

/// The signals a setup notes while a step held to a deadline runs, as
/// the driver's reaper hands them on: the terminal's `Ctrl-C`, a stop, a
/// hang-up.
const NOTED: [Signal; 3] = [Signal::INT, Signal::TERM, Signal::HUP];

/// A program a setup runs, and the most of the clock it may take: none
/// for root's part alone, which `sudo` asks the person at the terminal for
/// a password before.
struct Step {
    /// The program.
    program: Program,
    /// Its deadline, where it runs unattended.
    within: Option<Duration>,
}

/// Why `step` failed, where it did -- it ended with a status other than 0,
/// or ran past its deadline and was ended -- said on `output` as it starts:
/// a step a stalled network holds fails at its deadline, and the setup
/// with it, which says why in its closing lines ([`Left::failed`]) --
/// never a job that waits for ever.
///
/// # Errors
///
/// It could not be started or waited for, or the driver was asked to end.
fn ran(step: &Step, output: &Output) -> Result<Option<String>, Error> {
    let said = step.program.said();
    output.note(&format!("running {said}"));
    let exit = match step.within {
        Some(within) => {
            // A step held to a deadline runs in a group of its own, which
            // the terminal's `Ctrl-C` and a signal to the driver do not
            // reach: noted, they end its group and the setup with it,
            // never leaving an installer running on. Where the kernel will
            // not take the handlers, a signal ends the driver at once, and
            // its unit's manager what it started.
            let _ = atomos_syscall_process::process::note_signals(&NOTED);
            match step.program.run_in_place_within(within) {
                Err(overran @ crate::process::Error::Overran { .. }) => {
                    return Ok(Some(atomos_error::said(&overran)));
                }
                ended => ended?,
            }
        }
        None => step.program.run_in_place()?,
    };
    Ok((!exit.success()).then(|| format!("{said} ended with status {}", exit.status())))
}

/// What installs the release the checkout at `root` pins, where `host`
/// lacks it -- `lacked` holds the toolchain row -- and the pin names a
/// release: rustup, in the checkout, handed by name what the pin's one
/// reader read ([`atomos_toolchain_file::pin`]) -- the release, its
/// profile, every component and target. rustup installs the active
/// toolchain of `rust-toolchain.toml` without a name only from 1.28.0 on;
/// Debian 13's rustup, 1.27.1, refuses `rustup toolchain install` without
/// one (`<toolchain>...` required), so the name is given, and every rustup
/// installs the same. A pin that names none is lacking as it is, and
/// nothing installs it.
///
/// # Errors
///
/// rustup is not along `host`'s `PATH`.
fn toolchain_step(root: &Path, host: &Host, lacked: &[Missing]) -> Result<Option<Step>, Error> {
    let Pin::Release(pinned) = &host.pin else {
        return Ok(None);
    };
    if !lacked
        .iter()
        .any(|lacked| lacked.tool.kind == Kind::Toolchain)
    {
        return Ok(None);
    }
    let rustup = host
        .find("rustup")
        .ok_or(Error::Uninstalled { program: "rustup" })?;
    let named = |option: &str, values: &[String]| {
        values
            .iter()
            .map(|value| format!("--{option}={value}"))
            .collect::<Vec<_>>()
    };
    Ok(Some(Step {
        program: Program::new(rustup)
            .args([
                "toolchain",
                "install",
                pinned.release.as_str(),
                "--no-self-update",
            ])
            .args(
                pinned
                    .profile
                    .iter()
                    .map(|profile| format!("--profile={profile}")),
            )
            .args(named("component", &pinned.components))
            .args(named("target", &pinned.targets))
            // No toolchain a variable names beside the one handed by name.
            .env_remove("RUSTUP_TOOLCHAIN")
            .current_dir(root),
        within: Some(TOOLCHAIN_INSTALLED),
    }))
}

/// What a setup runs after the release, in order, to install as
/// `installs` says what `host` lacks -- `lacked` -- and the access to the
/// devices it does not offer: root's part, then each cargo program at its
/// version and each target of the pinned toolchain, under the release the
/// checkout pins.
///
/// # Errors
///
/// An installer it runs is not along `host`'s `PATH`.
fn steps(
    root: &Path,
    installs: Installs,
    host: &Host,
    lacked: &[Missing],
    offered: &[Missing],
) -> Result<Vec<Step>, Error> {
    let found = |program: &'static str| host.find(program).ok_or(Error::Uninstalled { program });
    let mut steps: Vec<Step> = Vec::new();
    if installs == Installs::Everything && lacked.iter().any(|lacked| lacked.tool.kind.by_root()) {
        // The rows it sets up: what is lacking, and the devices, whose
        // access it gives where it can.
        let names = lacked
            .iter()
            .chain(offered)
            .filter(|lacked| lacked.tool.kind.by_root() || lacked.tool.kind == Kind::Device)
            .map(|lacked| lacked.tool.name.as_str());
        steps.push(Step {
            program: Program::new(found("sudo")?)
                .arg("bash")
                .arg(root.join(HOST_SETUP))
                .args(names)
                .current_dir(root),
            within: None,
        });
    }
    for lacked in lacked.iter().filter(|lacked| {
        lacked.tool.kind == Kind::Cargo && program_lacks(&lacked.tool, host).is_some()
    }) {
        steps.push(Step {
            program: pinned(
                host,
                Program::new(found("cargo")?)
                    .args(["install", "--locked", &lacked.tool.name, "--version"])
                    .arg(lacked.tool.version.as_deref().unwrap_or_default())
                    .current_dir(root),
            ),
            within: Some(PROGRAM_INSTALLED),
        });
    }
    // The pinned toolchain's targets, the person's part too.
    for lacked in lacked
        .iter()
        .filter(|lacked| lacked.tool.kind == Kind::Target)
    {
        steps.push(Step {
            program: pinned(
                host,
                Program::new(found("rustup")?)
                    .args(["target", "add", &lacked.tool.name])
                    .current_dir(root),
            ),
            within: Some(TOOLCHAIN_INSTALLED),
        });
    }
    Ok(steps)
}

/// What a setup runs last: for each cargo program `host` has whose part
/// for the release the checkout at `root` pins is lacking -- `lacked` --
/// that part built: AFL++'s runtime, by `cargo afl config --build`.
///
/// # Errors
///
/// cargo is not along `host`'s `PATH`.
fn runtimes(root: &Path, host: &Host, lacked: &[Missing]) -> Result<Vec<Step>, Error> {
    lacked
        .iter()
        .filter(|lacked| runtime_lacks(&lacked.tool, host).is_some())
        .map(|_| {
            Ok(Step {
                program: pinned(
                    host,
                    Program::new(
                        host.find("cargo")
                            .ok_or(Error::Uninstalled { program: "cargo" })?,
                    )
                    .args(AFL_RUNTIME_BUILT)
                    .current_dir(root),
                ),
                within: Some(RUNTIME_BUILT),
            })
        })
        .collect()
}

/// `program` under the release the checkout `host` looked at pins, where
/// it names one; a pin that names none is lacking, and rustup's own choice
/// is then the one there is.
fn pinned(host: &Host, program: Program) -> Program {
    match host.pin.release() {
        Some(release) => program.under_release(release),
        None => program,
    }
}

/// Why a scheduled job could not have what it builds with.
#[derive(Debug, thiserror::Error)]
pub enum Unprovided {
    /// The setup could not run.
    #[error(transparent)]
    Setup(#[from] Error),
    /// The setup ran, and the machine still lacks something.
    #[error(
        "this machine lacks what the stage {stage} needs -- the release {pin} names, a tool of {LIST}, or root's part of it -- each said above, so the job builds nothing, with no other toolchain either"
    )]
    Lacking {
        /// The stage.
        stage: &'static str,
        /// The pin, by its file's name.
        pin: &'static str,
    },
    /// The checkout's pin names no release.
    #[error("{0}: the job builds with the release the checkout pins, and with none other")]
    Unpinned(String),
}

/// What a scheduled job builds with, provided before it builds: the person's
/// part of what `stage` needs of the list installed in the checkout at
/// `root` ([`Installs::ThePersonsPart`]), and the release that checkout
/// pins, which the job then builds under alone ([`Program::under_release`])
/// -- so that a new release of Rust, pinned by a commit, is installed by the
/// job's own next run, and a job that cannot have it builds nothing rather
/// than building with another.
///
/// # Errors
///
/// [`Unprovided`]: the list could not be read or an installer started, the
/// machine still lacks a row after the setup, or the pin names no release.
pub fn provide(
    root: &Path,
    stage: Stage,
    output: &Output,
    look: &dyn Fn() -> Host,
) -> Result<String, Unprovided> {
    // The pin first: a checkout that pins no release has nothing to install
    // or build under, and nothing runs under rustup's own choice instead.
    let pin = look().pin;
    let release = pin
        .release()
        .map(str::to_owned)
        .ok_or_else(|| Unprovided::Unpinned(pin.unnamed().unwrap_or_default()))?;
    let left = setup(root, Installs::ThePersonsPart, &[stage], output, look)?;
    if let Some(failed) = &left.failed {
        output.error(failed);
    }
    if left.failed.is_some() || !left.lacking.is_empty() {
        return Err(Unprovided::Lacking {
            stage: stage.word(),
            pin: crate::toolchain::PIN,
        });
    }
    Ok(release)
}

/// `docs/host-tools.md`, written from the list.
#[must_use]
pub fn page(tools: &[Tool]) -> String {
    let mut page = String::from(
        "<!-- @generated by `cargo xtask generate host-tools` from ci/tools.tsv \
         (decision 0200); never edited by hand. -->\n\n\
         # The host's tools\n\n\
         Everything a machine needs to develop and test atomos, from the one list \
         [`ci/tools.tsv`](../ci/tools.tsv). On a Debian 13 machine, with Git, a C \
         compiler and rustup:\n\n\
         ```sh\n\
         sudo apt install git build-essential rustup\n\
         cargo xtask setup\n\
         ```\n\n\
         `cargo xtask setup` installs what the machine lacks: the release of Rust \
         `rust-toolchain.toml` pins, handed to rustup by name with what that file names, \
         the packages, Vale, ProVerif, \
         the devices' access and the settings through `ci/host-setup.sh`, as root, \
         the one part that needs it, and the programs cargo installs as the person, \
         at the versions pinned below, each with what it builds for the pinned \
         release; and it writes the fold's merge drivers into the repository's \
         configuration ([the CI](ci.md#folding-a-batch)). The scheduled jobs install the \
         person's part themselves before they build, and build under the pinned release \
         alone (`atomos_ci::tools::provide`). `cargo xtask setup --check` only says what is \
         missing, and fails naming in its last lines what fails it -- the drivers only \
         where `--for` names no stage, since Git runs them where it merges in the \
         checkout, which no stage does. `--for` names the stages or groups to set up for -- `--for package` \
         what building and packaging atomos needs, as the README does -- and none, \
         every stage. Every run of `cargo xtask ci` looks first at what its stages need, \
         and starts no job on a machine that lacks any of it. A device, or memory, only the \
         machine can offer is said by the setup, and the stages that need it do not \
         start without it.\n\n",
    );
    let named = |word| words(&group(word).unwrap_or_default());
    let _ = writeln!(
        page,
        "The stages are named as `cargo xtask ci --list` names them, or by a group: \
         `all`, every stage; `compile`, every stage that compiles; `workspace`, those \
         that compile every crate, the atomos Desktop's among them -- {}; `tests`, \
         those that run the crates' tests -- {}; `by-hand`, none: a tool of a measurement \
         done by hand, which `sudo bash ci/host-setup.sh` installs with every row and no \
         run asks for.",
        named("workspace"),
        named("tests"),
    );
    for kind in Kind::ALL {
        let rows: Vec<&Tool> = tools.iter().filter(|tool| tool.kind == kind).collect();
        if rows.is_empty() {
            continue;
        }
        let heading = match kind {
            Kind::Package => "Debian's packages",
            Kind::Cargo => "Programs cargo installs",
            Kind::Program => "Programs a script installs",
            Kind::Device => "Devices",
            Kind::Setting => "Settings",
            Kind::Target => "Targets of the pinned toolchain",
            Kind::Memory => "Memory",
            Kind::Toolchain => "The toolchain",
        };
        let _ = write!(
            page,
            "\n## {heading}\n\n| Name | Version | Stages | Why |\n| --- | --- | --- | --- |\n"
        );
        for tool in rows {
            let _ = writeln!(
                page,
                "| `{}` | {} | {} | {} |",
                tool.name,
                tool.version.as_deref().unwrap_or(match kind {
                    Kind::Package => "Debian 13's",
                    Kind::Target => "the pin's",
                    Kind::Toolchain => "`rust-toolchain.toml`'s",
                    _ => "--",
                }),
                tool.written.replace(',', ", "),
                tool.why.replace('|', "\\|"),
            );
        }
    }
    page
}

/// How many ids the build sandbox maps besides the person's own: 1 to
/// 65,535, `atomos_engine::sandbox::subordinate::MAPPED`.
const MAPPED: u64 = 65_535;

/// What the build sandbox lacks of the person's subordinate ids, read as
/// `newuidmap` and `newgidmap` read them (`atomos_accounts::subid`, the one
/// reader of subuid(5) and subgid(5)): a range of [`MAPPED`] ids of each
/// kind, by the person's name or user id, in any base, run on across
/// lines. Where `/etc/nsswitch.conf` names a library for `subid:` -- SSSD's
/// for a directory's ranges -- the programs ask it and not the files, and
/// what it grants is theirs to say when a build asks: nothing is lacking
/// here.
fn subordinate_ids(host: &Host) -> Option<String> {
    let source = subid::source(&host.nsswitch);
    if let subid::Source::Module(_) = source {
        return None;
    }
    let accounts: Vec<_> = atomos_accounts::passwd::entries(&host.passwd).collect();
    let uid_of = |name: &str| {
        accounts
            .iter()
            .find(|entry| entry.name == name)
            .map(|entry| entry.uid)
    };
    let owner = subid::Owner {
        name: Some(host.user.as_str()),
        uid: uid_of(&host.user).unwrap_or(u32::MAX),
    };
    let granted = |text: &str| {
        let ranges = subid::Ranges::read(text);
        ranges
            .owned(owner, &uid_of)
            .any(|range| ranges.grants(owner, &uid_of, range.first, MAPPED))
    };
    (!(granted(&host.subordinate.0) && granted(&host.subordinate.1))).then(|| {
        format!(
            "no range of {MAPPED} subordinate IDs for {:?} in {} and {}, read from {source}",
            host.user,
            subid::SUBUID,
            subid::SUBGID
        )
    })
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: Apache-2.0

//! The one reader of the list of what a machine needs to develop and test
//! atomos, `ci/tools.tsv` (the owner, 2026-12-20; decision 0200): every
//! Debian package, every program installed by cargo or a script of the
//! repository's own, every device, every setting and the memory the
//! machine must have, each with the stages that need it and why.
//!
//! It lies here, beneath the CI's driver, so that a rule of the stages
//! reads the list as the driver does: the pins the tree writes into
//! `ci/pins.tsv` are derived from its rows ([`crate::pins`], C-PINS-1),
//! and the driver's preflight, its setup and its page read the same rows
//! (`atomos_ci::tools`). The stages a row names are the driver's to read:
//! the reader hands each word of the column to the caller's reading of it,
//! so that one reader holds the form and the driver's pipeline its stages.
//!
//! A row is six fields, tab-separated: its kind, its name, its version or
//! `-` -- a cargo program's and a script's program's always pinned, a
//! Debian package's pinned where its version moves what a stage judges (a
//! Debian version, kept verbatim, which the package must be installed at,
//! read as one by the driver, `atomos_ci::tools::read`), no other kind's
//! -- the stages that need it -- stage names, `all`, `compile` for every
//! stage that compiles, `workspace` for those that compile every crate,
//! the atomos Desktop's among them, `tests` for the stages that run the
//! tests of crates, and `by-hand` for none: a tool of a measurement done by
//! hand, which `ci/host-setup.sh` installs with every row and no preflight
//! asks for -- comma-separated, the file that starts or uses it, which the
//! lists' rule C-LISTS-3 holds to the tree and nothing here reads, and why;
//! before the reason, a row whose program one crate alone starts names its
//! owned spellings in keyed columns, `owner:`, `spellings:`, `through:` and
//! `unreached:`, which the reader keeps, as written, for the rule over the
//! owned spellings (C-SPELLINGS-1, [`crate::spellings`]).

use atomos_tsv::declaration::{self, Column, Declaration};

/// This reader's own source, as a program was built from it: the schedule's
/// program reads a checkout's list with it, and so says whether a
/// checkout's reader is the one it was built from
/// (`atomos_ci::schedule::CODE`). It reaches no other module of the crate.
pub const SOURCE: &[u8] = include_bytes!("tools.rs");

/// The list, from the repository's root.
pub const LIST: &str = "ci/tools.tsv";

/// The script that installs what needs root.
pub const HOST_SETUP: &str = "ci/host-setup.sh";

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

/// The settings `ci/host-setup.sh` makes, by the names the list gives them.
pub const SETTINGS: [&str; 7] = [
    "subordinate-ids",
    "pipewire-session",
    "perf-events",
    "dirty-ceiling",
    "ptrace-scope",
    "flakes-file-systems",
    "render-node",
];

/// The one row of memory the list may name: the room for the biggest single
/// guest a tier boots beside what the host keeps (the driver's
/// `admission::room::Kept::least`).
pub const GUESTS: &str = "guests";

/// The cargo packages whose program is named otherwise, each with that
/// program: `cargo install bindgen-cli` installs `bindgen`.
pub const PROGRAMS: [(&str, &str); 1] = [("bindgen-cli", "bindgen")];

/// A row of the list, the stages that need it read by the caller's reading
/// of the column's words into `S` ([`read`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool<S> {
    /// What it is.
    pub kind: Kind,
    /// Its name: a package's, a program's, a device's path, a setting's.
    pub name: String,
    /// The version pinned, where one is.
    pub version: Option<String>,
    /// The stages that need it, each once, in the order the column names
    /// them.
    pub stages: Vec<S>,
    /// The stages as the list writes them.
    pub written: String,
    /// The file that uses it, as the list writes it: a path, and the word
    /// it names there in parentheses where it names one.
    pub used_by: String,
    /// Why it is needed.
    pub why: String,
    /// The row's line, from one.
    pub line: usize,
    /// The row's keyed columns, as written (`owner: atomos-testkit`): the
    /// owned spellings' columns, the rule over them's to read
    /// (C-SPELLINGS-1).
    pub keyed: Vec<String>,
}

impl<S> Tool<S> {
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
                atomos_toolchain_file::PIN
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

/// The columns of a row of the list, as its header declares them: `used
/// by`, the file that starts or uses the tool, which the lists' rule
/// C-LISTS-3 holds to the tree (`# subjects:`) and nothing here reads; and
/// a program's spellings that one crate alone writes -- its owner, the
/// spellings, the owner's function every other place starts it through,
/// and why no construction reaches them --, which the rule over the owned
/// spellings reads (C-SPELLINGS-1).
pub const COLUMNS: [&str; 10] = [
    "kind",
    "name",
    "version",
    "stages",
    "used by",
    "[owner:]",
    "[spellings:]",
    "[through:]",
    "[unreached:]",
    "why",
];

/// The declaration a row of the list is read by: its [`COLUMNS`], each as
/// `# columns:` writes it.
fn declaration() -> Declaration {
    Declaration {
        kind: declaration::Kind::Data,
        columns: COLUMNS
            .iter()
            .map(|column| {
                column
                    .strip_prefix('[')
                    .and_then(|keyed| keyed.strip_suffix(":]"))
                    .map_or_else(
                        || Column::Named((*column).to_owned()),
                        |key| Column::Keyed(key.to_owned()),
                    )
            })
            .collect(),
        whole: None,
        // What `used by` names is the lists' rule's to resolve, never the
        // reading of a row's.
        subjects: Vec::new(),
    }
}

/// Whether the list `text`'s header declares the [`COLUMNS`] a row is read
/// by, and none other.
///
/// # Errors
///
/// [`atomos_tsv::Undeclared`]: the header is no declaration, or declares
/// other columns.
pub fn declared(text: &str) -> Result<(), atomos_tsv::Undeclared> {
    atomos_tsv::list::declaration(text, &COLUMNS).map(|_| ())
}

/// How the caller reads one comma-separated word of a row's stages: the
/// stages it names, or why it names none the caller knows.
pub type Stages<'a, S> = &'a dyn Fn(&str) -> Result<Vec<S>, String>;

/// The list's text read: its rows, in order, each word of a row's stages
/// read by `stages` and each stage it names kept once, its keyed columns
/// kept as written. A line that starts with `#` and a blank line are no
/// row.
///
/// # Errors
///
/// The first row out of the form: a column missing, empty or one too many,
/// an unknown kind, setting or toolchain, a debt's or a grant's column, a
/// stage `stages` refuses, a cargo program or a program without a version,
/// a row of another kind than those and a package with one, a name twice.
/// A package's version is kept as written: the driver holds it to Debian's
/// form.
pub fn read<S: PartialEq>(text: &str, stages: Stages<'_, S>) -> Result<Vec<Tool<S>>, Malformed> {
    let (rows, misread) = atomos_tsv::list::rows(text, &declaration());
    let first_misread = misread.first().map(|(line, why)| Malformed {
        line: *line,
        why: atomos_error::said(why),
    });
    let mut tools: Vec<Tool<S>> = Vec::new();
    for row in rows {
        if let Some(misread) = first_misread
            .as_ref()
            .filter(|misread| misread.line < row.line)
        {
            return Err(misread.clone());
        }
        let wrong = |why: String| Malformed {
            line: row.line,
            why,
        };
        // The declaration names five columns before the reason, so a row
        // read by it has each.
        let mut named = row.named();
        let mut column = || named.next().unwrap_or_default();
        let (kind, name, version, written, used_by) =
            (column(), column(), column(), column(), column());
        let why = &row.why;
        let kind = Kind::ALL
            .into_iter()
            .find(|known| known.word() == kind)
            .ok_or_else(|| wrong(format!("unknown kind {kind:?}")))?;
        if row.until.is_some() || row.ended_by.is_some() || row.granted.is_some() {
            return Err(wrong(
                "a tool's row is owed nothing: take its `until:`, `row:` and `granted:` off"
                    .to_owned(),
            ));
        }
        let version = (version != "-").then(|| version.to_owned());
        // A cargo program and a script's program are always pinned, a
        // Debian package where its row pins it, nothing else ever.
        match (kind, &version) {
            (Kind::Cargo | Kind::Program, None) => {
                return Err(wrong(format!("a {} row names its version", kind.word())));
            }
            (Kind::Cargo | Kind::Program | Kind::Package, Some(_)) | (_, None) => {}
            (_, Some(_)) => {
                return Err(wrong(format!(
                    "a {} row names no version, but -",
                    kind.word()
                )));
            }
        }
        if kind == Kind::Setting && !SETTINGS.contains(&name) {
            return Err(wrong(format!("unknown setting {name:?}")));
        }
        if kind == Kind::Memory && name != GUESTS {
            return Err(wrong(format!("unknown memory {name:?}, not {GUESTS:?}")));
        }
        if kind == Kind::Toolchain && !TOOLCHAINS.contains(&name) {
            return Err(wrong(format!("unknown toolchain {name:?}")));
        }
        let mut needed: Vec<S> = Vec::new();
        for word in written.split(',') {
            for stage in stages(word).map_err(wrong)? {
                if !needed.contains(&stage) {
                    needed.push(stage);
                }
            }
        }
        if tools
            .iter()
            .any(|tool| tool.kind == kind && tool.name == name)
        {
            return Err(wrong(format!("{} {name} is listed twice", kind.word())));
        }
        tools.push(Tool {
            kind,
            name: name.to_owned(),
            version,
            stages: needed,
            written: written.to_owned(),
            used_by: used_by.to_owned(),
            why: why.clone(),
            line: row.line,
            keyed: row.keyed.clone(),
        });
    }
    first_misread.map_or(Ok(tools), Err)
}

#[cfg(test)]
mod tests {
    use super::{Kind, Malformed, Tool, read};

    /// The list `text`, read with each word of a row's stages kept as it is
    /// written: the reading of a caller that knows no stage.
    fn tool_rows(text: &str) -> Result<Vec<Tool<String>>, Malformed> {
        read(text, &|word| Ok(vec![word.to_owned()]))
    }

    /// The list `text`, read as [`tool_rows`] reads it, or what refuses it.
    fn said_rows(text: &str) -> Result<Vec<Tool<String>>, String> {
        tool_rows(text).map_err(|error| atomos_error::said(&error))
    }

    /// Verifies: REQ-CI-382. Technique: partition (one row of each way a row is
    /// out of the form, and a list with none). Oracle: specification
    /// (CONTRIBUTING §10: a list's row is refused at its line, saying why).
    #[test]
    fn a_row_out_of_the_form_is_named_by_its_line() {
        assert_eq!(
            said_rows("package\tgit\n"),
            Err(
                "ci/tools.tsv, line 1: has no column `version`, which its list declares: write it, \
                 a tab before it"
                    .to_owned()
            )
        );
        assert_eq!(
            said_rows("tool\tgit\t-\tall\tci/host-setup.sh\twhy\n"),
            Err("ci/tools.tsv, line 1: unknown kind \"tool\"".to_owned())
        );
        assert_eq!(
            said_rows("package\t\t-\tall\tci/host-setup.sh\twhy\n"),
            Err(
                "ci/tools.tsv, line 1: has an empty column: separate its columns by one tab each"
                    .to_owned()
            )
        );
        assert_eq!(
            said_rows("tool\tgit\t-\tall\tci/host-setup.sh\twhy\npackage\tgit\n"),
            Err("ci/tools.tsv, line 1: unknown kind \"tool\"".to_owned()),
            "a row's own fault before a later row out of the form"
        );
        assert_eq!(
            said_rows("package\tgit\n\ntool\tgit\t-\tall\tci/host-setup.sh\twhy\n"),
            Err(
                "ci/tools.tsv, line 1: has no column `version`, which its list declares: write it, \
                 a tab before it"
                    .to_owned()
            ),
            "a row out of the form before a later row's own fault"
        );
        assert_eq!(
            said_rows("package\tgit\t-\tall\tci/host-setup.sh\tuntil: 2027-01-01\twhy\n"),
            Err(
                "ci/tools.tsv, line 1: a tool's row is owed nothing: take its `until:`, `row:` \
                 and `granted:` off"
                    .to_owned()
            )
        );
        for debt in ["row: M0.1", "granted: x"] {
            assert!(
                tool_rows(&format!(
                    "package\tgit\t-\tall\tci/host-setup.sh\t{debt}\twhy\n"
                ))
                .is_err(),
                "{debt}"
            );
        }
        assert_eq!(
            said_rows("cargo\tcargo-deny\t-\tdeps\tci/host-setup.sh\twhy\n"),
            Err("ci/tools.tsv, line 1: a cargo row names its version".to_owned())
        );
        assert_eq!(
            said_rows("setting\tdirty-ceiling\t1\teffect\tci/host-setup.sh\twhy\n"),
            Err("ci/tools.tsv, line 1: a setting row names no version, but -".to_owned())
        );
        assert_eq!(
            said_rows("setting\tswap\t-\tall\tci/host-setup.sh\twhy\n"),
            Err("ci/tools.tsv, line 1: unknown setting \"swap\"".to_owned())
        );
        assert_eq!(
            said_rows("memory\tswap\t-\tall\tci/host-setup.sh\twhy\n"),
            Err("ci/tools.tsv, line 1: unknown memory \"swap\", not \"guests\"".to_owned())
        );
        assert_eq!(
            said_rows("toolchain\tgcc\t-\tall\tci/host-setup.sh\twhy\n"),
            Err("ci/tools.tsv, line 1: unknown toolchain \"gcc\"".to_owned())
        );
        assert_eq!(
            said_rows(
                "package\tgit\t-\tall\tci/host-setup.sh\twhy\npackage\tgit\t-\tdocs\tci/host-setup.sh\twhy\n"
            ),
            Err("ci/tools.tsv, line 2: package git is listed twice".to_owned())
        );
        assert_eq!(said_rows(""), Ok(Vec::new()));
        assert!(matches!(tool_rows("x"), Err(Malformed { line: 1, .. })));
    }

    /// Verifies: REQ-CI-382. Technique: partition (a stage word the caller
    /// refuses, and one named twice). Oracle: specification (each stage a row
    /// names is kept once; a word the caller cannot read refuses the row at its
    /// line).
    #[test]
    fn the_caller_reads_the_stages_and_each_is_kept_once() {
        let refusing = |word: &str| -> Result<Vec<String>, String> {
            if word == "lnt" {
                Err(format!("unknown stage: {word}"))
            } else {
                Ok(vec![word.to_owned(), "docs".to_owned()])
            }
        };
        let said = read("package\tgit\t-\tlnt\tci/host-setup.sh\twhy\n", &refusing)
            .map_err(|error| atomos_error::said(&error));
        assert_eq!(
            said,
            Err("ci/tools.tsv, line 1: unknown stage: lnt".to_owned())
        );
        let tools = read(
            "package\tgit\t-\tlint,docs,lint\tci/host-setup.sh\tthe tree\n",
            &refusing,
        )
        .expect("read");
        assert_eq!(tools[0].stages, ["lint", "docs"]);
        assert_eq!(tools[0].written, "lint,docs,lint");
        assert_eq!(tools[0].used_by, "ci/host-setup.sh");
        assert_eq!(tools[0].why, "the tree");
        assert_eq!((tools[0].line, tools[0].keyed.len()), (1, 0));
        // The owned spellings' columns are kept as written, the rule over
        // them's to read.
        let tools = tool_rows(
            "# a comment\n\npackage\tfixture-tools\t-\ttests\tci/host-setup.sh\t\
             owner: atomos-alpha\tspellings: command fixture-tool run\t\
             through: atomos_alpha::run\tunreached: a script\tthe fixture's programs\n",
        )
        .expect("read");
        assert_eq!(
            (
                tools[0].line,
                tools[0].keyed.as_slice(),
                tools[0].why.as_str()
            ),
            (
                3,
                [
                    "owner: atomos-alpha".to_owned(),
                    "spellings: command fixture-tool run".to_owned(),
                    "through: atomos_alpha::run".to_owned(),
                    "unreached: a script".to_owned(),
                ]
                .as_slice(),
                "the fixture's programs"
            )
        );
    }

    /// Verifies: REQ-CI-381. Technique: exhaustive (every kind). Oracle:
    /// specification (how a person has each kind of row, which root installs,
    /// and the program a cargo package is looked for as).
    #[test]
    fn each_kind_says_how_it_is_had_and_who_installs_it() {
        let tools = said_rows(
            "toolchain\trust\t-\tall\tCargo.toml\tthe compiler\n\
             package\tgit\t-\tall\tci/host-setup.sh\tthe tree\n\
             cargo\tcargo-deny\t0.20.2\tdeps\tci/host-setup.sh\tlicences\n\
             cargo\tbindgen-cli\t0.73.2\tdeps\tci/host-setup.sh\tbindings\n\
             program\tvale\t3.31.0\tdocs\tci/install-vale.sh\tthe style\n\
             device\t/dev/kvm\t-\teffect\tci/host-setup.sh\tguests\n\
             setting\tperf-events\t-\tbench\tci/host-setup.sh\tcounters\n\
             target\tx86_64-unknown-linux-gnuasan\t-\tsanitizers\tci/host-setup.sh\tASan\n\
             memory\tguests\t-\teffect\tci/host-setup.sh\tthe biggest guest\n",
        )
        .expect("read");
        let said: Vec<(Kind, String, bool, &str)> = tools
            .iter()
            .map(|tool| {
                (
                    tool.kind,
                    tool.install(),
                    tool.kind.by_root(),
                    tool.program(),
                )
            })
            .collect();
        let root = "sudo bash ci/host-setup.sh".to_owned();
        let offered = "the machine has to offer it: no setup can".to_owned();
        assert_eq!(
            said,
            [
                (
                    Kind::Toolchain,
                    "cargo xtask setup, which hands rustup the release rust-toolchain.toml names \
                     by name, with what it names besides"
                        .to_owned(),
                    false,
                    "rust"
                ),
                (Kind::Package, root.clone(), true, "git"),
                (
                    Kind::Cargo,
                    "cargo install --locked cargo-deny --version 0.20.2".to_owned(),
                    false,
                    "cargo-deny"
                ),
                (
                    Kind::Cargo,
                    "cargo install --locked bindgen-cli --version 0.73.2".to_owned(),
                    false,
                    "bindgen"
                ),
                (Kind::Program, root.clone(), true, "vale"),
                (Kind::Device, offered.clone(), false, "/dev/kvm"),
                (Kind::Setting, root, true, "perf-events"),
                (
                    Kind::Target,
                    "rustup target add x86_64-unknown-linux-gnuasan".to_owned(),
                    false,
                    "x86_64-unknown-linux-gnuasan"
                ),
                (Kind::Memory, offered, false, "guests"),
            ]
        );
        for kind in Kind::ALL {
            assert_ne!(kind.word(), "");
        }
        assert_eq!(tools[2].version.as_deref(), Some("0.20.2"));
        assert_eq!(tools[1].version, None);
    }
}

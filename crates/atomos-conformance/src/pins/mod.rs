// SPDX-License-Identifier: Apache-2.0

//! C-PINS-1 (§2): the tree's pins in one file, `ci/pins.tsv`, written by
//! `cargo xtask build generated pins` from the files that pin them, and held to
//! them.
//!
//! Class P, positive: the file held to what its sources say, row by row. A
//! build machine installs a tree's pins before any stage of it runs -- the
//! toolchain rustup installs, the programs cargo installs, Vale, and the
//! index entries of the releases adopted code is judged by, which the
//! advisory snapshot keeps -- and reads them on a computer that runs no
//! cargo (the coordination's VM tools, archreview-r128-8). So the tree
//! carries them in one generated file, each word in a form the tools can
//! trust, derived here by the one reader of each source:
//!
//! - `toolchain`: the release `rust-toolchain.toml` pins, with its profile
//!   and components, by the workspace's one reader of the pin
//!   (`atomos_toolchain_file::pin`);
//! - `cargo`: each program cargo installs, at the version its row of
//!   `ci/tools.tsv` pins, by the list's one reader ([`crate::tools`]);
//! - `vale`: Vale's release, address and SHA-256, as its installer
//!   `ci/install-vale.sh` pins them ([`vale::read`]), where the list pins
//!   Vale -- the release the installer pins the one the list's row says;
//! - `adopted`: each crates.io release an adopted crate follows -- of one
//!   followed at a Git commit, the release published nearest below it --
//!   with its `.crate`'s SHA-256, as the crates' manifests declare them
//!   ([`crate::origin::adoptions`]) and as the register of adopted code
//!   derives its rows (`Upstream::released`), every crate's manifest
//!   wherever it lies beneath `crates/`, as the crates' rules find it.
//!
//! [`listed`] writes the file, which `cargo xtask build generated pins` writes
//! and stage 2 compares (`--check`); the rule holds the tree's file to it
//! in stage 1, so that a pin changed without the file written again is
//! found before any machine reads the file: a row that differs, is not
//! there or is one too many, at its line, and a file that is not there,
//! each naming the command. Its head is the command's, and what matters of
//! it is held by the rules of generated files and of the lists: its mark
//! (C-GENERATED-1) and its declaration (C-LISTS-1). A word out of its form,
//! a source that does not read and a Vale whose release the installer and
//! the list say apart are found at the source. A tree that holds neither
//! the toolchain's pin nor the list of tools pins nothing, and needs no
//! file -- though `cargo xtask build generated pins` writes one for it all the
//! same, of the adopted crates' releases where it has any.
//!
//! What it does not hold: which programs a machine may install for a tree,
//! and from where -- the reader's to judge, as it reads the file's words as
//! data.

pub mod vale;

use crate::tools::{self, Kind};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-PINS-1";

/// The file, from the repository's root.
pub const LIST: &str = "ci/pins.tsv";

/// The command that writes it.
pub const GENERATOR: &str = "cargo xtask build generated pins";

/// What the pins are written from, as Git's pathspecs name them: the
/// toolchain's pin, the list of the host's tools, Vale's installer, and
/// every manifest beneath `crates/`, at any depth, and nothing else of it
/// (the crates' own read of them, as [`crate::manifests`] finds them).
/// `cargo xtask build generated pins` reads the working tree by them, and each
/// lies under a place the rule reads.
pub const PINNED_FROM: [&str; 4] = [
    crate::commits::PIN,
    tools::LIST,
    vale::SCRIPT,
    crate::lists::MANIFESTS,
];

/// Where [`PINNED_FROM`]'s manifests lie, as a place of the tree a rule
/// reads: a place is a path and what lies beneath it ([`Tree::under`]),
/// never a glob, so the rule is handed every file of `crates/` and reads
/// the crates' manifests of them.
const CRATES: &str = "crates/";

/// The places the rule reads: the pins' sources and the file.
const PLACES: &[&str] = &[PINNED_FROM[0], PINNED_FROM[1], PINNED_FROM[2], CRATES, LIST];

/// The name of the toolchain's row: Rust's, the one toolchain a list's row
/// names.
const TOOLCHAIN: &str = tools::TOOLCHAINS[0];

/// The program a row of the list pins that its installer's pin is read
/// for.
const VALE: &str = "vale";

/// The form of a version, as a sentence says it.
const VERSION_FORM: &str = "three numbers apart by dots, 1.2.3";

/// The form of a name.
const NAME_FORM: &str = "a name of at most 64 lowercase letters, digits, - and _, beginning with \
                         a letter or a digit";

/// The form of a SHA-256.
const CHECKSUM_FORM: &str = "a SHA-256 in 64 lowercase hexadecimal digits";

/// The form of an address.
const URL_FORM: &str = "an https address of letters, digits and -._~/:, ${VERSION} its one \
                        expansion";

/// Whether `word` is a version: three numbers apart by dots.
fn is_version(word: &str) -> bool {
    word.split('.').count() == 3
        && word
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Whether `word` is a name: at most 64 lowercase letters, digits, `-` and
/// `_`, the first a letter or a digit.
fn is_name(word: &str) -> bool {
    word.len() <= 64
        && word
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && word.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}

/// Whether `word` is a SHA-256 in lowercase hexadecimal digits.
fn is_checksum(word: &str) -> bool {
    word.len() == 64
        && word
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether `url` is an https address of the characters a release's address
/// needs and a shell or a unit's command line expands nothing of -- letters,
/// digits and `-._~/:` -- its host's first a letter or a digit, and
/// [`vale::EXPANDED`] its one expansion, the one `$` a word of the pins
/// holds.
fn is_url(url: &str) -> bool {
    url.strip_prefix("https://").is_some_and(|rest| {
        let bare = rest.replace(vale::EXPANDED, "0");
        bare.bytes()
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric())
            && bare
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~/:".contains(&byte))
    })
}

/// A column of a row the file may have, `<key>: <value>`, in the order
/// the file declares them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    /// The toolchain's profile.
    Profile,
    /// The toolchain's components, comma-separated.
    Components,
    /// The address a program's archive is fetched from.
    Url,
    /// A SHA-256: of a program's archive, or of a release's `.crate`.
    Checksum,
}

impl Key {
    /// Its word, before the colon.
    fn word(self) -> &'static str {
        match self {
            Self::Profile => "profile",
            Self::Components => "components",
            Self::Url => "url",
            Self::Checksum => "checksum",
        }
    }

    /// Why `value` is no value of it, where it is none.
    fn refused(self, value: &str) -> Option<&'static str> {
        let held = match self {
            Self::Profile => is_name(value),
            Self::Components => value.split(',').all(is_name),
            Self::Url => is_url(value),
            Self::Checksum => is_checksum(value),
        };
        (!held).then_some(match self {
            Self::Profile | Self::Components => NAME_FORM,
            Self::Url => URL_FORM,
            Self::Checksum => CHECKSUM_FORM,
        })
    }
}

/// A row of the file, and the source it is derived from.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pin {
    /// The file it is read from, from the repository's root.
    from: String,
    /// What it pins: `toolchain`, `cargo`, `vale`, `adopted`.
    kind: &'static str,
    /// The toolchain's, the program's or the crate's name.
    name: String,
    /// The release, or the version.
    version: String,
    /// Its other columns, in [`Key`]'s order.
    keyed: Vec<(Key, String)>,
}

impl Pin {
    /// The row, as the file writes it.
    fn row(&self) -> String {
        let mut row = format!("{}\t{}\t{}", self.kind, self.name, self.version);
        for (key, value) in &self.keyed {
            row.push('\t');
            row.push_str(key.word());
            row.push_str(": ");
            row.push_str(value);
        }
        row
    }

    /// The finding of its first word out of its form, at its source,
    /// where one is.
    fn refused(&self) -> Option<Finding> {
        let mut words = vec![
            (
                "name",
                self.name.as_str(),
                (!is_name(&self.name)).then_some(NAME_FORM),
            ),
            (
                "version",
                self.version.as_str(),
                (!is_version(&self.version)).then_some(VERSION_FORM),
            ),
        ];
        words.extend(
            self.keyed
                .iter()
                .map(|(key, value)| (key.word(), value.as_str(), key.refused(value))),
        );
        let (column, value, form) = words
            .into_iter()
            .find_map(|(column, value, form)| form.map(|form| (column, value, form)))?;
        Some(finding(
            &self.from,
            0,
            format!(
                "the {} pin {}'s {column} is {value:?}, not {form}: the build machines read the \
                 pins' words as data, and trust no other",
                self.kind, self.name
            ),
        ))
    }
}

/// A finding of the rule at `path`, line `line`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// The text of `path` in `tree`, where it is there.
fn text(tree: &Tree, path: &str) -> Option<String> {
    tree.file(path)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
}

/// The toolchain's row, from the pin of `tree`, where it has one.
fn toolchain(tree: &Tree, found: &mut Vec<Finding>) -> Option<Pin> {
    let text = text(tree, crate::commits::PIN)?;
    match atomos_toolchain_file::pin(&text) {
        Ok(pinned) => {
            let mut keyed = Vec::new();
            if let Some(profile) = pinned.profile {
                keyed.push((Key::Profile, profile));
            }
            if !pinned.components.is_empty() {
                keyed.push((Key::Components, pinned.components.join(",")));
            }
            Some(Pin {
                from: crate::commits::PIN.to_owned(),
                kind: Kind::Toolchain.word(),
                name: TOOLCHAIN.to_owned(),
                version: pinned.release,
                keyed,
            })
        }
        Err(refused) => {
            found.push(finding(
                crate::commits::PIN,
                0,
                format!(
                    "pins no toolchain the pins can name: {}",
                    atomos_error::said(&refused)
                ),
            ));
            None
        }
    }
}

/// The rows of the programs the list of tools of `tree` pins, where it has
/// one: each cargo program, in the list's order, and Vale as its installer
/// pins it, where the list pins Vale.
fn programs(tree: &Tree, found: &mut Vec<Finding>) -> Vec<Pin> {
    let Some(text) = text(tree, tools::LIST) else {
        return Vec::new();
    };
    // The stages a row names are the driver's: kept as written.
    let rows = match tools::read(&text, &|word| Ok(vec![word.to_owned()])) {
        Ok(rows) => rows,
        Err(refused) => {
            found.push(finding(
                tools::LIST,
                refused.line,
                atomos_error::said(&refused),
            ));
            return Vec::new();
        }
    };
    let mut pins: Vec<Pin> = rows
        .iter()
        .filter(|row| row.kind == Kind::Cargo)
        .map(|row| Pin {
            from: tools::LIST.to_owned(),
            kind: Kind::Cargo.word(),
            name: row.name.clone(),
            version: row.version.clone().unwrap_or_default(),
            keyed: Vec::new(),
        })
        .collect();
    let listed = rows
        .iter()
        .find(|row| row.kind == Kind::Program && row.name == VALE)
        .and_then(|row| row.version.as_deref());
    if let Some(listed) = listed {
        pins.extend(installed(tree, listed, found));
    }
    pins
}

/// Vale's row, as its installer in `tree` pins it, the release the list
/// pins `listed`.
fn installed(tree: &Tree, listed: &str, found: &mut Vec<Finding>) -> Option<Pin> {
    let Some(script) = text(tree, vale::SCRIPT) else {
        found.push(finding(
            vale::SCRIPT,
            0,
            format!(
                "is not there, and {} pins {VALE} {listed}, which it installs",
                tools::LIST
            ),
        ));
        return None;
    };
    let pinned = match vale::read(&script) {
        Ok(pinned) => pinned,
        Err(refused) => {
            found.push(finding(vale::SCRIPT, 0, atomos_error::said(&refused)));
            return None;
        }
    };
    if pinned.version != listed {
        found.push(finding(
            vale::SCRIPT,
            0,
            format!(
                "pins {VALE} {}, and {} pins {VALE} {listed}: one release is pinned, in both",
                pinned.version,
                tools::LIST
            ),
        ));
        return None;
    }
    Some(Pin {
        from: vale::SCRIPT.to_owned(),
        kind: VALE,
        name: VALE.to_owned(),
        version: pinned.version,
        keyed: vec![(Key::Url, pinned.url), (Key::Checksum, pinned.checksum)],
    })
}

/// The rows of the crates.io releases the adopted crates of `tree` are
/// judged by -- the release followed, or the one published below the
/// commit followed -- each once, by name, version and checksum.
fn adopted(tree: &Tree, found: &mut Vec<Finding>) -> Vec<Pin> {
    let manifests: Vec<(&str, String)> = crate::manifests::crate_manifests(tree)
        .into_iter()
        .map(|path| (path, text(tree, path).unwrap_or_default()))
        .collect();
    let adoptions =
        match crate::origin::adoptions(manifests.iter().map(|(path, text)| (*path, text.as_str())))
        {
            Ok(adoptions) => adoptions,
            Err(refused) => {
                found.push(finding(&refused.manifest, 0, atomos_error::said(&refused)));
                return Vec::new();
            }
        };
    // The release each upstream's lock names, as the register of adopted
    // code derives its rows: a crates.io upstream's followed, a Git
    // upstream's published below its commit; a Git upstream that publishes
    // nothing has none.
    let mut pins: Vec<Pin> = adoptions
        .into_iter()
        .filter_map(|adoption| {
            let upstream = &adoption.upstream;
            let (release, checksum) = upstream.released()?;
            Some(Pin {
                from: format!("{}/Cargo.toml", adoption.directory),
                kind: "adopted",
                name: upstream.name().to_owned(),
                version: release.to_owned(),
                keyed: vec![(Key::Checksum, checksum.to_owned())],
            })
        })
        .collect();
    pins.sort_by_key(Pin::row);
    pins.dedup_by_key(|pin| pin.row());
    pins
}

/// The file's head: what writes it, from what, what it holds and who reads
/// it, and its declaration.
fn head() -> String {
    format!(
        "# @generated by `{GENERATOR}` from {},\n\
         # {}, {} and the adopted crates' manifests:\n\
         # never edited by hand. The tree's pins, which a build machine\n\
         # installs before any stage of it runs, a row each: the toolchain\n\
         # rustup installs, with its profile and components; each program cargo\n\
         # installs, at its version; Vale, at its release's address -- as its\n\
         # installer writes it, ${{VERSION}} unexpanded -- and SHA-256; and each\n\
         # crates.io release adopted code follows (of code followed at a Git\n\
         # commit, the release published below it), with its .crate's SHA-256.\n\
         # The coordination's VM tools read a tree's pins from this file alone.\n\
         # Every word is a version (three numbers apart by dots), a name\n\
         # ([a-z0-9][a-z0-9_-]{{0,63}}), a SHA-256 (64 lowercase hexadecimal\n\
         # digits) or an https address of letters, digits and -._~/:, whose\n\
         # one expansion, ${{VERSION}}, is the one $ a row holds; the lint\n\
         # stage (C-PINS-1, CONTRIBUTING section 2) holds the rows to their\n\
         # sources.\n\
         # kind: data\n\
         # columns:\tkind\tname\tversion\t[{}:]\t[{}:]\t[{}:]\t[{}:]\n",
        crate::commits::PIN,
        tools::LIST,
        vale::SCRIPT,
        Key::Profile.word(),
        Key::Components.word(),
        Key::Url.word(),
        Key::Checksum.word(),
    )
}

/// The file `tree`'s sources write, as `cargo xtask build generated pins` writes
/// it: its head, then the toolchain's row, the programs' rows and the
/// adopted releases' rows.
///
/// # Errors
///
/// The findings for a source that does not read, a Vale whose release its
/// installer and the list say apart, and a word out of its form: a file
/// without them would pin what the tree does not.
pub fn listed(tree: &Tree) -> Result<String, Vec<Finding>> {
    let mut found = Vec::new();
    let mut pins: Vec<Pin> = toolchain(tree, &mut found).into_iter().collect();
    pins.extend(programs(tree, &mut found));
    pins.extend(adopted(tree, &mut found));
    found.extend(pins.iter().filter_map(Pin::refused));
    if !found.is_empty() {
        return Err(found);
    }
    let mut text = head();
    for pin in &pins {
        text.push_str(&pin.row());
        text.push('\n');
    }
    Ok(text)
}

/// The rows of `text`, a file of the pins, each with its line: every line
/// that is neither a comment nor blank.
fn rows(text: &str) -> Vec<(usize, &str)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(at, line)| (at + 1, line))
        .collect()
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let written = text(tree, LIST);
    let pinning = tree.file(crate::commits::PIN).is_some() || tree.file(tools::LIST).is_some();
    if !pinning && written.is_none() {
        return Vec::new();
    }
    let wanted = match listed(tree) {
        Ok(wanted) => wanted,
        Err(found) => return found,
    };
    let Some(written) = written else {
        return vec![finding(
            LIST,
            0,
            format!(
                "is not there, and the tree pins what {} and {} say: write it with `{GENERATOR}`",
                crate::commits::PIN,
                tools::LIST
            ),
        )];
    };
    let (wanted, written) = (rows(&wanted), rows(&written));
    let mut wanted = wanted.into_iter().map(|(_, row)| row);
    for (line, row) in written {
        match wanted.next() {
            Some(due) if due == row => {}
            Some(due) => {
                return vec![finding(
                    LIST,
                    line,
                    format!(
                        "says {row:?} where its sources write {due:?}: write it again with \
                         `{GENERATOR}`"
                    ),
                )];
            }
            None => {
                return vec![finding(
                    LIST,
                    line,
                    format!(
                        "says {row:?}, a row its sources do not write: write it again with \
                         `{GENERATOR}`"
                    ),
                )];
            }
        }
    }
    wanted
        .next()
        .map(|due| {
            finding(
                LIST,
                0,
                format!(
                    "ends before the row {due:?} its sources write: write it again with \
                     `{GENERATOR}`"
                ),
            )
        })
        .into_iter()
        .collect()
}

/// A toolchain's pin, a release with its profile and two components.
const PINNED: (&str, &str) = (
    "rust-toolchain.toml",
    "[toolchain]\nchannel = \"1.101.0\"\ncomponents = [\"rustfmt\", \"clippy\"]\n\
     profile = \"minimal\"\n",
);

/// The list of tools: the toolchain, a cargo program and Vale.
const LISTED: (&str, &str) = (
    "ci/tools.tsv",
    "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\twhy\n\
     toolchain\trust\t-\tall\trust-toolchain.toml\tthe compiler\n\
     cargo\tcargo-deny\t0.20.2\tdeps\tci/host-setup.sh\tlicences and bans\n\
     program\tvale\t3.31.0\tdocs\tci/install-vale.sh\tthe manual's style\n",
);

/// Vale's installer, pinning the release the list pins.
const INSTALLER: (&str, &str) = (
    "ci/install-vale.sh",
    "#!/bin/bash\nVERSION=3.31.0\n\
     SHA256=78a1eb4c3ba135e90867cad31d4c3833aa14fb996a1ac1c8c15b1bdadf95c407\n\
     URL=\"https://github.com/vale-cli/vale/releases/download/v${VERSION}/vale_${VERSION}_Linux_64-bit.tar.gz\"\n",
);

/// A crate that adopts a crates.io release, beneath its domain's place.
const ADOPTING: (&str, &str) = (
    "crates/tools/atomos-rustix/Cargo.toml",
    "[package]\nname = \"atomos-rustix\"\n\n[package.metadata.atomos.origin]\nkind = \
     \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \
     \"0000000000000000000000000000000000000000000000000000000000000000\"\nfollows = \
     \"1.1.7\"\nlicence = \"MIT\"\nname = \"rustix\"\nsource = \"crates.io\"\nversion = \
     \"1.1.6\"\n",
);

/// The pins of [`PINNED`], [`LISTED`], [`INSTALLER`] and [`ADOPTING`].
const WRITTEN: (&str, &str) = (
    LIST,
    "# kind: data\n\
     toolchain\trust\t1.101.0\tprofile: minimal\tcomponents: rustfmt,clippy\n\
     cargo\tcargo-deny\t0.20.2\n\
     vale\tvale\t3.31.0\turl: \
     https://github.com/vale-cli/vale/releases/download/v${VERSION}/vale_${VERSION}_Linux_64-bit.tar.gz\t\
     checksum: 78a1eb4c3ba135e90867cad31d4c3833aa14fb996a1ac1c8c15b1bdadf95c407\n\
     adopted\trustix\t1.1.7\tchecksum: \
     0000000000000000000000000000000000000000000000000000000000000000\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "ci/pins.tsv is the pins rust-toolchain.toml, ci/tools.tsv, ci/install-vale.sh and \
            the adopted crates' manifests say, row by row, each word in its form",
    verifies: &[],
    // Positive (decision 0279): the file held to its sources.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "the toolchain raised to 1.102.0, and the pins not written again",
            files: &[
                (
                    "rust-toolchain.toml",
                    "[toolchain]\nchannel = \"1.102.0\"\ncomponents = [\"rustfmt\", \
                     \"clippy\"]\nprofile = \"minimal\"\n",
                ),
                LISTED,
                INSTALLER,
                ADOPTING,
                WRITTEN,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/pins.tsv",
                line: 2,
                says: "says \"toolchain\\trust\\t1.101.0\\tprofile: minimal\\tcomponents: rustfmt,clippy\" where its sources write \"toolchain\\trust\\t1.102.0\\tprofile: minimal\\tcomponents:",
            }]),
        },
        Breaker {
            name: "a tree that pins a toolchain, and no file of its pins",
            files: &[PINNED, LISTED, INSTALLER, ADOPTING],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/pins.tsv",
                line: 0,
                says: "is not there, and the tree pins what rust-toolchain.toml and ci/tools.tsv say: write it with `cargo xtask build generated pins`",
            }]),
        },
        Breaker {
            name: "Vale's installer pins another release than the list",
            files: &[
                PINNED,
                (
                    "ci/tools.tsv",
                    "toolchain\trust\t-\tall\trust-toolchain.toml\tthe compiler\n\
                     program\tvale\t3.32.0\tdocs\tci/install-vale.sh\tthe manual's style\n",
                ),
                INSTALLER,
                WRITTEN,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/install-vale.sh",
                line: 0,
                says: "pins vale 3.31.0, and ci/tools.tsv pins vale 3.32.0: one release is pinned, in both",
            }]),
        },
        Breaker {
            name: "a cargo program pinned at a version with a space in it",
            files: &[
                PINNED,
                (
                    "ci/tools.tsv",
                    "cargo\tcargo-deny\t0.20 2\tdeps\tci/host-setup.sh\tlicences and bans\n",
                ),
                WRITTEN,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/tools.tsv",
                line: 0,
                says: "the cargo pin cargo-deny's version is \"0.20 2\", not three numbers apart by dots, 1.2.3: the build machines read the pins' words as data, and trust no other",
            }]),
        },
        Breaker {
            name: "an adopted crate's release, beneath its domain's place, that the pins do not \
                   name",
            files: &[
                PINNED,
                LISTED,
                INSTALLER,
                ADOPTING,
                (
                    LIST,
                    "toolchain\trust\t1.101.0\tprofile: minimal\tcomponents: rustfmt,clippy\n\
                     cargo\tcargo-deny\t0.20.2\n\
                     vale\tvale\t3.31.0\turl: \
                     https://github.com/vale-cli/vale/releases/download/v${VERSION}/vale_${VERSION}_Linux_64-bit.tar.gz\t\
                     checksum: 78a1eb4c3ba135e90867cad31d4c3833aa14fb996a1ac1c8c15b1bdadf95c407\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/pins.tsv",
                line: 0,
                says: "ends before the row \"adopted\\trustix\\t1.1.7\\tchecksum: 0000000000000000000000000000000000000000000000000000000000000000\" its sources write: write it again with",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "the pins as the toolchain's pin, the list, Vale's installer and an adopted \
                   crate say them",
            files: &[PINNED, LISTED, INSTALLER, ADOPTING, WRITTEN],
            links: &[],
        },
        Case {
            name: "a tree that pins nothing, an own crate's manifest in it, without the file",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos.origin]\nkind = \"own\"\n",
            )],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: Apache-2.0

//! The workspace's one reader of rustup's toolchain file,
//! `rust-toolchain.toml`: the release of Rust's the workspace is pinned to
//! (CONTRIBUTING §2), and what rustup installs from it, every other line
//! refused by its number.
//!
//! rustup reads the toolchain file of the folder a program runs in, or of
//! the nearest folder above it that has one, and its proxies -- `cargo`,
//! `rustc`, `rustfmt` and the cargo subcommands -- run the toolchain the
//! file names. Such a file can name far more than a release: a `path`, a
//! directory whose programs rustup runs as the toolchain, unread and
//! unsigned; a `channel` that is the name of a custom toolchain, which a
//! machine may have linked to any directory; `stable` or `nightly`, which
//! move under it. So the repository's pin may say what it uses and nothing
//! else, and its reader reads it here: the `deps` stage of the CI's driver
//! writes the pin the index holds beside the files Cargo and the tools read,
//! where rustup chooses the cargo of every job by it, and holds it to this
//! reader before any job starts a program (`atomos-ci`, decisions 0149 and
//! 0200). `atomos-engine`'s reader of a Rust release, which
//! `atomos-manual-build`'s `rust verify` believes a release by, takes the
//! target ([`TARGET`]) and what a release's version is ([`is_release`])
//! from here.
//!
//! What it reads is an allow-list, line by line -- every line one this
//! reader knows, in the one spelling the repository writes it, each said
//! once -- never a list of keys refused, which a key rustup learns later
//! would pass:
//!
//! - `[toolchain]`, the one table;
//! - `channel`, a stable release by its whole version, `1.100.1`: never a
//!   channel that moves, and never another name (§2);
//! - `components`, each one rustup installs from a stable release for the
//!   GNU target ([`COMPONENTS`]);
//! - `targets`, the GNU target atomos builds for alone (§3);
//! - `profile`, one of rustup's three.
//!
//! Every component, target and profile is a part of the release the
//! channel names, as the Rust project signs it: nothing the file says
//! chooses a program from anywhere else. A setting the workspace needs
//! beyond these is added here, on purpose, with what it may say -- never
//! passed on unread.
//!
//! It is a crate of its own, not a module of `atomos-cargo`, whose strings
//! it reads with: the file is rustup's, which chooses the toolchain every
//! cargo runs under, and none of Cargo's.

#![forbid(unsafe_code)]

use atomos_cargo::configuration::{basic_string, strings};

/// The one table the file holds.
const TABLE: &str = "[toolchain]";

/// The components rustup installs from a stable release for the GNU
/// target, each by a name rustup takes for it: the nightly ones (`miri`,
/// the Cranelift backend) and those of other targets (`rust-mingw`) are
/// none of them.
pub const COMPONENTS: [&str; 11] = [
    "cargo",
    "clippy",
    "llvm-tools",
    "llvm-tools-preview",
    "rust-analyzer",
    "rust-docs",
    "rust-src",
    "rust-std",
    "rustc",
    "rustc-dev",
    "rustfmt",
];

/// The one target atomos builds for (§3: the GNU target).
pub const TARGET: &str = "x86_64-unknown-linux-gnu";

/// This reader's own source, as a program was built from it: a program
/// that acts by the pin holds it, so that it can say whether a checkout's
/// reader is the one it was built from (`atomos_ci::schedule::CODE`).
pub const SOURCE: &[u8] = include_bytes!("lib.rs");

/// rustup's profiles, the sets of components it installs by default.
const PROFILES: [&str; 3] = ["minimal", "default", "complete"];

/// The longest release read: three numbers apart by dots, each far
/// shorter than this.
const LONGEST_RELEASE: usize = 32;

/// Why a `rust-toolchain.toml` is refused: each but the last says its line,
/// counting from one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A line that is none of those this reader knows.
    #[error(
        "line {line}, {text:?}, is no setting of a toolchain file atomos reads: only [toolchain] \
         and its channel, components, targets and profile, each once and as the repository \
         writes it; anything else -- a path to a toolchain, a setting rustup learns later -- \
         could run programs nobody read"
    )]
    Unread {
        /// The line.
        line: usize,
        /// What it says.
        text: String,
    },
    /// A channel that is no release by its whole version.
    #[error(
        "line {line}: the channel {channel:?} is no release of Rust's by its whole version, such \
         as 1.100.1: a channel moves under the pin (§2), and any other name is a toolchain a \
         machine links to any directory"
    )]
    Unreleased {
        /// The line.
        line: usize,
        /// The channel it names.
        channel: String,
    },
    /// A component rustup does not install from a stable release for the
    /// GNU target.
    #[error(
        "line {line}: {component:?} is no component rustup installs from a stable release for \
         x86_64-unknown-linux-gnu"
    )]
    Component {
        /// The line.
        line: usize,
        /// The component it names.
        component: String,
    },
    /// A target other than the one atomos builds for.
    #[error(
        "line {line}: {target:?} is not x86_64-unknown-linux-gnu, the one target atomos builds for (§3)"
    )]
    Target {
        /// The line.
        line: usize,
        /// The target it names.
        target: String,
    },
    /// A profile rustup does not have.
    #[error("line {line}: {profile:?} is none of rustup's profiles: minimal, default, complete")]
    Profile {
        /// The line.
        line: usize,
        /// The profile it names.
        profile: String,
    },
    /// The table or a setting said a second time.
    #[error("line {0} says again what an earlier line said")]
    Twice(usize),
    /// A file that names no release, under which rustup would run whatever
    /// toolchain the machine takes by default.
    #[error(
        "it names no release of Rust's: [toolchain] and channel = \"<release>\" are the lines it \
         must hold, or rustup runs whichever toolchain the machine takes by default"
    )]
    Unnamed,
}

/// What a `rust-toolchain.toml` pins: the release, and the components
/// rustup installs from it beside the profile's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// Its `channel`: a whole stable release, `1.100.1`.
    pub release: String,
    /// Its `components`, as it names them; none where it names none.
    pub components: Vec<String>,
}

/// The release `text`, a `rust-toolchain.toml`, pins: its `[toolchain]`'s
/// `channel`, every other line of it read and held to what this reader
/// knows ([`pin`]).
///
/// # Errors
///
/// [`Malformed`], as [`pin`] refuses the file.
pub fn read(text: &str) -> Result<String, Malformed> {
    pin(text).map(|pin| pin.release)
}

/// What `text`, a `rust-toolchain.toml`, pins: its `[toolchain]`'s
/// `channel` and `components`, every other line of it read and held to what
/// this reader knows -- the release a toolchain is installed by and the
/// components it is installed with, as the CI installs a candidate of
/// Rust's next release (`atomos-ci`).
///
/// # Errors
///
/// [`Malformed`]: a line that is no comment, not the table and none of its
/// settings, or not in the one spelling the repository writes; a channel
/// that is no whole stable release; a component, a target or a profile
/// rustup does not install from such a release for the GNU target; the
/// table or a setting said twice; no release named.
pub fn pin(text: &str) -> Result<Pin, Malformed> {
    let mut release = None;
    let mut components = Vec::new();
    let mut within = false;
    let mut seen: Vec<&str> = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let number = at + 1;
        let unread = || Malformed::Unread {
            line: number,
            text: line.to_owned(),
        };
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let said = match (within, line.split_once(" = ")) {
            (_, None) if line == TABLE => {
                within = true;
                TABLE
            }
            (true, Some(("channel", value))) => {
                let channel = basic_string(value).ok_or_else(unread)?;
                if !is_release(channel) {
                    return Err(Malformed::Unreleased {
                        line: number,
                        channel: channel.to_owned(),
                    });
                }
                release = Some(channel.to_owned());
                "channel"
            }
            (true, Some(("components", value))) => {
                let named = strings(value).ok_or_else(unread)?;
                if let Some(component) = named
                    .iter()
                    .find(|component| !COMPONENTS.contains(&component.as_str()))
                {
                    return Err(Malformed::Component {
                        line: number,
                        component: component.clone(),
                    });
                }
                components = named;
                "components"
            }
            (true, Some(("targets", value))) => {
                if let Some(target) = strings(value)
                    .ok_or_else(unread)?
                    .into_iter()
                    .find(|target| target != TARGET)
                {
                    return Err(Malformed::Target {
                        line: number,
                        target,
                    });
                }
                "targets"
            }
            (true, Some(("profile", value))) => {
                let profile = basic_string(value).ok_or_else(unread)?;
                if !PROFILES.contains(&profile) {
                    return Err(Malformed::Profile {
                        line: number,
                        profile: profile.to_owned(),
                    });
                }
                "profile"
            }
            _ => return Err(unread()),
        };
        if seen.contains(&said) {
            return Err(Malformed::Twice(number));
        }
        seen.push(said);
    }
    release
        .map(|release| Pin {
            release,
            components,
        })
        .ok_or(Malformed::Unnamed)
}

/// What a `rust-toolchain.toml` names for rustup to install: the release,
/// and with it its components, targets and profile, each as the file
/// writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// The release.
    pub release: String,
    /// Its components; none where the file names none.
    pub components: Vec<String>,
    /// Its targets; none where the file names none.
    pub targets: Vec<String>,
    /// Its profile, where the file names one.
    pub profile: Option<String>,
}

/// What `text`, a `rust-toolchain.toml` its one reader takes ([`read`]),
/// names for rustup to install.
///
/// # Errors
///
/// [`Malformed`]: the file is refused, as [`read`] refuses it.
pub fn pinned(text: &str) -> Result<Pinned, Malformed> {
    let release = read(text)?;
    let setting = |key: &str| {
        text.lines()
            .find_map(|line| line.split_once(" = ").filter(|(name, _)| *name == key))
            .map(|(_, value)| value)
    };
    Ok(Pinned {
        release,
        components: setting("components").and_then(strings).unwrap_or_default(),
        targets: setting("targets").and_then(strings).unwrap_or_default(),
        profile: setting("profile").and_then(basic_string).map(str::to_owned),
    })
}

/// Whether `word` is one of Rust's stable releases by its whole version:
/// three numbers apart by dots, `1.100.1` -- no channel, no date, no host.
#[must_use]
pub fn is_release(word: &str) -> bool {
    word.len() <= LONGEST_RELEASE
        && word.split('.').count() == 3
        && word
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::{Malformed, Pin, Pinned, is_release, pin, read};

    /// The workspace's own, as it is.
    const OURS: &str = include_str!("../../../rust-toolchain.toml");

    /// Verifies: REQ-DEP-10. Technique: scenario, the workspace's own file.
    /// Oracle: specification -- read, the release its channel names given.
    #[test]
    fn the_workspace_s_own_pin_gives_its_release() {
        let release = read(OURS).map_err(|refused| atomos_error::said(&refused));
        let channel = OURS
            .lines()
            .find_map(|line| line.strip_prefix("channel = \""))
            .and_then(|rest| rest.strip_suffix('"'));
        assert_eq!(release.as_deref().ok(), channel, "{release:?}");
        assert!(channel.is_some_and(is_release), "{channel:?}");
    }

    /// Verifies: REQ-DEP-10. Technique: equivalence partitioning over what
    /// the file may hold -- each setting, an empty array, comments and
    /// empty lines between. Oracle: specification -- the release given,
    /// and the components named.
    #[test]
    fn every_setting_the_reader_knows_is_read() {
        let text = "# The pin.\n\n[toolchain]\nchannel = \"1.100.1\"\n# Between.\ncomponents = \
                    [\"rustfmt\", \"clippy\", \"llvm-tools-preview\", \"rust-src\"]\nprofile = \
                    \"minimal\"\ntargets = [\"x86_64-unknown-linux-gnu\"]\n";
        assert_eq!(read(text), Ok("1.100.1".to_owned()));
        // The components as the file names them, which a toolchain is
        // installed with; none where it names none.
        assert_eq!(
            pin(text),
            Ok(Pin {
                release: "1.100.1".to_owned(),
                components: ["rustfmt", "clippy", "llvm-tools-preview", "rust-src"]
                    .map(str::to_owned)
                    .to_vec(),
            })
        );
        assert_eq!(
            pin("[toolchain]\nchannel = \"1.2.3\"\n").map(|pin| pin.components),
            Ok(Vec::new())
        );
        assert_eq!(
            read("[toolchain]\ncomponents = []\ntargets = []\nchannel = \"0.0.0\"\n"),
            Ok("0.0.0".to_owned())
        );
        for component in super::COMPONENTS {
            assert_eq!(
                read(&format!(
                    "[toolchain]\nchannel = \"1.2.3\"\ncomponents = [\"{component}\"]\n"
                )),
                Ok("1.2.3".to_owned()),
                "{component}"
            );
        }
        for profile in ["minimal", "default", "complete"] {
            assert_eq!(
                read(&format!(
                    "[toolchain]\nchannel = \"1.2.3\"\nprofile = \"{profile}\"\n"
                )),
                Ok("1.2.3".to_owned()),
                "{profile}"
            );
        }
    }

    /// Verifies: REQ-DEP-10. Technique: breakers, one per key rustup reads
    /// that no rule allows -- `path`, which runs a directory's programs as
    /// the toolchain; a key it may learn later; the table's keys outside
    /// it, dotted or inline; another table; a spelling TOML reads alike --
    /// spaces in the header, none around `=`, a comment after a value,
    /// a string with an escape or a literal one. Oracle: specification --
    /// refused by the line that says it.
    #[test]
    fn a_key_no_rule_allows_is_refused_by_its_line() {
        for (text, line) in [
            ("[toolchain]\npath = \"/elsewhere/toolchain\"\n", 2),
            (
                "[toolchain]\nchannel = \"1.100.1\"\npath = \"../toolchain\"\n",
                3,
            ),
            (
                "[toolchain]\nchannel = \"1.100.1\"\nrustup-learns = \"x\"\n",
                3,
            ),
            ("channel = \"1.100.1\"\n[toolchain]\n", 1),
            ("toolchain.path = \"/elsewhere\"\n", 1),
            ("toolchain = { path = \"/elsewhere\" }\n", 1),
            ("[toolchain]\nchannel = \"1.100.1\"\n[other]\n", 3),
            ("[ toolchain ]\nchannel = \"1.100.1\"\n", 1),
            ("[toolchain]\nchannel=\"1.100.1\"\n", 2),
            ("[toolchain]\nchannel = \"1.100.1\" # pinned\n", 2),
            ("[toolchain]\nchannel = \"1.100\\u002e1\"\n", 2),
            ("[toolchain]\nchannel = '1.100.1'\n", 2),
            ("[toolchain]\n  channel = \"1.100.1\"\n", 2),
            ("[toolchain]\ncomponents = \"rustfmt\"\n", 2),
            ("[toolchain]\ncomponents = [\"rustfmt\",]\n", 2),
            ("[toolchain]\ntargets = [\n", 2),
            ("[toolchain]\nprofile = minimal\n", 2),
            ("[toolchain]\r\nchannel = \"1.100.1\"\rpath = \"/x\"\n", 2),
        ] {
            let refused = read(text).expect_err(text);
            assert!(
                matches!(&refused, Malformed::Unread { line: at, .. } if *at == line),
                "{text:?}: {}",
                atomos_error::said(&refused)
            );
            assert!(
                refused
                    .to_string()
                    .contains("is no setting of a toolchain file atomos reads"),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-DEP-10. Technique: breakers over the channel -- the
    /// channels that move, a custom toolchain's name, a release with its
    /// host or a date beside it, a version cut short or grown, none.
    /// Oracle: specification -- refused naming the line and the channel.
    #[test]
    fn a_channel_that_is_no_whole_release_is_refused_naming_it() {
        for channel in [
            "stable",
            "beta",
            "nightly",
            "nightly-2026-12-01",
            "1.100.1-x86_64-unknown-linux-gnu",
            "atomos",
            "1.100",
            "1.100.1.0",
            "1..1",
            "",
            "1.100.1-beta.1",
        ] {
            let text = format!("# Pinned.\n[toolchain]\nchannel = \"{channel}\"\n");
            assert_eq!(
                read(&text),
                Err(Malformed::Unreleased {
                    line: 3,
                    channel: channel.to_owned()
                }),
                "{channel}"
            );
        }
        assert_eq!(
            read("[toolchain]\nchannel = \"stable\"\n").map_err(|refused| refused.to_string()),
            Err(
                "line 2: the channel \"stable\" is no release of Rust's by its whole version, \
                 such as 1.100.1: a channel moves under the pin (§2), and any other name is a \
                 toolchain a machine links to any directory"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-DEP-10. Technique: breakers over what rustup installs
    /// beside the release -- a nightly component, another target's, a name
    /// rustup has none of; another target; a profile it does not have.
    /// Oracle: specification -- refused naming the line and the word.
    #[test]
    fn a_component_target_or_profile_rustup_does_not_install_is_refused_naming_it() {
        for component in ["miri", "rust-mingw", "rustc-codegen-cranelift-preview", "x"] {
            let text = format!(
                "[toolchain]\nchannel = \"1.100.1\"\ncomponents = [\"rustfmt\", \"{component}\"]\n"
            );
            assert_eq!(
                read(&text),
                Err(Malformed::Component {
                    line: 3,
                    component: component.to_owned()
                }),
                "{component}"
            );
        }
        for target in ["wasm32-unknown-unknown", "x86_64-unknown-linux-musl"] {
            let text = format!("[toolchain]\ntargets = [\"{target}\"]\nchannel = \"1.100.1\"\n");
            assert_eq!(
                read(&text),
                Err(Malformed::Target {
                    line: 2,
                    target: target.to_owned()
                }),
                "{target}"
            );
        }
        assert_eq!(
            read("[toolchain]\nprofile = \"everything\"\n"),
            Err(Malformed::Profile {
                line: 2,
                profile: "everything".to_owned()
            })
        );
        for (refused, said) in [
            (
                Malformed::Component {
                    line: 3,
                    component: "miri".to_owned(),
                },
                "line 3: \"miri\" is no component rustup installs from a stable release for \
                 x86_64-unknown-linux-gnu",
            ),
            (
                Malformed::Target {
                    line: 2,
                    target: "a".to_owned(),
                },
                "line 2: \"a\" is not x86_64-unknown-linux-gnu, the one target atomos builds for \
                 (§3)",
            ),
            (
                Malformed::Profile {
                    line: 2,
                    profile: "a".to_owned(),
                },
                "line 2: \"a\" is none of rustup's profiles: minimal, default, complete",
            ),
        ] {
            assert_eq!(refused.to_string(), said);
        }
    }

    /// Verifies: REQ-DEP-10. Technique: equivalence partitioning over what
    /// is said twice -- the table, each setting -- and over a file that
    /// names no release. Oracle: specification -- refused by the second
    /// line, or as naming none.
    #[test]
    fn a_line_said_twice_or_no_release_is_refused() {
        for (text, line) in [
            ("[toolchain]\n[toolchain]\nchannel = \"1.100.1\"\n", 2),
            (
                "[toolchain]\nchannel = \"1.100.1\"\nchannel = \"1.100.2\"\n",
                3,
            ),
            ("[toolchain]\ncomponents = []\ncomponents = []\n", 3),
            ("[toolchain]\ntargets = []\ntargets = []\n", 3),
            (
                "[toolchain]\nprofile = \"minimal\"\nprofile = \"minimal\"\n",
                3,
            ),
        ] {
            assert_eq!(read(text), Err(Malformed::Twice(line)), "{text}");
        }
        for text in [
            "",
            "# Nothing.\n",
            "[toolchain]\n",
            "[toolchain]\ncomponents = []\n",
        ] {
            assert_eq!(read(text), Err(Malformed::Unnamed), "{text:?}");
        }
        assert_eq!(
            Malformed::Twice(3).to_string(),
            "line 3 says again what an earlier line said"
        );
        assert!(
            Malformed::Unnamed
                .to_string()
                .starts_with("it names no release of Rust's: "),
        );
    }

    /// Verifies: REQ-CI-6118. Technique: equivalence partitioning -- the
    /// workspace's own pin, a pin of every setting, one of the release
    /// alone, a refused one. Oracle: specification -- each setting as the
    /// file writes it, none where it names none, and the reader's refusal.
    #[test]
    fn what_a_pin_names_is_read_as_it_writes_it() {
        let own = include_str!("../../../rust-toolchain.toml");
        let strings = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        assert_eq!(
            super::pinned(own),
            Ok(Pinned {
                release: super::read(own).expect("the workspace's pin"),
                components: strings(&["rustfmt", "clippy", "llvm-tools-preview", "rust-src"]),
                targets: Vec::new(),
                profile: Some("minimal".to_owned()),
            })
        );
        assert_eq!(
            super::pinned(
                "[toolchain]\nprofile = \"default\"\ntargets = [\"x86_64-unknown-linux-gnu\"]\n\
                 channel = \"1.2.3\"\ncomponents = []\n"
            ),
            Ok(Pinned {
                release: "1.2.3".to_owned(),
                components: Vec::new(),
                targets: strings(&["x86_64-unknown-linux-gnu"]),
                profile: Some("default".to_owned()),
            })
        );
        assert_eq!(
            super::pinned("[toolchain]\nchannel = \"1.101.0\"\n"),
            Ok(Pinned {
                release: "1.101.0".to_owned(),
                components: Vec::new(),
                targets: Vec::new(),
                profile: None,
            })
        );
        assert_eq!(super::pinned(""), Err(Malformed::Unnamed));
    }

    /// Verifies: REQ-DEP-10. Technique: equivalence partitioning over a
    /// release's form. Oracle: specification -- three numbers apart by
    /// dots, and no longer than a release is.
    #[test]
    fn a_release_is_three_numbers_apart_by_dots() {
        for release in ["1.100.1", "0.0.0", "10.20.30"] {
            assert!(is_release(release), "{release}");
        }
        for not in [
            "1.100",
            "1.100.1.0",
            "1.a.1",
            "",
            "1..1",
            " 1.1.1",
            "1.1.1 ",
            "+1.1.1",
            &format!("1.1.{}", "1".repeat(30)),
        ] {
            assert!(!is_release(not), "{not:?}");
        }
    }

    /// Lines drawn to make files of: the reader's own, and others.
    const LINES: [&str; 14] = [
        "[toolchain]",
        "channel = \"1.100.1\"",
        "components = [\"rustfmt\", \"clippy\"]",
        "targets = [\"x86_64-unknown-linux-gnu\"]",
        "profile = \"minimal\"",
        "# A comment.",
        "",
        "path = \"/elsewhere\"",
        "channel = \"stable\"",
        "components = [\"miri\"]",
        "targets = [\"wasm32-unknown-unknown\"]",
        "profile = \"everything\"",
        "[other]",
        "channel = \"1.100.1\" # pinned",
    ];

    /// How many of [`LINES`] the reader reads.
    const READ_LINES: usize = 7;

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DEP-10. Technique: property, over files drawn
        /// line by line from [`LINES`]. Oracle: specification -- a file is
        /// read only where every line of it is one the reader knows, and
        /// what it gives is the release its channel names.
        #[test]
        fn a_file_is_read_only_of_the_lines_the_reader_knows(
            drawn in proptest::collection::vec(proptest::sample::select(LINES.to_vec()), 0..8)
        ) {
            let text = drawn.join("\n");
            if let Ok(release) = read(&text) {
                proptest::prop_assert!(
                    drawn.iter().all(|line| LINES[..READ_LINES].contains(line)),
                    "{text}"
                );
                proptest::prop_assert_eq!(release, "1.100.1");
            }
        }

        /// Verifies: REQ-DEP-10. Technique: property, over any text. Oracle:
        /// the reader answers or refuses, never panics, and a refusal names
        /// a line the text has -- or none, where it names no release; what
        /// it answers is a release.
        #[test]
        fn any_text_is_read_or_refused_by_a_line_it_has(text in "(?s).{0,200}") {
            match read(&text) {
                Ok(release) => proptest::prop_assert!(is_release(&release), "{text:?}"),
                Err(refused) => {
                    let line = match &refused {
                        Malformed::Unread { line, .. }
                        | Malformed::Unreleased { line, .. }
                        | Malformed::Component { line, .. }
                        | Malformed::Target { line, .. }
                        | Malformed::Profile { line, .. }
                        | Malformed::Twice(line) => Some(*line),
                        Malformed::Unnamed => None,
                    };
                    proptest::prop_assert!(
                        line.is_none_or(|line| (1..=text.lines().count()).contains(&line)),
                        "{text:?}: {}",
                        atomos_error::said(&refused)
                    );
                }
            }
        }
    }
}

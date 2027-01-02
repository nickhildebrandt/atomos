// SPDX-License-Identifier: Apache-2.0

//! What a recipe declares it installs: every file, link and directory, its
//! mode and, where it is not root's, its owner, and the licence of each
//! where it differs from the release's -- data, so that what an action
//! installed is held to it, and the base's licence obligations are data
//! too (debianexit's addendum, item 1).
//!
//! Two parts: what the image ships (`runtime`) and what only other recipes
//! build against (`development`: headers, the unversioned link). A debug
//! artefact is neither: it is separated from every ELF file the build
//! makes and never shipped. Beside them, what the build installs and no
//! image ever lays (`left_out`), each path with its reason: a recipe's own
//! statement, never a mask an image lays over it, so that nothing can copy
//! from it -- systemd's factory `pam.d` and `nsswitch.conf`, which
//! `systemd-tmpfiles` would copy into an empty `/etc`.
//!
//! A file says where it is taken from (`from`) where the plan, not the
//! build, lays it: every file of a build that installs nothing itself
//! (cargo's, Go's, GN's), and a file of the release that a build which
//! installs itself does not install -- libpsl's Public Suffix List, which
//! its meson build compiles in and never installs. Such a file of the
//! release says why it is laid (`reason`), as a switch does: it is the
//! recipe's addition to what its project installs.

use std::fmt::Write as _;

use serde::Deserialize;

use super::reason::Reason;
use super::value::{ImagePath, Licence, Name, Word};

/// A recipe's outputs, in two parts, and what it leaves out; none by
/// default, as a pass of the toolchain that installs nothing into the
/// destination has.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outputs {
    /// What the image ships.
    pub runtime: Vec<Output>,
    /// What other recipes build against, never shipped.
    #[serde(default)]
    pub development: Vec<Output>,
    /// What the build installs and no image lays.
    #[serde(default)]
    pub left_out: Vec<LeftOut>,
}

/// A path the build installs that no image lays -- a file, a link, or a
/// directory with everything below it, which may lie below a directory
/// installed whole -- and why.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeftOut {
    /// Where the build installs it.
    pub path: ImagePath,
    /// Why no image lays it.
    pub reason: Reason,
}

impl Outputs {
    /// Every output, the runtime's first.
    pub fn all(&self) -> impl Iterator<Item = &Output> {
        self.runtime.iter().chain(&self.development)
    }

    /// The file name of every file and link the image ships, in the order
    /// they are declared: what a loader or a program finds them by -- a
    /// directory installed whole names none of its files, which are not
    /// declared one by one.
    pub fn shipped_names(&self) -> impl Iterator<Item = &str> {
        self.runtime
            .iter()
            .filter(|output| !matches!(output.kind, Kind::Directory))
            .filter_map(|output| output.path.as_str().rsplit('/').next())
    }

    /// The file name of every file and link the image ships directly in
    /// `directory`, in the order they are declared: what the loader finds
    /// there by name, where it looks for a library ([`crate::Layout::libraries`]).
    /// One below a directory of its own is none of them, a program's own
    /// (Chromium's `/usr/lib/chromium/libvulkan.so.1`, which ANGLE loads
    /// from its own directory) as much as a directory installed whole.
    pub fn named_in<'a>(&'a self, directory: &'a str) -> impl Iterator<Item = &'a str> {
        self.runtime
            .iter()
            .filter(|output| !matches!(output.kind, Kind::Directory))
            .filter_map(move |output| {
                let (parent, name) = output.path.as_str().rsplit_once('/')?;
                (parent == directory).then_some(name)
            })
    }

    /// Every output as one line, its part first: `runtime file
    /// /usr/lib/libz.so.1 0644`, with its owner and group where it is not
    /// root's, and its licence where it has its own; then every path left
    /// out: `left out /usr/share/factory/etc/pam.d`.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let parts = [
            ("runtime", &self.runtime),
            ("development", &self.development),
        ];
        parts
            .into_iter()
            .flat_map(|(part, outputs)| outputs.iter().map(move |output| (part, output)))
            .map(|(part, output)| {
                let mut line = format!("{part} {}", built(output));
                if let Some((owner, group)) = &output.owner {
                    let _ = write!(line, " {owner}:{group}");
                }
                if let Some(licence) = &output.licence {
                    let _ = write!(line, " licence {}", licence.as_str());
                }
                line
            })
            .chain(
                self.left_out
                    .iter()
                    .map(|left| format!("left out {}", left.path)),
            )
            .collect()
    }

    /// Every output as what a build installs of it, a line each in the
    /// order of [`Outputs::lines`]: its kind, its path, and a file's mode or
    /// a link's target -- not its part, its owner or its licence, which no
    /// build reads, so that a recipe's key does not hold them.
    #[must_use]
    pub fn built(&self) -> Vec<String> {
        self.all().map(built).collect()
    }
}

/// `output` as a build installs it: `file /usr/lib/libz.so.1 0644`.
fn built(output: &Output) -> String {
    match &output.kind {
        Kind::File { mode, .. } => format!("file {} {mode}", output.path),
        Kind::Link { target } => format!("link {} -> {target}", output.path),
        Kind::Directory => format!("directory {}", output.path),
    }
}

/// One output: a file, a link or a directory installed whole.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawOutput")]
pub struct Output {
    /// Where it is in the image.
    pub path: ImagePath,
    /// What it is.
    pub kind: Kind,
    /// Its owner and group, by the accounts' names; none for root's.
    pub owner: Option<(Name, Name)>,
    /// Its licence where it differs from the release's.
    pub licence: Option<Licence>,
    /// Why the plan lays it, for a file of the release that a build which
    /// installs itself does not install; none for every other output
    /// (`super::Contradiction::UnreasonedFrom`).
    pub reason: Option<Reason>,
}

/// What an output is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A file, with its mode, and where it is taken from where the plan
    /// lays it: for a build that installs nothing itself (cargo's), and
    /// for a file of the release that a build which installs itself does
    /// not install.
    File {
        /// Its mode as shipped, which the output is given whatever the
        /// release's install left: libtool and OpenSSL install a shared
        /// library `0755`, and a library is not run (M24.2's evidence
        /// build; Debian's `dh_fixperms` makes it `0644` likewise).
        mode: Mode,
        /// Where the plan takes it from: for a build that installs nothing
        /// itself, where the build leaves it, relative to the directory the
        /// build runs in -- a cargo recipe's package directory
        /// (`../bzlib.h` is a file of the release beside it); for one that
        /// installs itself, a file of the release, relative to its top
        /// (`list/public_suffix_list.dat`). Never above the release's own
        /// directory ([`super::Contradiction::FromOutsideSource`]).
        from: Option<Word>,
        /// Why it loads no library itself at run time, where it is declared
        /// to: it takes neither `dlopen` nor `dlmopen` from another object,
        /// which the lay holds the built file to (`atomos_engine::base`), so
        /// that a build whose switch went loads nothing the image never
        /// declared -- giac's library, whose loading of shared objects
        /// (`insmod`, grobx) is off by its build's switches alone (decision
        /// 0204).
        opens_no_libraries: Option<Reason>,
    },
    /// A symbolic link to `target`.
    Link {
        /// What it points to, as written into it.
        target: Word,
    },
    /// A directory, with everything the build installs below it: its
    /// files' modes as the release's install gives them, `0644` and `0755`.
    Directory,
}

/// A file's mode: permission bits, no set-user-ID, set-group-ID or sticky
/// bit, written in octal as a quoted string (`"0644"`, Q-525).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mode(u32);

impl Mode {
    /// The permission bits.
    #[must_use]
    pub fn bits(self) -> u32 {
        self.0
    }
}

atomos_error::error! {
    /// Why an output as written is not one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Misdeclared {
        /// No mode a recipe installs.
        #[error(
            "{0:?} is no mode a recipe installs: four octal digits up to 0777, no set-user-ID, \
         set-group-ID or sticky bit"
        )]
        Mode(String),
        /// A file with a link's target.
        #[error("the file {0} has no target: a link has")]
        FileTarget(String),
        /// A file without its mode.
        #[error("the file {0} says no mode")]
        FileModeless(String),
        /// A link without its target.
        #[error("the link {0} says no target")]
        LinkTargetless(String),
        /// A link with a file's mode or source.
        #[error("the link {0} has neither a mode nor a from")]
        LinkModed(String),
        /// A directory with a file's or a link's fields.
        #[error("the directory {0} is installed whole: no mode, from or target")]
        DirectoryFields(String),
        /// A link or a directory declared to open no libraries.
        #[error("{0} is no file: only a file is declared to open no libraries")]
        Unopenable(String),
        /// None, or more than one, of the three kinds.
        #[error("an output is one of file, link or directory -- exactly one")]
        NotOneKind,
        /// An owner without its group, or a group without its owner.
        #[error("{0}: an owner is said with its group, or neither for root's")]
        HalfOwned(String),
        /// File capabilities, which no file of an image carries.
        #[error(
            "the recipe declares capabilities for {0}, and no file of an image raises a privilege \
         (decision 0325): give what needs the privilege a service of its own whose manifest \
         grants the capability it needs"
        )]
        Capabilities(String),
        /// A reason on an output the plan does not take from anywhere.
        #[error(
            "{0} says why it is laid (reason), and only a file the plan takes from the release \
         says that, with where it is taken from (from)"
        )]
        Reasoned(String),
    }
}

impl TryFrom<String> for Mode {
    type Error = Misdeclared;

    fn try_from(text: String) -> Result<Self, Misdeclared> {
        let bits = (text.len() == 4 && text.bytes().all(|byte| (b'0'..=b'7').contains(&byte)))
            .then(|| u32::from_str_radix(&text, 8).ok())
            .flatten()
            .filter(|bits| *bits <= 0o777);
        bits.map(Self).ok_or(Misdeclared::Mode(text))
    }
}

impl std::fmt::Display for Mode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:04o}", self.0)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOutput {
    #[serde(default)]
    file: Option<ImagePath>,
    #[serde(default)]
    link: Option<ImagePath>,
    #[serde(default)]
    directory: Option<ImagePath>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    from: Option<Word>,
    #[serde(default)]
    target: Option<Word>,
    #[serde(default)]
    owner: Option<Name>,
    #[serde(default)]
    group: Option<Name>,
    #[serde(default)]
    licence: Option<Licence>,
    #[serde(default)]
    opens_no_libraries: Option<Reason>,
    #[serde(default)]
    reason: Option<Reason>,
    /// Read only to be refused by its own reason, rather than as a field
    /// no output has.
    #[serde(default)]
    capabilities: Option<serde::de::IgnoredAny>,
}

impl TryFrom<RawOutput> for Output {
    type Error = Misdeclared;

    fn try_from(raw: RawOutput) -> Result<Self, Misdeclared> {
        let (path, kind) = match (raw.file, raw.link, raw.directory) {
            (Some(path), None, None) => {
                if raw.target.is_some() {
                    return Err(Misdeclared::FileTarget(path.to_string()));
                }
                let mode = raw
                    .mode
                    .ok_or_else(|| Misdeclared::FileModeless(path.to_string()))
                    .and_then(Mode::try_from)?;
                (
                    path,
                    Kind::File {
                        mode,
                        from: raw.from,
                        opens_no_libraries: raw.opens_no_libraries,
                    },
                )
            }
            (None, Some(path), None) | (None, None, Some(path))
                if raw.opens_no_libraries.is_some() =>
            {
                return Err(Misdeclared::Unopenable(path.to_string()));
            }
            (None, Some(path), None) => {
                let target = raw
                    .target
                    .ok_or_else(|| Misdeclared::LinkTargetless(path.to_string()))?;
                if raw.mode.is_some() || raw.from.is_some() {
                    return Err(Misdeclared::LinkModed(path.to_string()));
                }
                (path, Kind::Link { target })
            }
            (None, None, Some(path)) => {
                if raw.mode.is_some() || raw.from.is_some() || raw.target.is_some() {
                    return Err(Misdeclared::DirectoryFields(path.to_string()));
                }
                (path, Kind::Directory)
            }
            _ => {
                return Err(Misdeclared::NotOneKind);
            }
        };
        if raw.capabilities.is_some() {
            return Err(Misdeclared::Capabilities(path.to_string()));
        }
        if raw.reason.is_some() && !matches!(kind, Kind::File { from: Some(_), .. }) {
            return Err(Misdeclared::Reasoned(path.to_string()));
        }
        let owner = match (raw.owner, raw.group) {
            (None, None) => None,
            (Some(owner), Some(group)) => Some((owner, group)),
            _ => {
                return Err(Misdeclared::HalfOwned(path.to_string()));
            }
        };
        Ok(Self {
            path,
            kind,
            owner,
            licence: raw.licence,
            reason: raw.reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Kind, Mode, Output, Outputs};

    fn output(text: &str) -> Result<Output, atomos_yaml::Error> {
        atomos_yaml::read(text)
    }

    /// Requirement: outputs are data -- files with modes, links with
    /// targets, directories whole, owners named with their group (brief:
    /// "files, owners and modes as data"). Technique: equivalence
    /// partitioning. Oracle: the shapes' rules (decision 0282, S3).
    #[test]
    fn an_output_is_one_kind_with_what_that_kind_has() {
        let file = output("file: /usr/lib/libssl.so.3\nmode: \"0644\"\n").expect("a file");
        assert_eq!(Mode(0o644).bits(), 0o644);
        assert_eq!(
            file.kind,
            Kind::File {
                mode: Mode(0o644),
                from: None,
                opens_no_libraries: None,
            }
        );
        let closed = output(
            "file: /usr/lib/libgiac.so.0.0.0\nmode: \"0644\"\nopens_no_libraries: {decision: \
             \"0204\"}\n",
        )
        .expect("a file that opens no libraries");
        assert!(matches!(
            closed.kind,
            Kind::File {
                opens_no_libraries: Some(_),
                ..
            }
        ));
        assert_eq!(file.owner, None);
        let owned =
            output("file: /usr/lib/x\nmode: \"0640\"\nowner: root\ngroup: shadow\nlicence: MIT\n")
                .expect("owned");
        assert_eq!(
            owned.owner.map(|(_, group)| group.to_string()),
            Some("shadow".to_owned())
        );
        assert_eq!(
            owned.licence.map(|licence| licence.as_str().to_owned()),
            Some("MIT".to_owned())
        );
        let link = output("link: /usr/lib/libz.so\ntarget: libz.so.1\n").expect("a link");
        assert!(matches!(link.kind, Kind::Link { .. }));
        assert_eq!(
            output("directory: /usr/include/openssl\n")
                .expect("a directory")
                .kind,
            Kind::Directory
        );
        for (text, says) in [
            ("file: /a\n", "says no mode"),
            ("file: /a\nmode: \"4755\"\n", "no mode a recipe installs"),
            ("file: /a\nmode: \"644\"\n", "no mode a recipe installs"),
            ("file: /a\nmode: \"0644\"\ntarget: b\n", "has no target"),
            ("link: /a\n", "says no target"),
            ("link: /a\ntarget: b\nmode: \"0644\"\n", "neither a mode"),
            ("directory: /a\nmode: \"0755\"\n", "installed whole"),
            ("file: /a\nlink: /b\nmode: \"0644\"\n", "exactly one"),
            ("mode: \"0644\"\n", "exactly one"),
            ("file: /a\nmode: \"0644\"\nowner: root\n", "with its group"),
            (
                "link: /a\ntarget: b\nopens_no_libraries: {row: M24.1}\n",
                "/a is no file: only a file is declared to open no libraries",
            ),
            (
                "directory: /a\nopens_no_libraries: {row: M24.1}\n",
                "/a is no file",
            ),
            (
                "file: /usr/bin/ping\nmode: \"0755\"\ncapabilities: cap_net_raw+ep\n",
                "the recipe declares capabilities for /usr/bin/ping, and no file of an image \
                 raises a privilege (decision 0325): give what needs the privilege a service of \
                 its own whose manifest grants the capability it needs",
            ),
        ] {
            let refused = output(text).expect_err(text);
            assert!(
                refused.to_string().contains(says),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
        assert_eq!(Mode(0o755).to_string(), "0755");
        let outputs: Outputs = atomos_yaml::read(
            "runtime:\n  - file: /a\n    mode: \"0640\"\n    owner: root\n    group: shadow\n    \
             licence: MIT\n  - link: /c\n    target: a\ndevelopment:\n  - directory: /b\n",
        )
        .expect("outputs");
        assert_eq!(outputs.all().count(), 3);
        assert_eq!(
            outputs.lines(),
            [
                "runtime file /a 0640 root:shadow licence MIT",
                "runtime link /c -> a",
                "development directory /b"
            ]
        );
    }

    /// Verifies: REQ-BUILD-793. Technique: partition. Oracle: specification.
    ///
    /// A file the plan takes from the release says why it is laid, and no
    /// other output says a reason (D-20261229-0227: libpsl's list, which
    /// its build never installs): a file with `from` and a reason, and a
    /// reason on a file without `from`, a link and a directory.
    #[test]
    fn only_a_file_taken_from_somewhere_says_why_it_is_laid() {
        let laid = output(
            "file: /usr/share/publicsuffix/public_suffix_list.dat\nmode: \"0644\"\nfrom: \
             list/public_suffix_list.dat\nreason: {decision: D-20261229-0227}\nlicence: MPL-2.0\n",
        )
        .expect("a file of the release");
        assert_eq!(
            laid.reason.map(|reason| reason.at("0.23.3")),
            Some("decision D-20261229-0227".to_owned())
        );
        assert!(
            matches!(laid.kind, Kind::File { from: Some(ref from), .. } if from.as_str() == "list/public_suffix_list.dat")
        );
        let reason = "reason: {decision: D-20261229-0227}\n";
        for text in [
            format!("file: /a\nmode: \"0644\"\n{reason}"),
            format!("link: /a\ntarget: b\n{reason}"),
            format!("directory: /a\n{reason}"),
        ] {
            let refused = output(&text).expect_err(&text);
            assert!(
                refused.to_string().contains(
                    "/a says why it is laid (reason), and only a file the plan takes from the \
                     release says that, with where it is taken from (from)"
                ),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
        assert_eq!(
            output("file: /a\nmode: \"0644\"\n").expect("a file").reason,
            None
        );
    }

    /// Requirement: what the loader finds by name in a directory is what
    /// lies in it, not below it, nor a directory installed whole (the
    /// coordinator's ruling 2 on chromiumbuild, 2026-12-29: a library in a
    /// program's own directory provides nothing to the loader's search).
    /// Technique: equivalence partitioning -- a file and a link in the
    /// directory, a file one level below, a directory, a file of a
    /// directory whose name begins with it. Oracle: ld.so's search by
    /// directory, `ld.so(8)`.
    #[test]
    fn only_what_lies_in_a_directory_is_named_in_it() {
        let outputs: Outputs = atomos_yaml::read(
            "runtime:\n  - file: /usr/lib/libz.so.1\n    mode: \"0644\"\n  - link: \
             /usr/lib/libz.so\n    target: libz.so.1\n  - file: /usr/lib/chromium/libvulkan.so.1\n    \
             mode: \"0644\"\n  - directory: /usr/lib/systemd\n  - file: /usr/lib64/libq.so.1\n    \
             mode: \"0644\"\n",
        )
        .expect("outputs");
        assert_eq!(
            outputs.named_in("/usr/lib").collect::<Vec<_>>(),
            ["libz.so.1", "libz.so"]
        );
        assert_eq!(
            outputs.named_in("/usr/lib/chromium").collect::<Vec<_>>(),
            ["libvulkan.so.1"]
        );
        assert_eq!(outputs.named_in("/usr").count(), 0);
    }

    /// Requirement: what a build installs and no image lays is the recipe's
    /// own statement, each path with its reason (the coordinator's ruling
    /// of 2026-12-25 on systemdrecipe's review, decision 2: systemd's
    /// factory `pam.d` is never laid, so that nothing can copy it).
    /// Technique: equivalence partitioning -- a path with its reason, one
    /// without, one with a field it does not have. Oracle: the shape's
    /// rules.
    #[test]
    fn a_path_left_out_says_why_and_is_no_output() {
        let outputs: Outputs = atomos_yaml::read(
            "runtime:\n  - file: /a\n    mode: \"0644\"\nleft_out:\n  - path: \
             /usr/share/factory/etc/pam.d\n    reason: {row: M24.78}\n",
        )
        .expect("outputs");
        assert_eq!(outputs.all().count(), 1);
        assert_eq!(
            outputs.lines(),
            [
                "runtime file /a 0644",
                "left out /usr/share/factory/etc/pam.d"
            ]
        );
        for (text, says) in [
            ("left_out:\n  - path: /b\n", "reason"),
            (
                "left_out:\n  - path: /b\n    reason: {row: M24.78}\n    mode: \"0644\"\n",
                "unknown field",
            ),
        ] {
            let text = format!("runtime:\n  - file: /a\n    mode: \"0644\"\n{text}");
            let refused = atomos_yaml::read::<Outputs>(&text).expect_err(&text);
            assert!(
                refused.to_string().contains(says),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
    }
}

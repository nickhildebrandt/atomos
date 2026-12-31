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

use std::fmt::Write as _;

use serde::Deserialize;

use super::reason::Reason;
use super::value::{Citations, ImagePath, Licence, Name, Word};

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
            .filter(|output| !matches!(output.kind, Kind::Directory { .. }))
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
            .filter(|output| !matches!(output.kind, Kind::Directory { .. }))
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
        Kind::Directory { .. } => format!("directory {}", output.path),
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
}

/// What an output is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A file, with its mode, and where in the build tree it is taken from
    /// for a build that installs nothing itself (cargo's) -- or, made from
    /// a template of the release where its build makes none (NSS's
    /// `nss.pc`), the template and its values.
    File {
        /// Its mode as shipped, which the output is given whatever the
        /// release's install left: libtool and OpenSSL install a shared
        /// library `0755`, and a library is not run (M24.2's evidence
        /// build; Debian's `dh_fixperms` makes it `0644` likewise).
        mode: Mode,
        /// Where the build leaves it, relative to the directory the build
        /// runs in: a cargo recipe's package directory (`../bzlib.h` is a
        /// file of the release beside it), never above the release's own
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
        /// The values its placeholders are given, where `from` is a
        /// template of the release rather than a file the build left; none
        /// otherwise.
        template: Option<Template>,
    },
    /// A symbolic link to `target`.
    Link {
        /// What it points to, as written into it.
        target: Word,
    },
    /// A directory, with everything the build installs below it: its
    /// files' modes as the release's install gives them, `0644` and `0755`
    /// -- or, for a build that installs nothing itself, where in the build
    /// tree it is taken from whole (NSS's public headers, `dist/public/nss`),
    /// its directories `0755` and its files `0644`.
    Directory {
        /// Where the build leaves it, relative to the directory the build
        /// runs in, as a file's `from` is; none where the release's install
        /// lays it.
        from: Option<Word>,
    },
}

/// The values a template's placeholders are given -- each `%name%` of it,
/// as NSS's templates write them and its `build.sh` fills them in
/// (`build.sh:398-414@NSS_3_135_RTM`) -- and where the release says them:
/// every placeholder of the template is given a value, and every value is a
/// placeholder's, or the file is not made.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawTemplate")]
pub struct Template {
    /// Each placeholder and its value, in the order written.
    pub values: Vec<Substitution>,
    /// Where the release fills the template in, or says what it is given.
    pub verified_in: Citations,
}

/// One placeholder of a template and the value it is given.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Substitution {
    /// The placeholder's name, written `%name%` in the template: letters,
    /// digits and `_`.
    pub placeholder: Placeholder,
    /// What it is replaced by.
    pub value: Substituted,
}

/// A placeholder's name: ASCII letters, digits and `_`, at most 64.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Placeholder(String);

impl Placeholder {
    /// The name as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Placeholder {
    type Error = Misdeclared;

    fn try_from(text: String) -> Result<Self, Misdeclared> {
        if !text.is_empty()
            && text.len() <= 64
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            Ok(Self(text))
        } else {
            Err(Misdeclared::Placeholder(text))
        }
    }
}

/// A placeholder's value: printable ASCII and spaces, at most 256, none a
/// `%`, which would begin another placeholder, and no line break.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Substituted(String);

impl Substituted {
    /// The value as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Substituted {
    type Error = Misdeclared;

    fn try_from(text: String) -> Result<Self, Misdeclared> {
        if !text.is_empty()
            && text.len() <= 256
            && text
                .bytes()
                .all(|byte| (byte.is_ascii_graphic() || byte == b' ') && byte != b'%')
        {
            Ok(Self(text))
        } else {
            Err(Misdeclared::Substituted(text))
        }
    }
}

/// Why a template was not filled in.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unfilled {
    /// A placeholder of the template no value is given for.
    #[error(
        "the template's placeholder %{0}% is given no value: the file would keep it, which no \
         reader of the file takes"
    )]
    Ungiven(String),
    /// A value given for no placeholder of the template.
    #[error(
        "the value of {0} is given for no placeholder of the template: the release's template \
         is not the one its recipe was written for"
    )]
    Unused(String),
}

/// `template` with each placeholder `%name%` of `values` replaced by its
/// value: a `%` that begins no placeholder -- one not followed by a name
/// of ASCII letters, digits and `_` and a closing `%` on the same line --
/// stays as it is.
///
/// # Errors
///
/// [`Unfilled::Ungiven`]: a placeholder of the template that `values` does
/// not name; [`Unfilled::Unused`]: a value of `values` for no placeholder of
/// it.
pub fn filled(template: &str, values: &[(String, String)]) -> Result<String, Unfilled> {
    let mut used = vec![false; values.len()];
    let mut text = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(at) = rest.find('%') {
        text.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let named = after.find('%').map(|end| &after[..end]).filter(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        });
        let Some(name) = named else {
            text.push('%');
            rest = after;
            continue;
        };
        let Some(given) = values
            .iter()
            .position(|(placeholder, _)| placeholder == name)
        else {
            return Err(Unfilled::Ungiven(name.to_owned()));
        };
        used[given] = true;
        text.push_str(&values[given].1);
        rest = &after[name.len() + 1..];
    }
    text.push_str(rest);
    match used.iter().position(|used| !used) {
        Some(unused) => Err(Unfilled::Unused(values[unused].0.clone())),
        None => Ok(text),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTemplate {
    values: Vec<Substitution>,
    verified_in: Citations,
}

impl TryFrom<RawTemplate> for Template {
    type Error = Misdeclared;

    fn try_from(raw: RawTemplate) -> Result<Self, Misdeclared> {
        if raw.values.is_empty() {
            return Err(Misdeclared::NoValues);
        }
        if let Some(again) = raw.values.iter().enumerate().find_map(|(at, value)| {
            raw.values[..at]
                .iter()
                .any(|before| before.placeholder == value.placeholder)
                .then(|| value.placeholder.as_str().to_owned())
        }) {
            return Err(Misdeclared::PlaceholderTwice(again));
        }
        Ok(Self {
            values: raw.values,
            verified_in: raw.verified_in,
        })
    }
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

/// Why an output as written is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
    #[error("the directory {0} is installed whole: no mode, template or target")]
    DirectoryFields(String),
    /// A link or a directory declared to open no libraries.
    #[error("{0} is no file: only a file is declared to open no libraries")]
    Unopenable(String),
    /// A template without the template it fills in.
    #[error("the file {0} is made from a template: from names the release's template")]
    TemplateUnnamed(String),
    /// A placeholder's name that is not one.
    #[error("{0:?}: a placeholder's name is ASCII letters, digits and _, at most 64")]
    Placeholder(String),
    /// A placeholder's value that is not one.
    #[error(
        "{0:?}: a placeholder's value is printable ASCII and spaces, at most 256, with no % and no \
         line break"
    )]
    Substituted(String),
    /// A template given no value.
    #[error("a template is given the value of each of its placeholders: none would make no file")]
    NoValues,
    /// A placeholder given twice.
    #[error("the placeholder {0} is given a value twice")]
    PlaceholderTwice(String),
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
    template: Option<Template>,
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
                if raw.template.is_some() && raw.from.is_none() {
                    return Err(Misdeclared::TemplateUnnamed(path.to_string()));
                }
                (
                    path,
                    Kind::File {
                        mode,
                        from: raw.from,
                        opens_no_libraries: raw.opens_no_libraries,
                        template: raw.template,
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
                if raw.mode.is_some() || raw.from.is_some() || raw.template.is_some() {
                    return Err(Misdeclared::LinkModed(path.to_string()));
                }
                (path, Kind::Link { target })
            }
            (None, None, Some(path)) => {
                if raw.mode.is_some() || raw.template.is_some() || raw.target.is_some() {
                    return Err(Misdeclared::DirectoryFields(path.to_string()));
                }
                (path, Kind::Directory { from: raw.from })
            }
            _ => {
                return Err(Misdeclared::NotOneKind);
            }
        };
        if raw.capabilities.is_some() {
            return Err(Misdeclared::Capabilities(path.to_string()));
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
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::{Kind, Mode, Output, Outputs, Unfilled, filled};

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
                template: None,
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
            Kind::Directory { from: None }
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

    /// Requirement: a file a build that installs nothing makes from a
    /// template of its release names the template (`from`) and gives each
    /// of its placeholders a value -- each placeholder once, its name a
    /// placeholder's, its value one line without `%` -- and a directory
    /// such a build leaves names where it is taken from whole (the brief
    /// of nssrecipe: NSS's `nss.pc`, from `pkg/pkg-config/nss.pc.in` as its
    /// `build.sh:396-414` fills it in, and its headers).
    ///
    /// Verifies: M24.18. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_template_names_its_file_and_gives_each_placeholder_once() {
        let made = output(
            "file: /usr/lib/pkgconfig/nss.pc\nmode: \"0644\"\nfrom: pkg/nss.pc.in\ntemplate:\n  \
             values:\n    - {placeholder: prefix, value: /usr}\n    - {placeholder: libdir, value: \
             \"${prefix}/lib\"}\n  verified_in: [build.sh:396-414]\n",
        )
        .expect("a template");
        let Kind::File {
            template: Some(template),
            ..
        } = made.kind
        else {
            panic!("a file made from a template");
        };
        let values: Vec<(&str, &str)> = (template.values.iter())
            .map(|value| (value.placeholder.as_str(), value.value.as_str()))
            .collect();
        assert_eq!(values, [("prefix", "/usr"), ("libdir", "${prefix}/lib")]);
        assert_eq!(
            output("directory: /usr/include/nss\nfrom: ../dist/public/nss\n")
                .expect("a directory taken whole")
                .kind,
            Kind::Directory {
                from: Some(
                    crate::value::Word::try_from("../dist/public/nss".to_owned()).expect("a word")
                )
            }
        );
        let templated = |values: &str| {
            output(&format!(
                "file: /a.pc\nmode: \"0644\"\nfrom: a.pc.in\ntemplate:\n  values: {values}\n  \
                 verified_in: [a:1]\n"
            ))
        };
        let long = "a".repeat(65);
        let wide = "a".repeat(257);
        templated(&format!(
            "[{{placeholder: {}, value: {}}}]",
            &long[..64],
            &wide[..256]
        ))
        .expect("at each bound");
        for (values, says) in [
            ("[]".to_owned(), "none would make no file"),
            (
                "[{placeholder: a, value: b}, {placeholder: a, value: c}]".to_owned(),
                "the placeholder a is given a value twice",
            ),
            (
                format!("[{{placeholder: {long}, value: b}}]"),
                "a placeholder's name is",
            ),
            (
                "[{placeholder: a-b, value: b}]".to_owned(),
                "a placeholder's name is",
            ),
            (
                "[{placeholder: \"\", value: b}]".to_owned(),
                "a placeholder's name is",
            ),
            (
                format!("[{{placeholder: a, value: {wide}}}]"),
                "a placeholder's value is",
            ),
            (
                "[{placeholder: a, value: \"100%\"}]".to_owned(),
                "a placeholder's value is",
            ),
            (
                "[{placeholder: a, value: \"a\\nb\"}]".to_owned(),
                "a placeholder's value is",
            ),
            (
                "[{placeholder: a, value: \"\"}]".to_owned(),
                "a placeholder's value is",
            ),
        ] {
            let refused = templated(&values).expect_err(&values);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{values}: {}",
                atomos_error::said(&refused)
            );
        }
        let value = "template:\n  values: [{placeholder: a, value: b}]\n  verified_in: [a:1]\n";
        for (text, says) in [
            (
                format!("file: /a\nmode: \"0644\"\n{value}"),
                "from names the release's template",
            ),
            (format!("link: /a\ntarget: b\n{value}"), "neither a mode"),
            (format!("directory: /a\n{value}"), "installed whole"),
        ] {
            let refused = output(&text).expect_err(&text);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Requirement: a template is filled in with each placeholder's value,
    /// a `%` that begins none kept as it is; a placeholder without a value
    /// and a value without its placeholder are refused, so that a release
    /// whose template changed does not lay a file half filled (the brief of
    /// nssrecipe): the texts written by hand.
    ///
    /// Verifies: M24.18. Technique: partition. Oracle: specification.
    #[test]
    fn a_template_is_filled_in_whole() {
        let values = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            (pairs.iter())
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect()
        };
        assert_eq!(
            filled(
                "prefix=%prefix%\nlibdir=%libdir%/x 100% %-% %%\n%prefix%",
                &values(&[("prefix", "/usr"), ("libdir", "${prefix}/lib")])
            ),
            Ok("prefix=/usr\nlibdir=${prefix}/lib/x 100% %-% %%\n/usr".to_owned())
        );
        assert_eq!(
            filled("%a% %b%", &values(&[("a", "1")])),
            Err(Unfilled::Ungiven("b".to_owned()))
        );
        assert_eq!(
            filled("%a%", &values(&[("a", "1"), ("c", "2")])),
            Err(Unfilled::Unused("c".to_owned()))
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: a template of any text, with each of its
        /// placeholders given a value, is filled in to that text with each
        /// placeholder replaced by its value (the brief of nssrecipe): the
        /// text built from its parts.
        ///
        /// Verifies: M24.18. Technique: property. Oracle: specification.
        #[test]
        fn a_template_of_any_text_is_filled_in_to_its_parts(
            parts in proptest::collection::vec(("[^%]{0,8}", 0..3_usize), 1..6),
            given in proptest::collection::vec("[ -$&-~]{1,6}", 3),
        ) {
            let names = ["a", "B_1", "c9"];
            let mut template = String::new();
            let mut expected = String::new();
            let mut used = [false; 3];
            for (text, name) in &parts {
                template.push_str(text);
                expected.push_str(text);
                let _ = write!(template, "%{}%", names[*name]);
                expected.push_str(&given[*name]);
                used[*name] = true;
            }
            let pairs: Vec<(String, String)> = (0..3)
                .filter(|&at| used[at])
                .map(|at| (names[at].to_owned(), given[at].clone()))
                .collect();
            proptest::prop_assert_eq!(filled(&template, &pairs), Ok(expected));
        }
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

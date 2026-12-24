// SPDX-License-Identifier: Apache-2.0

//! The pins: which protocols are generated, for which sides, from which
//! XML -- each file pinned by its SHA-256 -- and from which upstream
//! release, itself pinned by its archive's SHA-256 and the keys that may
//! sign it.
//!
//! The pins are one YAML file beside the XML, `protocols/pins.yaml` in
//! `atomos-wayland-protocols`:
//!
//! ```yaml
//! releases:
//!   - project: wayland
//!     version: 1.26.0
//!     sha256: 64176eaa...
//!     signers:
//!       - 6c79f656...
//! protocols:
//!   - module: wayland
//!     sides: [server]
//!     upstream: wayland
//!     path: protocol/wayland.xml
//!     sha256: cc860987...
//! ```
//!
//! A protocol may name the `version` it is generated at: every interface's
//! version is capped to it, and each request, event, enumeration and value
//! newer than it is left out, so that the code is exactly the version a
//! compositor serves -- a server chooses its version, and a message it
//! never serves is no arm of a `match` it must answer. The messages left
//! out are the last of each interface, as a protocol adds them, so the
//! opcodes of the rest are their own; XML that adds a message before one
//! it keeps is refused.
//!
//! A release is a freedesktop.org project's release tarball,
//! `<project>-<version>.tar.xz`: its SHA-256, and the pin of each primary
//! key that may sign it -- the SHA-256 of its key packet, which
//! `protocols/keys/<project>.pgp` holds. A protocol's `path` is where its
//! XML is in the release's tarball, and its file in `protocols/` is the
//! path's last part; a protocol of atomos's own names no `upstream`, and
//! its path is that file. [`read`] refuses pins that are not all of this,
//! [`sources`] XML that is not the file pinned, and [`written`] writes
//! pins as [`read`] reads them, for the update that pins a new release.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::protocol::Protocol;
use crate::reader::{MOST_BYTES, Refused, read as read_protocol};
use crate::{CORE, Side, Source, Tree};

/// Where the pins are, in the protocols' crate.
pub const PINS: &str = "protocols/pins.yaml";

/// Where the XML is, in the protocols' crate.
pub const PROTOCOLS: &str = "protocols";

/// Where the generated code is, in the protocols' crate.
pub const GENERATED: &str = "src/generated";

/// The protocols generated, and the releases they come from.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pins {
    /// The upstream releases.
    pub releases: Vec<Release>,
    /// The protocols, in the order their modules are generated.
    pub protocols: Vec<Pinned>,
}

/// One upstream release, its tarball pinned.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    /// The freedesktop.org project: `wayland-protocols`.
    pub project: String,
    /// Its version: `1.50`.
    pub version: String,
    /// The SHA-256 of its tarball, `<project>-<version>.tar.xz`.
    pub sha256: String,
    /// The pin of each primary key that may sign its tarballs.
    pub signers: Vec<String>,
}

impl Release {
    /// The file the keys that sign it are in, in the protocols' crate.
    #[must_use]
    pub fn keys(&self) -> PathBuf {
        Path::new(PROTOCOLS)
            .join("keys")
            .join(format!("{}.pgp", self.project))
    }
}

/// One protocol: its XML pinned, and what is generated of it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pinned {
    /// The module its code is in: `xdg_shell`.
    pub module: String,
    /// The sides generated.
    pub sides: Vec<Side>,
    /// The release it comes from; none for a protocol of atomos's own.
    #[serde(default)]
    pub upstream: Option<String>,
    /// Where its XML is in the release's tarball; for one of atomos's own,
    /// its file.
    pub path: String,
    /// The SHA-256 of its XML.
    pub sha256: String,
    /// The version it is generated at; none for the XML's own.
    #[serde(default)]
    pub version: Option<u32>,
}

impl Pinned {
    /// Its XML's file name in `protocols/`: the path's last part.
    #[must_use]
    pub fn file(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }
}

/// Why pins are refused, or a protocol is not the one pinned.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The pins are not atomos's YAML, or not the pins' shape.
    #[error("the pins are not read")]
    Malformed(#[source] atomos_yaml::Error),
    /// A value is not one its field takes.
    #[error("{field} {value:?} is no {takes}")]
    Value {
        /// The field.
        field: &'static str,
        /// The value.
        value: String,
        /// What the field takes.
        takes: &'static str,
    },
    /// A value that names one thing is given twice.
    #[error("{field} {value:?} is pinned twice")]
    Twice {
        /// The field.
        field: &'static str,
        /// The value.
        value: String,
    },
    /// A protocol names a release that is not pinned.
    #[error("the protocol {module} comes from {release}, which is not pinned")]
    Unreleased {
        /// The protocol's module.
        module: String,
        /// The release it names.
        release: String,
    },
    /// The core protocol's client side is asked for: it is
    /// `wayland-client`'s own, which hands out its display and registry.
    #[error("the core protocol's client side is wayland-client's own, and never generated")]
    CoreClient,
    /// A file is not read.
    #[error("{path} is not read")]
    Unread {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        cause: std::io::Error,
    },
    /// A protocol's XML is not the file pinned.
    #[error("{path} has the SHA-256 {found}, and the pins name {pinned}")]
    Changed {
        /// The file.
        path: PathBuf,
        /// The SHA-256 pinned.
        pinned: String,
        /// The SHA-256 found.
        found: String,
    },
    /// A protocol's XML is refused by the reader.
    #[error("{path} is no protocol")]
    Refused {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        cause: Refused,
    },
    /// The protocols' code is not generated.
    #[error("the code is not generated")]
    Ungenerated(#[source] crate::Error),
    /// A protocol capped at a version adds a message newer than it before
    /// one it keeps: leaving it out would change the kept one's opcode.
    #[error(
        "{path}: {interface}.{message} is newer than version {version} and comes before \
         a message of it, so the protocol cannot be capped there"
    )]
    Uncapped {
        /// The file.
        path: PathBuf,
        /// The interface.
        interface: String,
        /// The newer message.
        message: String,
        /// The version pinned.
        version: u32,
    },
}

/// The pins in `text`.
///
/// # Errors
///
/// [`Error::Malformed`] for text that is not the pins' YAML; a value that
/// is not one its field takes, a name given twice, a protocol from a
/// release not pinned, or the core protocol's client side, each its own
/// [`Error`].
pub fn read(text: &str) -> Result<Pins, Error> {
    let pins: Pins = atomos_yaml::read(text).map_err(Error::Malformed)?;
    for (at, release) in pins.releases.iter().enumerate() {
        check("project", &release.project, "project name", is_project)?;
        check("version", &release.version, "release version", is_version)?;
        check("sha256", &release.sha256, "SHA-256", is_sha256)?;
        if release.signers.is_empty() {
            return Err(Error::Value {
                field: "signers",
                value: String::new(),
                takes: "list of one key or more",
            });
        }
        for signer in &release.signers {
            check("signers", signer, "key pin", is_sha256)?;
        }
        once("signers", &release.signers)?;
        if pins.releases[..at]
            .iter()
            .any(|earlier| earlier.project == release.project)
        {
            return Err(twice("project", &release.project));
        }
    }
    for (at, pinned) in pins.protocols.iter().enumerate() {
        check("module", &pinned.module, "module name", is_module)?;
        check("sha256", &pinned.sha256, "SHA-256", is_sha256)?;
        let takes = if pinned.upstream.is_some() {
            check("path", &pinned.path, "path in a tarball", is_path)?;
            "path in a tarball, to an XML file"
        } else {
            check("path", &pinned.path, "file name", is_name)?;
            "file name of an XML file"
        };
        if Path::new(pinned.file())
            .extension()
            .is_none_or(|extension| extension != "xml")
        {
            return Err(Error::Value {
                field: "path",
                value: pinned.path.clone(),
                takes,
            });
        }
        if pinned.sides.is_empty() {
            return Err(Error::Value {
                field: "sides",
                value: String::new(),
                takes: "list of one side or both",
            });
        }
        let sides: Vec<&str> = pinned.sides.iter().map(|side| side.word()).collect();
        once("sides", &sides)?;
        if pinned.version == Some(0) {
            return Err(Error::Value {
                field: "version",
                value: "0".to_owned(),
                takes: "protocol version, 1 or more",
            });
        }
        if pinned.module == CORE && pinned.sides.contains(&Side::Client) {
            return Err(Error::CoreClient);
        }
        if let Some(release) = &pinned.upstream
            && !pins.releases.iter().any(|known| &known.project == release)
        {
            return Err(Error::Unreleased {
                module: pinned.module.clone(),
                release: release.clone(),
            });
        }
        let earlier = &pins.protocols[..at];
        if earlier.iter().any(|other| other.module == pinned.module) {
            return Err(twice("module", &pinned.module));
        }
        if earlier.iter().any(|other| other.file() == pinned.file()) {
            return Err(twice("path", pinned.file()));
        }
    }
    Ok(pins)
}

fn check(
    field: &'static str,
    value: &str,
    takes: &'static str,
    valid: fn(&str) -> bool,
) -> Result<(), Error> {
    if valid(value) {
        Ok(())
    } else {
        Err(Error::Value {
            field,
            value: value.to_owned(),
            takes,
        })
    }
}

fn twice(field: &'static str, value: &str) -> Error {
    Error::Twice {
        field,
        value: value.to_owned(),
    }
}

fn once<T: AsRef<str>>(field: &'static str, values: &[T]) -> Result<(), Error> {
    for (at, value) in values.iter().enumerate() {
        if values[..at]
            .iter()
            .any(|earlier| earlier.as_ref() == value.as_ref())
        {
            return Err(twice(field, value.as_ref()));
        }
    }
    Ok(())
}

/// A freedesktop.org project's name, as its tarballs are named: lower-case
/// letters, digits and hyphens, from a letter.
fn is_project(value: &str) -> bool {
    value.starts_with(|first: char| first.is_ascii_lowercase())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// A release's version: numbers, separated by dots.
fn is_version(value: &str) -> bool {
    value.split('.').all(|part| {
        !part.is_empty() && part.len() <= 9 && part.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// A SHA-256 as the pins write it: sixty-four lower-case hexadecimal
/// digits.
fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A Rust module's name, as the generated code is laid out by: lower-case
/// letters, digits and underscores, from a letter.
fn is_module(value: &str) -> bool {
    value.starts_with(|first: char| first.is_ascii_lowercase())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        && !crate::naming::is_keyword(value)
}

/// A file's name: letters, digits, dots, hyphens and underscores, from a
/// letter or digit -- never `.` or `..`, never hidden.
fn is_name(value: &str) -> bool {
    value.starts_with(|first: char| first.is_ascii_alphanumeric())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
}

/// A path in a tarball: file names, separated by slashes.
fn is_path(value: &str) -> bool {
    value.split('/').all(is_name)
}

/// `pins` written as [`read`] reads them: each value plain where it reads
/// as text, quoted where another reader of YAML would take it for a number.
#[must_use]
pub fn written(pins: &Pins) -> String {
    let mut text = String::from(
        "# The Wayland protocols generated, and the releases they come from:\n\
         # what atomos-wayland-scanner's pins module describes. Written by\n\
         # `cargo xtask wayland update`; read by `cargo xtask wayland\n\
         # regenerate` and by the test that holds the code to it.\n\
         releases:\n",
    );
    for release in &pins.releases {
        let _ = writeln!(text, "  - project: {}", scalar(&release.project));
        let _ = writeln!(text, "    version: {}", scalar(&release.version));
        let _ = writeln!(text, "    sha256: {}", scalar(&release.sha256));
        text.push_str("    signers:\n");
        for signer in &release.signers {
            let _ = writeln!(text, "      - {}", scalar(signer));
        }
    }
    text.push_str("protocols:\n");
    for pinned in &pins.protocols {
        let sides: Vec<&str> = pinned.sides.iter().map(|side| side.word()).collect();
        let _ = writeln!(text, "  - module: {}", scalar(&pinned.module));
        let _ = writeln!(text, "    sides: [{}]", sides.join(", "));
        if let Some(release) = &pinned.upstream {
            let _ = writeln!(text, "    upstream: {}", scalar(release));
        }
        let _ = writeln!(text, "    path: {}", scalar(&pinned.path));
        let _ = writeln!(text, "    sha256: {}", scalar(&pinned.sha256));
        if let Some(version) = pinned.version {
            let _ = writeln!(text, "    version: {version}");
        }
    }
    text
}

/// `value` plain, or in double quotes where it would not read as text: the
/// values [`read`] takes hold no quote, backslash or space to escape.
fn scalar(value: &str) -> String {
    if atomos_yaml::resolution(value) == atomos_yaml::Resolution::Text
        && atomos_yaml::elsewhere(value).is_none()
    {
        value.to_owned()
    } else {
        format!("\"{value}\"")
    }
}

/// The SHA-256 of `bytes`, as the pins write it.
#[must_use]
pub fn sha256(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::sha256(bytes))
}

/// The protocols `pins` names, each read from its XML in `protocols` and
/// held to its pin.
///
/// # Errors
///
/// [`Error::Unread`], [`Error::Changed`] or [`Error::Refused`] for the
/// first XML that is not read, not the file pinned, or no protocol.
pub fn sources(pins: &Pins, protocols: &Path) -> Result<Vec<Source>, Error> {
    pins.protocols
        .iter()
        .map(|pinned| {
            let path = protocols.join(pinned.file());
            let bytes = bounded(&path)?;
            let found = sha256(&bytes);
            if found != pinned.sha256 {
                return Err(Error::Changed {
                    path,
                    pinned: pinned.sha256.clone(),
                    found,
                });
            }
            source(pinned, &path, bytes)
        })
        .collect()
}

/// The protocol `pinned` names, read from `bytes`, the XML at `path`.
///
/// # Errors
///
/// [`Error::Value`] for XML that is not UTF-8, [`Error::Refused`] for XML
/// that is no protocol -- the reader's bound past for one read by
/// [`bounded`].
pub fn source(pinned: &Pinned, path: &Path, bytes: Vec<u8>) -> Result<Source, Error> {
    let text = String::from_utf8(bytes).map_err(|_| Error::Value {
        field: "path",
        value: pinned.path.clone(),
        takes: "XML file in UTF-8",
    })?;
    let mut protocol = read_protocol(&text).map_err(|cause| Error::Refused {
        path: path.to_path_buf(),
        cause,
    })?;
    if let Some(version) = pinned.version {
        protocol = capped(protocol, version, path)?;
    }
    Ok(Source {
        module: pinned.module.clone(),
        file: format!("{PROTOCOLS}/{}", pinned.file()),
        protocol,
        sides: pinned.sides.clone(),
    })
}

/// `protocol`, read from `path`, as version `version` speaks it: each
/// interface's version capped to it, and its requests, events,
/// enumerations and values newer than it left out.
///
/// # Errors
///
/// [`Error::Uncapped`] for a message newer than `version` before one that
/// is not.
fn capped(mut protocol: Protocol, version: u32, path: &Path) -> Result<Protocol, Error> {
    for interface in &mut protocol.interfaces {
        interface.version = interface.version.min(version);
        for messages in [&mut interface.requests, &mut interface.events] {
            let kept = messages
                .iter()
                .position(|message| message.since > version)
                .unwrap_or(messages.len());
            if messages[kept..]
                .iter()
                .any(|message| message.since <= version)
            {
                return Err(Error::Uncapped {
                    path: path.to_path_buf(),
                    interface: interface.name.clone(),
                    message: messages[kept].name.clone(),
                    version,
                });
            }
            messages.truncate(kept);
        }
        interface
            .enumerations
            .retain(|enumeration| enumeration.since <= version);
        for enumeration in &mut interface.enumerations {
            enumeration.entries.retain(|entry| entry.since <= version);
        }
    }
    Ok(protocol)
}

/// The file at `path`, read up to one byte past the reader's bound: a file
/// that large is refused by its pin or by the reader, never held whole.
///
/// # Errors
///
/// [`Error::Unread`] for a file that is not read.
pub fn bounded(path: &Path) -> Result<Vec<u8>, Error> {
    use std::io::Read as _;
    let unread = |cause| Error::Unread {
        path: path.to_path_buf(),
        cause,
    };
    let file = std::fs::File::open(path).map_err(unread)?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(MOST_BYTES).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut bytes)
        .map_err(unread)?;
    Ok(bytes)
}

/// The code of the protocols the pins in the crate at `root` name: what
/// `cargo xtask wayland regenerate` writes into its `src/generated`, and
/// what the test that holds the checked-in files to it compares them with.
///
/// # Errors
///
/// [`Error`] for pins that are not read, XML that is not the file pinned,
/// and code that is not generated.
pub fn regenerated(root: &Path) -> Result<Tree, Error> {
    let path = root.join(PINS);
    let bytes = bounded(&path)?;
    let text = String::from_utf8(bytes).map_err(|_| Error::Value {
        field: "pins",
        value: PINS.to_owned(),
        takes: "UTF-8 text",
    })?;
    let pins = read(&text)?;
    let sources = sources(&pins, &root.join(PROTOCOLS))?;
    crate::generate(&sources).map_err(Error::Ungenerated)
}

/// How a directory of generated code differs from the code generated.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Difference {
    /// A file generated that is not in the directory.
    Missing(PathBuf),
    /// A file in the directory that is not generated.
    Extra(PathBuf),
    /// A file whose bytes are not the ones generated.
    Changed(PathBuf),
}

/// How the files under `directory` differ from `tree`, byte for byte: every
/// file generated and no other, each with the bytes generated.
///
/// # Errors
///
/// [`Error::Unread`] for a directory or file that is not read.
pub fn differences(tree: &Tree, directory: &Path) -> Result<Vec<Difference>, Error> {
    let mut found = Vec::new();
    files(directory, Path::new(""), &mut found)?;
    let mut out = Vec::new();
    for path in &found {
        match tree.get(path) {
            None => out.push(Difference::Extra(path.clone())),
            // A file that does not read is not the one generated, and a link
            // is none whatever it leads to.
            Some(text)
                if is_link(&directory.join(path))
                    || std::fs::read(directory.join(path)).ok().as_deref()
                        != Some(text.as_bytes()) =>
            {
                out.push(Difference::Changed(path.clone()));
            }
            Some(_) => {}
        }
    }
    for path in tree.keys() {
        if !found.contains(path) {
            out.push(Difference::Missing(path.clone()));
        }
    }
    out.sort();
    Ok(out)
}

/// Whether `path` is a symbolic link.
fn is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink())
}

/// Every file under `directory/relative`, by its path relative to
/// `directory`; whatever is not a directory counts as a file, so that a
/// link or a socket where generated code belongs is a difference too.
fn files(directory: &Path, relative: &Path, out: &mut Vec<PathBuf>) -> Result<(), Error> {
    let here = directory.join(relative);
    let unread = |cause| Error::Unread {
        path: here.clone(),
        cause,
    };
    for entry in std::fs::read_dir(&here).map_err(unread)? {
        let entry = entry.map_err(unread)?;
        let path = relative.join(entry.file_name());
        if entry.file_type().map_err(unread)?.is_dir() {
            files(directory, &path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

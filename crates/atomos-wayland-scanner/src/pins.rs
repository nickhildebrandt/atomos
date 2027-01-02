// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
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
//!     interfaces:
//!       server: [wl_callback, wl_compositor, ...]
//! ```
//!
//! A side's `interfaces` are those it is generated for, where not all: the
//! core protocol's server side lists what the compositor serves, and leaves
//! out what `wayland-backend` serves itself (`wl_display`, `wl_registry`)
//! and what no compositor of atomos serves.
//!
//! A protocol may name the `version` it is generated at: every interface's
//! version is capped to it, and each request, event, enumeration and value
//! newer than it is left out, so that the code is exactly the version a
//! compositor serves -- a server chooses its version, and a message it
//! never serves is no arm of a `match` it must answer. The messages left
//! out are the last of each interface -- the reader holds an interface's
//! messages to one order of `since`, as libwayland's scanner asks -- so the
//! opcodes of the rest are their own.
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
//! A refusal of a pin names the file, and the line and column of the value
//! refused, as atomos-yaml read them.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::bounded;
use atomos_text_location::Location;
use atomos_yaml::Spanned;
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pins {
    /// The upstream releases.
    pub releases: Vec<Release>,
    /// The protocols, in the order their modules are generated.
    pub protocols: Vec<Pinned>,
}

/// One upstream release, its tarball pinned.
#[derive(Debug, Clone, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// The module its code is in: `xdg_shell`.
    pub module: String,
    /// The sides generated.
    pub sides: Vec<Side>,
    /// The release it comes from; none for a protocol of atomos's own.
    pub upstream: Option<String>,
    /// Where its XML is in the release's tarball; for one of atomos's own,
    /// its file.
    pub path: String,
    /// The SHA-256 of its XML.
    pub sha256: String,
    /// The version it is generated at; none for the XML's own.
    pub version: Option<u32>,
    /// For a side generated for some of the protocol's interfaces, those
    /// interfaces, by name; a side not here is generated for all.
    pub interfaces: BTreeMap<Side, Vec<String>>,
}

impl Pinned {
    /// Its XML's file name in `protocols/`: the path's last part.
    #[must_use]
    pub fn file(&self) -> &str {
        last_part(&self.path)
    }
}

atomos_error::error! {
    /// Why pins are refused, or a protocol is not the one pinned.
    #[derive(Debug)]
    pub enum Error {
        /// The pins are not atomos's YAML, or not the pins' shape.
        #[error("{file} is not read as the pins")]
        Malformed {
            /// The pins' file.
            file: String,
            /// Why, and where: boxed, as a refusal of YAML is large and
            /// every other is small.
            #[source]
            cause: Box<atomos_yaml::Error>,
        },
        /// A pin is refused: the file, the line and the column of its value,
        /// then why.
        #[error("{file}:{}:{}", at.line(), at.column())]
        Pin {
            /// The pins' file.
            file: String,
            /// Where the value refused is written.
            at: Location,
            /// Why.
            #[source]
            why: Invalid,
        },
        /// A file is not read.
        #[error("{path} is not read", path = path.display())]
        Unread {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            cause: std::io::Error,
        },
        /// A file is not UTF-8, as the pins and every protocol's XML are.
        #[error("{path} is not UTF-8", path = path.display())]
        Encoding {
            /// The file.
            path: PathBuf,
        },
        /// A protocol's XML is not the file pinned.
        #[error("{path} has the SHA-256 {found}, and the pins name {pinned}", path = path.display())]
        Changed {
            /// The file.
            path: PathBuf,
            /// The SHA-256 pinned.
            pinned: String,
            /// The SHA-256 found.
            found: String,
        },
        /// A protocol's XML is refused by the reader, which names the file,
        /// the line and the column.
        #[error(transparent)]
        Refused(Box<Refused>),
        /// The protocols' code is not generated.
        #[error("the code is not generated")]
        Ungenerated(#[source] crate::Error),
    }
}

atomos_error::error! {
    /// Why a pin is refused: what [`Error::Pin`] says after the place.
    #[derive(Debug)]
    pub enum Invalid {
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
        /// Interfaces are listed for a side that is not generated.
        #[error("interfaces are listed for the {side} side, which is not generated", side = side.word())]
        Unchosen {
            /// The side.
            side: Side,
        },
    }
}

/// The pins as written: each value with where it is, for a refusal to
/// name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    releases: Vec<WrittenRelease>,
    protocols: Vec<WrittenPinned>,
}

/// A release as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenRelease {
    project: Spanned<String>,
    version: Spanned<String>,
    sha256: Spanned<String>,
    signers: Spanned<Vec<Spanned<String>>>,
}

/// A protocol's pin as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenPinned {
    module: Spanned<String>,
    sides: Spanned<Vec<Spanned<Side>>>,
    #[serde(default)]
    upstream: Option<Spanned<String>>,
    path: Spanned<String>,
    sha256: Spanned<String>,
    #[serde(default)]
    version: Option<Spanned<u32>>,
    #[serde(default)]
    interfaces: Option<WrittenInterfaces>,
}

/// A protocol's interfaces as written, by side.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenInterfaces {
    #[serde(default)]
    server: Option<Spanned<Vec<Spanned<String>>>>,
    #[serde(default)]
    client: Option<Spanned<Vec<Spanned<String>>>>,
}

/// The pins in `text`, the text of `file`.
///
/// # Errors
///
/// [`Error::Malformed`] for text that is not the pins' YAML; [`Error::Pin`]
/// for a value that is not one its field takes, a name given twice, a
/// protocol from a release not pinned, the core protocol's client side, or
/// interfaces listed for a side not generated, at the value's line and
/// column.
pub fn read(text: &str, file: &str) -> Result<Pins, Error> {
    let written: Written = atomos_yaml::read(text).map_err(|cause| Error::Malformed {
        file: file.to_owned(),
        cause: Box::new(cause),
    })?;
    let checker = Checker { file };
    let releases = checker.releases(written.releases)?;
    let mut protocols: Vec<Pinned> = Vec::new();
    for pinned in written.protocols {
        let pinned = checker.pinned(pinned, &releases, &protocols)?;
        protocols.push(pinned);
    }
    Ok(Pins {
        releases,
        protocols,
    })
}

/// The checks of the pins of one file, each refusal at its value's place.
struct Checker<'a> {
    file: &'a str,
}

impl Checker<'_> {
    fn refused(&self, at: Location, why: Invalid) -> Error {
        Error::Pin {
            file: self.file.to_owned(),
            at,
            why,
        }
    }

    fn check(
        &self,
        field: &'static str,
        value: &Spanned<String>,
        takes: &'static str,
        valid: fn(&str) -> bool,
    ) -> Result<(), Error> {
        if valid(&value.value) {
            Ok(())
        } else {
            Err(self.value(field, value, takes))
        }
    }

    fn value(&self, field: &'static str, value: &Spanned<String>, takes: &'static str) -> Error {
        self.refused(
            value.defined,
            Invalid::Value {
                field,
                value: value.value.clone(),
                takes,
            },
        )
    }

    fn twice(&self, field: &'static str, value: &Spanned<String>) -> Error {
        self.refused(
            value.defined,
            Invalid::Twice {
                field,
                value: value.value.clone(),
            },
        )
    }

    /// The values of `values`, each held to `valid` and given once; the
    /// list not empty where `one` says what it takes.
    fn list(
        &self,
        field: &'static str,
        values: &Spanned<Vec<Spanned<String>>>,
        takes: &'static str,
        valid: fn(&str) -> bool,
        one: &'static str,
    ) -> Result<Vec<String>, Error> {
        if values.value.is_empty() {
            return Err(self.refused(
                values.defined,
                Invalid::Value {
                    field,
                    value: String::new(),
                    takes: one,
                },
            ));
        }
        let mut out: Vec<String> = Vec::with_capacity(values.value.len());
        for value in &values.value {
            self.check(field, value, takes, valid)?;
            if out.contains(&value.value) {
                return Err(self.twice(field, value));
            }
            out.push(value.value.clone());
        }
        Ok(out)
    }

    fn releases(&self, written: Vec<WrittenRelease>) -> Result<Vec<Release>, Error> {
        let mut releases: Vec<Release> = Vec::new();
        for release in written {
            self.check("project", &release.project, "project name", is_project)?;
            self.check("version", &release.version, "release version", is_version)?;
            self.check("sha256", &release.sha256, "SHA-256", is_sha256)?;
            let signers = self.list(
                "signers",
                &release.signers,
                "key pin",
                is_sha256,
                "list of one key or more",
            )?;
            if releases
                .iter()
                .any(|earlier| earlier.project == release.project.value)
            {
                return Err(self.twice("project", &release.project));
            }
            releases.push(Release {
                project: release.project.value,
                version: release.version.value,
                sha256: release.sha256.value,
                signers,
            });
        }
        Ok(releases)
    }

    /// `pinned`, checked, after the pins `earlier`.
    fn pinned(
        &self,
        pinned: WrittenPinned,
        releases: &[Release],
        earlier: &[Pinned],
    ) -> Result<Pinned, Error> {
        self.check("module", &pinned.module, "module name", is_module)?;
        self.check("sha256", &pinned.sha256, "SHA-256", is_sha256)?;
        let takes = if pinned.upstream.is_some() {
            self.check("path", &pinned.path, "path in a tarball", is_path)?;
            "path in a tarball, to an XML file"
        } else {
            self.check("path", &pinned.path, "file name", is_name)?;
            "file name of an XML file"
        };
        if Path::new(last_part(&pinned.path.value))
            .extension()
            .is_none_or(|extension| extension != "xml")
        {
            return Err(self.value("path", &pinned.path, takes));
        }
        if earlier
            .iter()
            .any(|other| other.module == pinned.module.value)
        {
            return Err(self.twice("module", &pinned.module));
        }
        if earlier
            .iter()
            .any(|other| other.file() == last_part(&pinned.path.value))
        {
            return Err(self.refused(
                pinned.path.defined,
                Invalid::Twice {
                    field: "path",
                    value: last_part(&pinned.path.value).to_owned(),
                },
            ));
        }
        let sides = self.sides(&pinned)?;
        if let Some(version) = &pinned.version
            && version.value == 0
        {
            return Err(self.refused(
                version.defined,
                Invalid::Value {
                    field: "version",
                    value: "0".to_owned(),
                    takes: "protocol version, 1 or more",
                },
            ));
        }
        if let Some(release) = &pinned.upstream
            && !releases.iter().any(|known| known.project == release.value)
        {
            return Err(self.refused(
                release.defined,
                Invalid::Unreleased {
                    module: pinned.module.value.clone(),
                    release: release.value.clone(),
                },
            ));
        }
        let mut interfaces = BTreeMap::new();
        let chosen = pinned.interfaces.map(|written| {
            [
                (Side::Server, written.server),
                (Side::Client, written.client),
            ]
        });
        for (side, listed) in chosen.into_iter().flatten() {
            let Some(listed) = listed else {
                continue;
            };
            if !sides.contains(&side) {
                return Err(self.refused(listed.defined, Invalid::Unchosen { side }));
            }
            let names = self.list(
                "interfaces",
                &listed,
                "interface name",
                is_interface,
                "list of one interface or more",
            )?;
            interfaces.insert(side, names);
        }
        Ok(Pinned {
            module: pinned.module.value,
            sides,
            upstream: pinned.upstream.map(|release| release.value),
            path: pinned.path.value,
            sha256: pinned.sha256.value,
            version: pinned.version.map(|version| version.value),
            interfaces,
        })
    }

    /// The sides of `pinned`: one or both, each once, never the core
    /// protocol's client.
    fn sides(&self, pinned: &WrittenPinned) -> Result<Vec<Side>, Error> {
        if pinned.sides.value.is_empty() {
            return Err(self.refused(
                pinned.sides.defined,
                Invalid::Value {
                    field: "sides",
                    value: String::new(),
                    takes: "list of one side or both",
                },
            ));
        }
        let mut sides: Vec<Side> = Vec::new();
        for side in &pinned.sides.value {
            if sides.contains(&side.value) {
                return Err(self.refused(
                    side.defined,
                    Invalid::Twice {
                        field: "sides",
                        value: side.value.word().to_owned(),
                    },
                ));
            }
            if pinned.module.value == CORE && side.value == Side::Client {
                return Err(self.refused(side.defined, Invalid::CoreClient));
            }
            sides.push(side.value);
        }
        Ok(sides)
    }
}

/// A path's last part: its file's name.
fn last_part(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// An interface's name: lower-case letters, digits and underscores, from a
/// letter, as every protocol names one.
fn is_interface(value: &str) -> bool {
    value.starts_with(|first: char| first.is_ascii_lowercase())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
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
         # what atomos-wayland-scanner's pins module describes. @generated by\n\
         # `cargo xtask protocol update`; read by `cargo xtask build generated` and by\n\
         # the test that holds the code to it.\n\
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
        if !pinned.interfaces.is_empty() {
            text.push_str("    interfaces:\n");
            for (side, listed) in &pinned.interfaces {
                let names: Vec<String> = listed.iter().map(|name| scalar(name)).collect();
                let _ = writeln!(text, "      {}: [{}]", side.word(), names.join(", "));
            }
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
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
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
            let bytes = contents(&path)?;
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
/// [`Error::Encoding`] for XML that is not UTF-8, [`Error::Refused`] for XML
/// that is no protocol -- the reader's bound past for one read by
/// [`contents`].
pub fn source(pinned: &Pinned, path: &Path, bytes: Vec<u8>) -> Result<Source, Error> {
    let text = String::from_utf8(bytes).map_err(|_| Error::Encoding {
        path: path.to_path_buf(),
    })?;
    let mut protocol = read_protocol(&text, &path.to_string_lossy())
        .map_err(|refused| Error::Refused(Box::new(refused)))?;
    if let Some(version) = pinned.version {
        protocol = capped(protocol, version);
    }
    Ok(Source {
        module: pinned.module.clone(),
        file: format!("{PROTOCOLS}/{}", pinned.file()),
        protocol,
        sides: pinned.sides.clone(),
        interfaces: pinned.interfaces.clone(),
    })
}

/// `protocol` as version `version` speaks it: each interface's version
/// capped to it, and its requests, events, enumerations and values newer
/// than it left out. The reader holds each interface's messages to one
/// order of `since`, so the messages left out are the last of their
/// interface, and every kept one keeps its opcode.
fn capped(mut protocol: Protocol, version: u32) -> Protocol {
    for interface in &mut protocol.interfaces {
        interface.version = interface.version.min(version);
        interface
            .requests
            .retain(|message| message.since <= version);
        interface.events.retain(|message| message.since <= version);
        interface
            .enumerations
            .retain(|enumeration| enumeration.since <= version);
        for enumeration in &mut interface.enumerations {
            enumeration.entries.retain(|entry| entry.since <= version);
        }
    }
    protocol
}

/// The file at `path`, read whole through the one bounded read
/// (`atomos_syscall_process::bounded`) to the reader's bound: a file larger
/// than [`MOST_BYTES`] is refused as one not read, never held whole.
///
/// # Errors
///
/// [`Error::Unread`] for a file that is not read, or is larger than
/// [`MOST_BYTES`].
pub fn contents(path: &Path) -> Result<Vec<u8>, Error> {
    let unread = |cause| Error::Unread {
        path: path.to_path_buf(),
        cause,
    };
    let file = std::fs::File::open(path).map_err(unread)?;
    let most = u64::try_from(MOST_BYTES).unwrap_or(u64::MAX);
    bounded::read(file, most)
        .map_err(std::io::Error::from)
        .map_err(unread)
}

/// The code of the protocols the pins in the crate at `root` name: what
/// `cargo xtask build generated wayland` writes into its `src/generated`, and
/// what the test that holds the checked-in files to it compares them with.
///
/// # Errors
///
/// [`Error`] for pins that are not read, XML that is not the file pinned,
/// and code that is not generated.
pub fn regenerated(root: &Path) -> Result<Tree, Error> {
    let path = root.join(PINS);
    let bytes = contents(&path)?;
    let text = String::from_utf8(bytes).map_err(|_| Error::Encoding { path: path.clone() })?;
    let pins = read(&text, &path.to_string_lossy())?;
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

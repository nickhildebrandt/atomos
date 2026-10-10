// SPDX-License-Identifier: Apache-2.0

//! The file, in and out.
//!
//! Read with `serde-saphyr`, the same parser the image's own configuration uses,
//! so that two YAML files in one project are not two dialects. Written by hand,
//! because what the installer leaves on a disk is read by people at the worst
//! moment: it carries the comments that say what each line is for, and the order
//! is fixed so that two machines bound the same way have identical files (§13).

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::Deserialize;
use serde_saphyr::Spanned;

use crate::{Bond, Key, Mode, Pool, Refused, Settings, Unlocking, VERSION, Wiring, check::Error};

/// A line and a column in the file.
pub(crate) type Position = (u64, u64);

/// Where each thing a refusal can name was written, so that the refusal can
/// point at the line (§6). Of a name written twice, the second: that is the one
/// the refusal is about.
#[derive(Debug, Default)]
pub(crate) struct Places {
    pub(crate) version: Option<Position>,
    pub(crate) hostname: Option<Position>,
    pub(crate) unlock: Option<Position>,
    pub(crate) bonds: BTreeMap<String, Position>,
    pub(crate) modes: BTreeMap<String, Position>,
    pub(crate) networks: BTreeMap<String, Position>,
    pub(crate) ports: BTreeMap<String, Position>,
    pub(crate) pools: BTreeMap<String, Position>,
    pub(crate) disks: BTreeMap<String, Position>,
    pub(crate) layout: Option<Position>,
}

fn at<T>(spanned: &Spanned<T>) -> Position {
    (spanned.defined.line(), spanned.defined.column())
}

/// The file as `serde` sees it.
///
/// Separate from [`Settings`] rather than derived on it, because what is
/// convenient to parse and what is convenient to use are different shapes: the
/// version is a field here and a refusal there, and `vault.unlock` is a word
/// here and a type there.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// Which version wrote it.
    settings: Spanned<u32>,
    /// What the machine is called.
    hostname: Spanned<String>,
    /// Sockets bundled into one port.
    #[serde(default)]
    bonds: Vec<Bonded>,
    /// The wiring, network by network.
    #[serde(default)]
    networks: Vec<Wired>,
    /// The disks, pool by pool.
    #[serde(default)]
    storage: Vec<Made>,
    /// How the vault opens.
    vault: Vault,
    /// The storage layout this machine was installed against.
    #[serde(default)]
    layout: Option<Spanned<String>>,
}

/// One bond's sockets.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bonded {
    name: Spanned<String>,
    #[serde(default)]
    mode: Option<Spanned<String>>,
    ports: Vec<Spanned<String>>,
}

/// One network's socket.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wired {
    name: Spanned<String>,
    port: Spanned<String>,
    tagged: bool,
}

/// One pool's disks.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Made {
    pool: Spanned<String>,
    disks: Vec<Spanned<String>>,
    #[serde(default)]
    adopt: bool,
}

/// How the vault opens.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vault {
    unlock: Spanned<String>,
}

/// Just the version, read before anything else.
///
/// A later atomos may have added a field, and what says so is the version, not
/// the field it added: read strictly first, such a file would be "not a
/// settings file".
#[derive(Debug, Deserialize)]
struct JustTheVersion {
    settings: Spanned<u32>,
}

/// What the parser said, for the person who wrote the file.
///
/// Without the lines it quotes, which may hold the passphrase a file was
/// never meant to have; without the position it ends on, which the refusal
/// puts in front; and in the file's terms ([`InTheFileSTerms`]). The
/// configuration's reader does the same for its file -- this crate depends on
/// nothing, so the few lines are its own.
fn parser_said(error: &serde_saphyr::Error) -> String {
    let said = error
        .without_snippet()
        .render_with_formatter(&InTheFileSTerms);
    error
        .location()
        .and_then(|at| {
            said.strip_suffix(&format!(" at line {}, column {}", at.line(), at.column()))
        })
        .unwrap_or(&said)
        .to_owned()
}

/// The parser's words for a person rather than for the program calling it:
/// its own formatter for people, which leaves out its advice to its caller,
/// and YAML's grammar said as the file is written. The same as the
/// configuration reader's, `atomos_config`'s `InTheFileSTerms`.
struct InTheFileSTerms;

impl serde_saphyr::MessageFormatter for InTheFileSTerms {
    fn format_message<'a>(&self, error: &'a serde_saphyr::Error) -> Cow<'a, str> {
        use serde_saphyr::Error;
        match error {
            Error::Unexpected {
                expected: "mapping start",
                ..
            } => "expected `key: value` lines here, and found a list or a single value".into(),
            Error::Unexpected {
                expected: "sequence start",
                ..
            } => "expected a list here, and found `key: value` lines or a single value".into(),
            Error::Unexpected {
                expected: "string scalar",
                ..
            } => "expected a single value here, and found a list or `key: value` lines".into(),
            Error::NullIntoString { .. } => {
                "expected a value here, and found none: nothing written, `~` and `null` all \
                 mean no value"
                    .into()
            }
            // Named by the type it was to become, which is this program's word.
            // Only the widths this file has: another falls back to the
            // library's words rather than to a line no file reaches.
            Error::InvalidScalar { ty: "boolean", .. } => "expected true or false here".into(),
            Error::InvalidScalar { ty: "u32", .. } => up_to(u32::MAX.into()),
            _ => serde_saphyr::UserMessageFormatter.format_message(error),
        }
    }
}

/// What a field of a whole number type takes.
fn up_to(largest: u64) -> Cow<'static, str> {
    format!("expected a whole number from 0 to {largest} here").into()
}

/// Read a settings file.
///
/// # Errors
///
/// [`Error::Unreadable`] for something that is not this file at all,
/// [`Error::Later`] or [`Error::Earlier`] for a version this atomos does not
/// know, and [`Error::Unusable`] for a word where a choice was expected.
pub(crate) fn read(written: &str) -> Result<(Settings, Places), Refused> {
    if let Ok(version) = serde_saphyr::from_str::<JustTheVersion>(written)
        && version.settings.value != VERSION
    {
        let wrote = version.settings.value;
        let error = if wrote > VERSION {
            Error::Later {
                wrote,
                known: VERSION,
            }
        } else {
            Error::Earlier {
                wrote,
                known: VERSION,
            }
        };
        let places = Places {
            version: Some(at(&version.settings)),
            ..Places::default()
        };
        return Err(Refused::at(error, &places));
    }

    let file: File = serde_saphyr::from_str(written).map_err(|error| {
        Refused::at(
            Error::Unreadable {
                why: parser_said(&error),
                at: error.location().map(|at| (at.line(), at.column())),
            },
            &Places::default(),
        )
    })?;

    let places = places_of(&file);
    let by = match file.vault.unlock.value.as_str() {
        "passphrase" => Key::Passphrase,
        "tpm" => Key::Tpm,
        other => {
            return Err(Refused::at(
                Error::Unusable {
                    field: "vault.unlock",
                    value: other.to_owned(),
                    expected: "passphrase, or tpm",
                },
                &places,
            ));
        }
    };

    let bonds = bonds(file.bonds, &places)?;

    let settings = Settings {
        hostname: file.hostname.value,
        bonds,
        networks: file
            .networks
            .into_iter()
            .map(|wired| Wiring {
                name: wired.name.value,
                port: wired.port.value,
                tagged: wired.tagged,
            })
            .collect(),
        storage: file
            .storage
            .into_iter()
            .map(|made| Pool {
                pool: made.pool.value,
                disks: made.disks.into_iter().map(|disk| disk.value).collect(),
                adopt: made.adopt,
            })
            .collect(),
        vault: Unlocking { by },
        layout: file.layout.map(|layout| layout.value),
    };
    Ok((settings, places))
}

/// Where everything a refusal can name was written.
fn places_of(file: &File) -> Places {
    let mut places = Places {
        version: Some(at(&file.settings)),
        hostname: Some(at(&file.hostname)),
        unlock: Some(at(&file.vault.unlock)),
        layout: file.layout.as_ref().map(at),
        ..Places::default()
    };
    for bonded in &file.bonds {
        places
            .bonds
            .insert(bonded.name.value.clone(), at(&bonded.name));
        if let Some(mode) = &bonded.mode {
            places.modes.insert(mode.value.clone(), at(mode));
        }
        for port in &bonded.ports {
            places.ports.insert(port.value.clone(), at(port));
        }
    }
    for wired in &file.networks {
        places
            .networks
            .insert(wired.name.value.clone(), at(&wired.name));
        places
            .ports
            .insert(wired.port.value.clone(), at(&wired.port));
    }
    for made in &file.storage {
        places.pools.insert(made.pool.value.clone(), at(&made.pool));
        for disk in &made.disks {
            places.disks.insert(disk.value.clone(), at(disk));
        }
    }
    places
}

/// The bonds as the file has them, each in its mode: written by its name, or
/// LACP where the file names none.
fn bonds(written: Vec<Bonded>, places: &Places) -> Result<Vec<Bond>, Refused> {
    let mut bonds = Vec::with_capacity(written.len());
    for bonded in written {
        let mode = match &bonded.mode {
            None => Mode::Lacp,
            Some(written) => Mode::ALL
                .into_iter()
                .find(|mode| mode.word() == written.value)
                .ok_or_else(|| {
                    Refused::at(
                        Error::Unusable {
                            field: "bonds.mode",
                            value: written.value.clone(),
                            expected: "lacp, active-backup, balance-rr, balance-xor, balance-tlb \
                                       or balance-alb; without one, lacp",
                        },
                        places,
                    )
                })?,
        };
        bonds.push(Bond {
            name: bonded.name.value,
            mode,
            ports: bonded.ports.into_iter().map(|port| port.value).collect(),
        });
    }
    Ok(bonds)
}

/// Text as YAML reads it back unchanged: in double quotes, with the quote, the
/// backslash and every control character escaped.
///
/// Every value that is text is written this way, whatever it holds: plain,
/// a serial with a comma in it came back as two disks, one with ` #` in it came
/// back cut off at the comment, and a `]` made the reader refuse the writer's
/// own file. A control character the reader refuses is still escaped, so that
/// a newline in a value cannot write a line of its own.
fn quoted(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' | '\\' => {
                out.push('\\');
                out.push(character);
            }
            control if control.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(control));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Write a settings file, comments and all.
pub(crate) fn write(settings: &Settings) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(512);

    let _ = writeln!(
        out,
        "# Which machine this is. Written when it was installed, kept across \
         every update.\n\
         # No secret belongs in here: a passphrase, a key and a password are \
         the vault's.\n\
         settings: {VERSION}\n\
         \n\
         # What this machine is called. Asked for once, at installation.\n\
         hostname: {}",
        quoted(&settings.hostname)
    );

    if !settings.bonds.is_empty() {
        let _ = writeln!(
            out,
            "\n# Sockets bundled into one port, by their hardware addresses. A \
             network's port\n\
             # names a bond as it names a socket, and the bond is then its port."
        );
        let _ = writeln!(out, "bonds:");
        for bond in &settings.bonds {
            let ports: Vec<String> = bond.ports.iter().map(|port| quoted(port)).collect();
            let _ = writeln!(out, "  - name: {}", quoted(&bond.name));
            let _ = writeln!(out, "    mode: {}", bond.mode.word());
            let _ = writeln!(out, "    ports: [{}]", ports.join(", "));
        }
    }

    if !settings.networks.is_empty() {
        let _ = writeln!(
            out,
            "\n# Which socket each network is on, by the hardware address of the \
             interface,\n\
             # or which bond. Exactly one network per port arrives untagged; any \
             number\n\
             # arrive tagged on top."
        );
        let _ = writeln!(out, "networks:");
        for wiring in &settings.networks {
            let _ = writeln!(out, "  - name: {}", quoted(&wiring.name));
            let _ = writeln!(out, "    port: {}", quoted(&wiring.port));
            let _ = writeln!(out, "    tagged: {}", wiring.tagged);
        }
    }

    if !settings.storage.is_empty() {
        let _ = writeln!(
            out,
            "\n# Which disks each pool is made of, by serial number -- never by \
             /dev path,\n\
             # which is where the kernel happened to find them this boot."
        );
        let _ = writeln!(out, "storage:");
        for pool in &settings.storage {
            let disks: Vec<String> = pool.disks.iter().map(|disk| quoted(disk)).collect();
            let _ = writeln!(out, "  - pool: {}", quoted(&pool.pool));
            let _ = writeln!(out, "    disks: [{}]", disks.join(", "));
            let _ = writeln!(out, "    adopt: {}", pool.adopt);
        }
    }

    let _ = writeln!(
        out,
        "\n# How the vault is opened here. The choice was made when the image \
         was built.\n\
         vault:\n\
         \x20 unlock: {}",
        settings.vault.by.word()
    );

    if let Some(layout) = &settings.layout {
        let _ = writeln!(
            out,
            "\n# The storage layout this machine was installed against. An \
             update that would\n\
             # change it is a barrier, never a surprise.\n\
             layout: {}",
            quoted(layout)
        );
    }
    out
}

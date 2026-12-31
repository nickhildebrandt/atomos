// SPDX-License-Identifier: Apache-2.0

//! The file, in and out.
//!
//! Read with `atomos-yaml`, the same reader the image's own configuration uses,
//! so that two YAML files in one project are not two dialects, and a refusal
//! says what it says in the file's terms (decision 0126). Written by hand,
//! because what the installer leaves on a disk is read by people at the worst
//! moment: it carries the comments that say what each line is for, and the order
//! is fixed so that two machines bound the same way have identical files (§13).

use std::collections::BTreeMap;

use atomos_yaml::Spanned;
use serde::Deserialize;

use crate::{Bond, Mode, Pool, Refused, Settings, Wiring, check::Error};

/// A line and a column in the file.
pub(crate) type Position = (u64, u64);

/// Where each thing a refusal can name was written, so that the refusal can
/// point at the line (§6). Of a name written twice, the second: that is the one
/// the refusal is about.
#[derive(Debug, Default)]
pub(crate) struct Places {
    pub(crate) hostname: Option<Position>,
    pub(crate) bonds: BTreeMap<String, Position>,
    pub(crate) modes: BTreeMap<String, Position>,
    pub(crate) networks: BTreeMap<String, Position>,
    pub(crate) sockets: BTreeMap<String, Position>,
    pub(crate) pools: BTreeMap<String, Position>,
    pub(crate) disks: BTreeMap<String, Position>,
    pub(crate) boot: BTreeMap<String, Position>,
    pub(crate) layout: Option<Position>,
}

fn at<T>(spanned: &Spanned<T>) -> Position {
    (spanned.defined.line(), spanned.defined.column())
}

/// The file as `serde` sees it.
///
/// Separate from [`Settings`] rather than derived on it, because what is
/// convenient to parse and what is convenient to use are different shapes:
/// a bond's mode is a word here and a type there.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// What the machine is called, where the file names it: left out for a
    /// class's machine, never written empty.
    #[serde(default, deserialize_with = "written")]
    hostname: Option<Spanned<String>>,
    /// Sockets bundled into one.
    #[serde(default)]
    bonds: Vec<Bonded>,
    /// The wiring, network by network.
    #[serde(default)]
    networks: Vec<Wired>,
    /// The disks of the boot set.
    #[serde(default)]
    boot: Vec<Spanned<String>>,
    /// The disks, pool by pool.
    #[serde(default)]
    pools: Vec<Made>,
    /// The storage layout this machine was installed against.
    #[serde(default)]
    layout: Option<Spanned<String>>,
}

/// A field that may be left out, and is a value where it is written: `key:`
/// with nothing after it is refused as a value that is missing, not read as
/// the field left out.
fn written<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// One bond's sockets.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bonded {
    name: Spanned<String>,
    #[serde(default)]
    mode: Option<Spanned<String>>,
    sockets: Vec<Spanned<String>>,
}

/// One network's socket.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wired {
    network: Spanned<String>,
    socket: Spanned<String>,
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

/// Of a file of any form, its name alone (`Settings::machine_named`): no
/// key is refused, so that a field added, renamed or held to a newer rule
/// never hides whose file it is.
#[derive(Debug, Deserialize)]
struct Name {
    /// What the machine is called, where the file names it.
    #[serde(default)]
    hostname: Option<String>,
}

/// The machine `written` names, held to the rule of a machine's name.
pub(crate) fn named(written: &str) -> Option<String> {
    let name: Name = atomos_yaml::read(written).ok()?;
    name.hostname
        .filter(|hostname| crate::check::hostname(hostname).is_ok())
}

/// Read a settings file.
///
/// # Errors
///
/// [`Error::Unreadable`] for something that is not this file at all, and
/// [`Error::Unusable`] for a word where a choice was expected. No version is
/// read: the reader keeps itself compatible with every earlier form of the
/// file once there is a stable one (§13a).
pub(crate) fn read(written: &str) -> Result<(Settings, Places), Refused> {
    let file: File = atomos_yaml::read(written).map_err(|error| {
        Refused::at(
            Error::Unreadable {
                why: error.kind().to_string(),
                at: Some(error.location())
                    .filter(|at| at.is_known())
                    .map(|at| (at.line(), at.column())),
            },
            &Places::default(),
        )
    })?;

    let places = places_of(&file);
    let bonds = bonds(file.bonds, &places)?;

    let settings = Settings {
        hostname: file.hostname.map(|hostname| hostname.value),
        bonds,
        networks: file
            .networks
            .into_iter()
            .map(|wired| Wiring {
                network: wired.network.value,
                socket: wired.socket.value,
                tagged: wired.tagged,
            })
            .collect(),
        boot: file.boot.into_iter().map(|disk| disk.value).collect(),
        pools: file
            .pools
            .into_iter()
            .map(|made| Pool {
                pool: made.pool.value,
                disks: made.disks.into_iter().map(|disk| disk.value).collect(),
                adopt: made.adopt,
            })
            .collect(),
        layout: file.layout.map(|layout| layout.value),
    };
    Ok((settings, places))
}

/// Where everything a refusal can name was written.
fn places_of(file: &File) -> Places {
    let mut places = Places {
        hostname: file.hostname.as_ref().map(at),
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
        for socket in &bonded.sockets {
            places.sockets.insert(socket.value.clone(), at(socket));
        }
    }
    for wired in &file.networks {
        places
            .networks
            .insert(wired.network.value.clone(), at(&wired.network));
        places
            .sockets
            .insert(wired.socket.value.clone(), at(&wired.socket));
    }
    // Of a disk named twice, the second: the one the refusal is about.
    for disk in &file.boot {
        places.boot.insert(disk.value.clone(), at(disk));
    }
    for made in &file.pools {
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
            sockets: bonded
                .sockets
                .into_iter()
                .map(|socket| socket.value)
                .collect(),
        });
    }
    Ok(bonds)
}

/// Text as YAML reads it back unchanged: in double quotes, with the quote, the
/// backslash, every control character and every other character atomos's
/// YAML holds only escaped -- the byte order mark and the noncharacters
/// U+FFFE and U+FFFF ([`atomos_yaml::events::holds`]) -- escaped.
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
            held if held.is_control() || !atomos_yaml::events::holds(held) => {
                let _ = write!(out, "\\u{:04x}", u32::from(held));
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
        "# Which machine this is. Written when it was installed, or derived by the \
         build of a\n\
         # virtual machine, and kept across every update.\n\
         # No secret belongs in here: a passphrase, a key and a password are \
         the vault's.\n"
    );
    match &settings.hostname {
        Some(name) => {
            let _ = writeln!(
                out,
                "# What this machine is called: asked for once, at installation, or a \
                 virtual\n\
                 # machine's name in its project.\n\
                 hostname: {}",
                quoted(name)
            );
        }
        None => {
            let _ = writeln!(
                out,
                "# No name here: a machine of a class, which its image names at boot by the\n\
                 # class's name and its machine ID."
            );
        }
    }

    if !settings.bonds.is_empty() {
        let _ = writeln!(
            out,
            "\n# Sockets bundled into one, by their hardware addresses. A \
             network's socket\n\
             # names a bond as it names a hardware address, and the bond is then \
             its socket."
        );
        let _ = writeln!(out, "bonds:");
        for bond in &settings.bonds {
            let sockets: Vec<String> = bond.sockets.iter().map(|socket| quoted(socket)).collect();
            let _ = writeln!(out, "  - name: {}", quoted(&bond.name));
            let _ = writeln!(out, "    mode: {}", bond.mode.word());
            let _ = writeln!(out, "    sockets: [{}]", sockets.join(", "));
        }
    }

    if !settings.networks.is_empty() {
        let _ = writeln!(
            out,
            "\n# Which socket each network is on, by the hardware address of the \
             interface,\n\
             # or which bond. Exactly one network per socket arrives untagged; any \
             number\n\
             # arrive tagged on top."
        );
        let _ = writeln!(out, "networks:");
        for wiring in &settings.networks {
            let _ = writeln!(out, "  - network: {}", quoted(&wiring.network));
            let _ = writeln!(out, "    socket: {}", quoted(&wiring.socket));
            let _ = writeln!(out, "    tagged: {}", wiring.tagged);
        }
    }

    if !settings.boot.is_empty() {
        let disks: Vec<String> = settings.boot.iter().map(|disk| quoted(disk)).collect();
        let _ = writeln!(
            out,
            "\n# Which disks carry the boot region, by serial number, in the order the\n\
             # firmware tries them. Every other disk of a pool carries its member alone.\n\
             boot: [{}]",
            disks.join(", ")
        );
    }

    if !settings.pools.is_empty() {
        let _ = writeln!(
            out,
            "\n# Which disks each pool is made of, by serial number -- never by \
             /dev path,\n\
             # which is where the kernel happened to find them this boot."
        );
        let _ = writeln!(out, "pools:");
        for pool in &settings.pools {
            let disks: Vec<String> = pool.disks.iter().map(|disk| quoted(disk)).collect();
            let _ = writeln!(out, "  - pool: {}", quoted(&pool.pool));
            let _ = writeln!(out, "    disks: [{}]", disks.join(", "));
            let _ = writeln!(out, "    adopt: {}", pool.adopt);
        }
    }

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

#[cfg(test)]
mod tests {
    use super::File;

    /// The decision record whose amendment holds the layout's table.
    const RECORD: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md"
    );

    /// The keys the settings file reads, as its reader offers them when it
    /// is handed one it does not: one no key is, as none has a hyphen.
    fn read_keys() -> Vec<String> {
        match atomos_yaml::read::<File>("layout-probe: 0\n")
            .err()
            .as_ref()
            .map(atomos_yaml::Error::kind)
        {
            Some(atomos_yaml::Kind::UnknownField { expected, .. }) => {
                expected.iter().map(|key| (*key).to_owned()).collect()
            }
            other => panic!("the probe is refused as a key the file does not take: {other:?}"),
        }
    }

    /// The keys the layout's table (decision 0282, L2) gives the
    /// installation as their home.
    fn installation_rows() -> Vec<String> {
        let text = std::fs::read_to_string(RECORD).expect("the record");
        let (_, after) = text
            .split_once("### L2. The keys read today and their homes")
            .expect("the layout's table");
        let (section, _) = after.split_once("\n### ").expect("the section ends");
        section
            .lines()
            .filter_map(|line| {
                let mut cells = line.strip_prefix("| `")?.split(" | ");
                let key = cells.next()?.trim_end_matches('`');
                (cells.next()? == "installation").then(|| key.to_owned())
            })
            .collect()
    }

    /// The installation's keys are the settings file's, read from the type
    /// its reader reads, and the layout's table names each with the
    /// installation as its home, and no other.
    ///
    /// Verifies: S-FILE-2. Technique: partition. Oracle: specification.
    #[test]
    fn the_settings_file_s_keys_are_the_layout_s_rows_for_the_installation() {
        let mut keys = read_keys();
        let mut rows = installation_rows();
        keys.sort();
        rows.sort();
        assert_ne!(keys, Vec::<String>::new());
        assert_eq!(keys, rows);
    }
}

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

use atomos_network_plan::{Found, UsbDevice};
use atomos_yaml::Spanned;
use serde::Deserialize;

use crate::{Adapter, Bond, Mode, Pool, Refused, Settings, Wiring, check::Error};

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
    pub(crate) adapters: BTreeMap<String, Position>,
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
/// convenient to parse and what is convenient to use are different shapes:
/// a bond's mode is a word here and a type there.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// What the machine is called, where the file names it: left out for a
    /// class's device, never written empty.
    #[serde(default, deserialize_with = "written")]
    hostname: Option<Spanned<String>>,
    /// Sockets bundled into one.
    #[serde(default)]
    bonds: Vec<Bonded>,
    /// The wiring, network by network.
    #[serde(default)]
    networks: Vec<Wired>,
    /// Where each adapter a socket names by its address was found.
    #[serde(default)]
    adapters: Vec<Located>,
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

/// One adapter, and where it was found.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Located {
    adapter: Spanned<String>,
    bus: Spanned<String>,
    #[serde(default, deserialize_with = "written")]
    vendor: Option<Spanned<String>>,
    #[serde(default, deserialize_with = "written")]
    product: Option<Spanned<String>>,
    #[serde(default, deserialize_with = "written")]
    serial: Option<Spanned<String>>,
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
    let adapters = file
        .adapters
        .iter()
        .map(adapter)
        .collect::<Result<Vec<_>, _>>()?;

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
        adapters,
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
    for found in &file.adapters {
        places
            .adapters
            .insert(found.adapter.value.clone(), at(&found.adapter));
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

/// The adapter `found` as the file has it: its address, its bus, and on
/// USB the device's vendor, product and serial -- each held to the form
/// udev records it in, and the keys that go with the bus written and no
/// other.
///
/// # Errors
///
/// A value not in its form, refused at its own place in this entry -- not
/// at another entry's that says the same -- and a bus whose keys are not
/// the ones that go with it, at the entry's address.
fn adapter(found: &Located) -> Result<Adapter, Refused> {
    let unusable = |field: &'static str, value: &Spanned<String>, expected: &'static str| Refused {
        position: Some(at(value)),
        error: Error::Unusable {
            field,
            value: value.value.clone(),
            expected,
        },
    };
    let address = found.adapter.value.parse().map_err(|_| {
        unusable(
            "adapters.adapter",
            &found.adapter,
            "a hardware address as six lowercase hex pairs, a4:bb:6d:00:1f:01",
        )
    })?;
    let bus = |why| Refused {
        position: Some(at(&found.adapter)),
        error: Error::AdapterBus {
            adapter: found.adapter.value.clone(),
            bus: found.bus.value.clone(),
            why,
        },
    };
    let bus = match found.bus.value.as_str() {
        "pci" => {
            if found.vendor.is_some() || found.product.is_some() || found.serial.is_some() {
                return Err(bus(
                    "a `vendor`, `product` or `serial` is written beside it",
                ));
            }
            Found::Pci
        }
        "usb" => {
            let (Some(vendor), Some(product)) = (&found.vendor, &found.product) else {
                return Err(bus("its `vendor` or its `product` is not written"));
            };
            let id = |field, written: &Spanned<String>| {
                written.value.parse().map_err(|_| {
                    unusable(
                        field,
                        written,
                        "a USB vendor's or product's number as udev records it, four lowercase \
                         hex digits, 0bda",
                    )
                })
            };
            Found::Usb(UsbDevice {
                vendor: id("adapters.vendor", vendor)?,
                product: id("adapters.product", product)?,
                serial: found
                    .serial
                    .as_ref()
                    .map(|serial| {
                        serial.value.parse().map_err(|_| {
                            unusable(
                                "adapters.serial",
                                serial,
                                "the device's serial number as udev records it \
                                 (ID_SERIAL_SHORT): 1 to 126 of 0-9, A-Z, a-z and #+-.:=@_; \
                                 left out for a device that reports none",
                            )
                        })
                    })
                    .transpose()?,
            })
        }
        _ => {
            return Err(unusable(
                "adapters.bus",
                &found.bus,
                "pci, for an adapter in a PCI slot, or usb, for one on USB",
            ));
        }
    };
    Ok(Adapter {
        adapter: address,
        bus,
    })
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

/// The `adapters` section of a settings file, written into `out`: nothing
/// where there is none.
fn written_adapters(out: &mut String, adapters: &[Adapter]) {
    use std::fmt::Write as _;
    if adapters.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "\n# Where each adapter a socket names by its hardware address was found: an\n\
         # address alone is any adapter's that says it. On USB, the device's vendor,\n\
         # product and serial, as udev records them."
    );
    let _ = writeln!(out, "adapters:");
    for adapter in adapters {
        let _ = writeln!(out, "  - adapter: {}", quoted(&adapter.adapter.to_string()));
        match &adapter.bus {
            Found::Pci => {
                let _ = writeln!(out, "    bus: pci");
            }
            Found::Usb(device) => {
                let _ = writeln!(out, "    bus: usb");
                let _ = writeln!(out, "    vendor: {}", quoted(&device.vendor.to_string()));
                let _ = writeln!(out, "    product: {}", quoted(&device.product.to_string()));
                if let Some(serial) = &device.serial {
                    let _ = writeln!(out, "    serial: {}", quoted(&serial.to_string()));
                }
            }
        }
    }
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
                "# No name here: a device of a class, which its image names at boot by the\n\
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

    written_adapters(&mut out, &settings.adapters);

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

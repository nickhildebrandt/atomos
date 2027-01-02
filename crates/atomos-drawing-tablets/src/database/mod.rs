// SPDX-License-Identifier: Apache-2.0

//! The database: every tablet and every stylus of libwacom's files, each
//! stylus's alias and pairing resolved and each tablet's styli named, and
//! a device looked up in it as libwacom looks one up.
//!
//! [`assemble`] makes a database of the files' texts as libwacom's
//! `database_new_for_paths` makes one: the styli that are no alias first,
//! then the aliases, each taking the facts of the stylus it is an alias of
//! where it gives none of its own, then every stylus's pairing, then the
//! tablets, each stylus a tablet names by its identifier or its group.
//! Where libwacom warns and passes over, it refuses, at the file and the
//! line: a stylus given twice, an alias of no stylus or of an alias, a
//! pairing with no stylus, a tablet's stylus that is none, and a match two
//! tablets give; a group of styli that holds none gives none, as libwacom
//! gives none.
//!
//! The database atomos carries is [`carried`]: made of libwacom's release
//! by the crate's generator, compiled in, and read by nobody at run time.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::identity::{Bus, StylusId, WACOM, uniq_of};
use crate::stylus::{self, Entry, Stylus};
use crate::tablet::{self, Named, Tablet};

/// The tablets and the styli.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Database {
    /// Every tablet, by its file's name.
    pub(crate) tablets: Cow<'static, [Tablet]>,
    /// Every stylus, by its identifier.
    pub(crate) styli: Cow<'static, [Stylus]>,
}

atomos_error::error! {
    /// Why the files make no database: the file and what it says.
    #[error("{file}: {refusal}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// The file's name.
        pub file: String,
        /// What it says.
        pub refusal: Refusal,
    }
}

atomos_error::error! {
    /// What a file says that makes no database.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// A stylus file that does not read.
        #[error(transparent)]
        Stylus(#[from] stylus::Error),
        /// A tablet file that does not read.
        #[error(transparent)]
        Tablet(#[from] tablet::Error),
        /// A line that names what the other files do not hold.
        #[error("line {line}: {unresolved}")]
        Unresolved {
            /// The line, counted from one.
            line: usize,
            /// What it names.
            unresolved: Unresolved,
        },
        /// No file of a kind.
        #[error("there is no {0} file")]
        Empty(&'static str),
    }
}

atomos_error::error! {
    /// What a line names that the files do not hold.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unresolved {
        /// A stylus given a second time.
        #[error("the stylus {0} is given a second time")]
        StylusTwice(StylusId),
        /// An alias of no stylus, or of an alias.
        #[error("the stylus {0} is the alias of no stylus that is no alias")]
        Alias(StylusId),
        /// A pairing with no stylus.
        #[error("the stylus {0} it is paired with is none")]
        Paired(StylusId),
        /// A tablet's stylus that is none.
        #[error("the stylus {0} is none")]
        Stylus(StylusId),
        /// A match another tablet gives too.
        #[error("the match {matched} is given by {first} too")]
        MatchTwice {
            /// The match's string.
            matched: String,
            /// The file that gives it first.
            first: String,
        },
    }
}

/// The database of the stylus files `styli` and the tablet files `tablets`,
/// each a file's name and its text.
///
/// # Errors
///
/// [`Error`] at the first file that does not read, or names what the
/// others do not hold.
pub fn assemble(styli: &[(&str, &str)], tablets: &[(&str, &str)]) -> Result<Database, Error> {
    let styli = resolved_styli(styli)?;
    if tablets.is_empty() {
        return Err(Error {
            file: String::new(),
            refusal: Refusal::Empty("tablet"),
        });
    }
    let mut resolved = Vec::with_capacity(tablets.len());
    let mut matched: BTreeMap<String, String> = BTreeMap::new();
    for (name, text) in tablets {
        let refused = |refusal| Error {
            file: (*name).to_owned(),
            refusal,
        };
        let description = tablet::read(name, text).map_err(|error| refused(error.into()))?;
        let unresolved = |unresolved| {
            refused(Refusal::Unresolved {
                line: description.styli_line,
                unresolved,
            })
        };
        let mut ids = Vec::new();
        for named in &description.styli {
            match named {
                Named::Id(id) => {
                    if !styli.contains_key(id) {
                        return Err(unresolved(Unresolved::Stylus(*id)));
                    }
                    ids.push(*id);
                }
                // A group that holds no stylus gives none, as libwacom
                // gives none, without a word: the release's
                // `elan-42ab.tablet` names `@generic`, a group no stylus
                // is of, and is a tablet libwacom knows all the same.
                Named::Group(group) => ids.extend(
                    styli
                        .values()
                        .filter(|stylus| stylus.group.as_deref() == Some(group))
                        .map(|stylus| stylus.id),
                ),
            }
        }
        // In the order of their identifiers, as libwacom sorts them, and
        // each once, where libwacom keeps a stylus named by its group and
        // by its identifier twice: a set of styli, which libinput asks
        // nothing of.
        ids.sort_unstable();
        ids.dedup();
        let mut tablet = description.tablet;
        for each in tablet.matches.iter() {
            let key = each.to_string();
            if let Some(first) = matched.get(&key) {
                return Err(refused(Refusal::Unresolved {
                    line: description.matches_line,
                    unresolved: Unresolved::MatchTwice {
                        matched: key,
                        first: first.clone(),
                    },
                }));
            }
            matched.insert(key, (*name).to_owned());
        }
        tablet.styli = Cow::Owned(ids);
        resolved.push(tablet);
    }
    resolved.sort_by(|left, right| left.file.cmp(&right.file));
    Ok(Database {
        tablets: Cow::Owned(resolved),
        styli: Cow::Owned(styli.into_values().collect()),
    })
}

/// Every stylus of the stylus files `files`, its alias and its pairing
/// resolved, by its identifier.
fn resolved_styli(files: &[(&str, &str)]) -> Result<BTreeMap<StylusId, Stylus>, Error> {
    if files.is_empty() {
        return Err(Error {
            file: String::new(),
            refusal: Refusal::Empty("stylus"),
        });
    }
    let mut entries: Vec<(&str, Entry)> = Vec::new();
    for (name, text) in files {
        let read = stylus::read(text).map_err(|error| Error {
            file: (*name).to_owned(),
            refusal: error.into(),
        })?;
        entries.extend(read.into_iter().map(|entry| (*name, entry)));
    }
    let refused = |name: &str, line, unresolved| Error {
        file: name.to_owned(),
        refusal: Refusal::Unresolved { line, unresolved },
    };
    let mut styli: BTreeMap<StylusId, (Stylus, Vec<StylusId>, &str, usize)> = BTreeMap::new();
    let originals = entries.iter().filter(|(_, entry)| entry.alias_of.is_none());
    let aliases = entries.iter().filter(|(_, entry)| entry.alias_of.is_some());
    for (name, entry) in originals.chain(aliases) {
        let of = match entry.alias_of {
            Some(of) => Some(
                styli
                    .get(&of)
                    .filter(|_| !is_alias(&entries, of))
                    .map(|(stylus, paired, ..)| (stylus.clone(), paired.clone()))
                    .ok_or_else(|| refused(name, entry.line, Unresolved::Alias(of)))?,
            ),
            None => None,
        };
        let stylus = merged(entry, of.as_ref());
        // An alias that names no pairing takes its stylus's as libwacom
        // passes it on (`stylus_ids_as_hex`): by the tools' identifiers
        // alone, read back as Wacom's.
        let paired = entry
            .paired
            .clone()
            .or_else(|| {
                of.map(|(_, paired)| {
                    paired
                        .iter()
                        .map(|id| StylusId::new(WACOM, id.tool))
                        .collect()
                })
            })
            .unwrap_or_default();
        if styli.contains_key(&entry.id) {
            return Err(refused(name, entry.line, Unresolved::StylusTwice(entry.id)));
        }
        styli.insert(entry.id, (stylus, paired, name, entry.line));
    }
    let known: BTreeSet<StylusId> = styli.keys().copied().collect();
    let erasers: BTreeSet<StylusId> = styli
        .values()
        .filter(|(stylus, ..)| stylus.eraser != stylus::Eraser::None)
        .map(|(stylus, ..)| stylus.id)
        .collect();
    styli
        .into_iter()
        .map(|(id, (mut stylus, paired, name, line))| {
            if let Some(unknown) = paired.iter().find(|paired| !known.contains(paired)) {
                return Err(refused(name, line, Unresolved::Paired(*unknown)));
            }
            stylus.has_eraser = paired.iter().any(|paired| erasers.contains(paired));
            stylus.paired = Cow::Owned(paired);
            Ok((id, stylus))
        })
        .collect()
}

/// Whether the stylus `id` is an alias among `entries`.
fn is_alias(entries: &[(&str, Entry)], id: StylusId) -> bool {
    entries
        .iter()
        .any(|(_, entry)| entry.id == id && entry.alias_of.is_some())
}

/// The stylus `entry` gives, each fact it does not give taken from `of`,
/// the stylus it is an alias of, else libwacom's default.
fn merged(entry: &Entry, of: Option<&(Stylus, Vec<StylusId>)>) -> Stylus {
    let of = of.map(|(stylus, _)| stylus);
    Stylus {
        id: entry.id,
        name: Cow::Owned(
            entry
                .name
                .clone()
                .or_else(|| of.map(|of| of.name.to_string()))
                .unwrap_or_default(),
        ),
        group: entry
            .group
            .clone()
            .map(Cow::Owned)
            .or_else(|| of.and_then(|of| of.group.clone())),
        paired: Cow::Owned(Vec::new()),
        has_eraser: false,
        eraser: entry
            .eraser
            .or_else(|| of.map(|of| of.eraser))
            .unwrap_or(stylus::Eraser::None),
        lens: entry.lens.or_else(|| of.map(|of| of.lens)).unwrap_or(false),
        wheel: entry
            .wheel
            .or_else(|| of.map(|of| of.wheel))
            .unwrap_or(false),
        generic: entry
            .generic
            .or_else(|| of.map(|of| of.generic))
            .unwrap_or(false),
        buttons: entry
            .buttons
            .or_else(|| of.map(|of| of.buttons))
            .unwrap_or(0),
        axes: entry
            .axes
            .or_else(|| of.map(|of| of.axes))
            .unwrap_or_default(),
        kind: entry
            .kind
            .or_else(|| of.map(|of| of.kind))
            .unwrap_or(stylus::Kind::General),
    }
}

/// The tools libwacom keeps of no vendor, its generic styli: a tool of
/// these identifiers is looked up as vendor 0, every other as Wacom's
/// (`libwacom_stylus_get_for_id`).
const GENERIC_TOOLS: [u32; 5] = [0xfffff, 0xffffe, 0xffffd, 0xffffc, 0xffffb];

impl Database {
    /// Every tablet, by its file's name.
    #[must_use]
    pub fn tablets(&self) -> &[Tablet] {
        &self.tablets
    }

    /// Every stylus, by its identifier.
    #[must_use]
    pub fn styli(&self) -> &[Stylus] {
        &self.styli
    }

    /// The tablet a device is, as libwacom finds it for a device's node
    /// (`libwacom_new_from_builder`): on the device's bus -- every bus but
    /// the serial line, in libwacom's order, where it is not known -- the
    /// match of its identifiers with its name and its unique identifier
    /// ([`uniq_of`] makes it of the kernel's), then with its unique
    /// identifier alone, then with its name alone, then with neither.
    #[must_use]
    pub fn tablet(
        &self,
        bus: Option<Bus>,
        vendor: u16,
        product: u16,
        name: Option<&str>,
        uniq: Option<&str>,
    ) -> Option<&Tablet> {
        let uniq = uniq.and_then(uniq_of);
        let buses: &[Bus] = match &bus {
            Some(bus) => std::slice::from_ref(bus),
            None => &Bus::UNNAMED_ORDER,
        };
        buses.iter().find_map(|bus| {
            [(name, uniq), (None, uniq), (name, None), (None, None)]
                .into_iter()
                .find_map(|(name, uniq)| {
                    self.tablets.iter().find(|tablet| {
                        tablet
                            .matches
                            .iter()
                            .any(|each| each.is(*bus, vendor, product, name, uniq))
                    })
                })
        })
    }

    /// The tablet libinput takes a device for (`tablet_init`'s lookup):
    /// libwacom's for the device's node (`libwacom_new_from_path`) -- on
    /// its bus where the kernel's bus type (`input_id.bustype`) is USB,
    /// Bluetooth or I2C, on every bus where it is 0; on any other, on the
    /// serial bus by the identifiers 0 and 0 where the device sits on a
    /// serial port (`serial_port`: its first parent of a subsystem other
    /// than `input` and `hid` is of `tty` or of `serio`, `get_bus`), and
    /// none where it does not -- else the tablet of its identifiers on any
    /// bus (`libwacom_new_from_usbid`). libinput asks for its tablets and
    /// pads alone, never for a touchpad, which libwacom finds none for on
    /// a serial port.
    #[must_use]
    pub fn of_device(
        &self,
        bus_type: u16,
        serial_port: bool,
        vendor: u16,
        product: u16,
        name: Option<&str>,
        uniq: Option<&str>,
    ) -> Option<&Tablet> {
        let by_node = match (bus_type, Bus::of_kernel(bus_type)) {
            (_, Some(bus)) => self.tablet(Some(bus), vendor, product, name, uniq),
            (0, None) => self.tablet(None, vendor, product, name, uniq),
            _ if serial_port => self.tablet(Some(Bus::Serial), 0, 0, name, uniq),
            _ => None,
        };
        by_node.or_else(|| self.by_identifiers(vendor, product))
    }

    /// The tablet of a vendor's and a product's identifiers on any bus,
    /// as libwacom finds it (`libwacom_new_from_usbid`), which libinput
    /// asks where the device's node finds none.
    #[must_use]
    pub fn by_identifiers(&self, vendor: u16, product: u16) -> Option<&Tablet> {
        self.tablet(None, vendor, product, None, None)
    }

    /// The tablet a touchpad of `vendor` and `product` belongs to, as
    /// libinput asks for a touchpad's rotation (`tp_init_left_handed`): the
    /// tablet of its identifiers, else the first tablet paired with them in
    /// libwacom's list (`libwacom_list_devices_from_database`, by its first
    /// match's vendor and product, then its name).
    #[must_use]
    pub fn of_touchpad(&self, vendor: u16, product: u16) -> Option<&Tablet> {
        self.by_identifiers(vendor, product).or_else(|| {
            self.tablets
                .iter()
                .filter(|tablet| {
                    tablet
                        .paired
                        .as_ref()
                        .is_some_and(|paired| paired.vendor == vendor && paired.product == product)
                })
                .min_by_key(|tablet| {
                    let first = tablet.matches.first();
                    (
                        first.map(|each| (each.vendor, each.product)),
                        tablet.name.as_bytes(),
                    )
                })
        })
    }

    /// The stylus of the tool `tool` the kernel reports, as libinput looks
    /// it up (`libwacom_stylus_get_for_id`): of vendor 0 for libwacom's
    /// generic tools, of Wacom for every other.
    #[must_use]
    pub fn stylus(&self, tool: u32) -> Option<&Stylus> {
        let vendor = if GENERIC_TOOLS.contains(&tool) {
            0
        } else {
            WACOM
        };
        self.stylus_of(StylusId::new(vendor, tool))
    }

    /// The stylus `id`.
    #[must_use]
    pub fn stylus_of(&self, id: StylusId) -> Option<&Stylus> {
        self.styli
            .binary_search_by(|stylus| stylus.id.cmp(&id))
            .ok()
            .and_then(|index| self.styli.get(index))
    }
}

/// The database atomos carries: libwacom's release, as the crate's
/// generator made it of the release's archive (`data/libwacom.tar.xz`).
#[must_use]
pub fn carried() -> &'static Database {
    &crate::carried::DATABASE
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: Apache-2.0

//! The image's settings file of a program, `/usr/share/atomos/settings/<identifier>`
//! (decision 0410): what the project decided of the program's
//! settings, compiled by the build's one compiler from the configuration
//! (04-prefsimage) and read only, under verity. One CBOR map in RFC 8949's
//! deterministic form:
//!
//! - `holder`: who holds the project's locks, never empty ([`Holder`]);
//! - `settings`: each setting the project decided, by name, a map of
//!   - `preset` or `locked`, for a person's or a machine's setting,
//!   - `value`, for a project's setting,
//!   - `offer`, the values the project offers, where the setting is bounded
//!     by a list of the project's.
//!
//! A setting fixed by atomos has no entry; a private one no preset and no
//! lock (D-20261222-2231); a machine's whose offer has several entries
//! exactly one of a preset and a lock, and one whose offer has one entry
//! neither (localsettings §4.3). The writer and the reader hold every entry
//! to these rules alike ([`Image::set`]), so that what the build writes the
//! program reads, and a file that breaks one is refused whole: the build
//! wrote it, and a file that departs from it is no image's.

use std::collections::BTreeMap;
use std::fmt;

use atomos_cbor::{Admission, Form, Map};

use crate::definition::{Bound, DecidedBy, Definition};
use crate::encoding;
use crate::value::{Refusal, Value};

/// The directory the image's settings files are in, one a program, named
/// by the program's identifier: named once, here.
pub const DIRECTORY: &str = "/usr/share/atomos/settings";

/// The most bytes an image's settings file may take.
pub const FILE_BOUND: usize = 1024 * 1024;

/// What the reader admits: the bound, no tag, floats, the deterministic
/// form its one writer writes.
const ADMISSION: Admission<'static> = Admission {
    depth: 8,
    length: FILE_BOUND,
    tags: &[],
    floats: true,
    form: Some(Form::Deterministic),
};

/// Who holds the project's locks: the project's organisation where it
/// names one, else the image's administrators -- never empty (archreview-r89
/// R89-14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder(String);

impl Holder {
    /// The holder of a project's locks: `organisation`, where the project
    /// names one, else `administrators`, the image's, as it lists them.
    /// None where neither names anybody.
    #[must_use]
    pub fn of(organisation: Option<&str>, administrators: &[&str]) -> Option<Self> {
        match organisation.map(str::trim) {
            Some(organisation) if !organisation.is_empty() => Some(Self(organisation.to_owned())),
            _ => {
                let named: Vec<&str> = administrators
                    .iter()
                    .map(|name| name.trim())
                    .filter(|name| !name.is_empty())
                    .collect();
                match named.as_slice() {
                    [] => None,
                    [one] => Some(Self(format!("the administrator {one}"))),
                    [first @ .., last] => Some(Self(format!(
                        "the administrators {} and {last}",
                        first.join(", ")
                    ))),
                }
            }
        }
    }

    /// The holder as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Holder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What the project decided of one setting.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// Its value and how it holds, where the project gives one.
    pub layer: Option<Layer>,
    /// What the project offers, where the setting is bounded by a list of
    /// the project's.
    pub offer: Option<Vec<Value>>,
}

/// How the project's value of a setting holds.
#[derive(Debug, Clone, PartialEq)]
pub enum Layer {
    /// Where the person or the machine starts, and may change.
    Preset(Value),
    /// What the setting is, whatever the person or the machine chose.
    Locked(Value),
    /// A project's setting's value.
    Project(Value),
}

atomos_error::error! {
    /// Why an entry is no entry of its setting.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Fault {
        /// The program has no setting of that name.
        #[error("the program has no setting of that name")]
        Unknown,
        /// The setting is fixed by atomos: the project decides none of it.
        #[error("the setting is fixed by atomos")]
        Fixed,
        /// The layer is another level's: a preset or a lock of a project's
        /// setting, a value of a person's or a machine's.
        #[error("the setting is not decided so at its level")]
        Level,
        /// A preset or a lock of a private setting (D-20261222-2231).
        #[error("the setting is private: the project neither presets nor locks it")]
        Private,
        /// An offer where the setting is bounded by none, or none where it is.
        #[error("an offer the setting is not bounded by, or none where it is")]
        Offer,
        /// A machine's setting whose offer holds several values without a
        /// preset or a lock, or one value with either.
        #[error(
            "a machine's setting is given exactly one of a preset and a lock where it offers several values, and neither where it offers one"
        )]
        Choices,
        /// A value outside the offer, or an offer of a person's setting that
        /// leaves its initial value out with neither a preset nor a lock.
        #[error("a value outside the offer, or an offer without the initial value and no preset")]
        OutsideOffer,
        /// A value of another kind.
        #[error(transparent)]
        Value(Refusal),
        /// The file is no map of the form the module's text says.
        #[error("the file is not of the image's settings file's form")]
        Form,
        /// The holder is empty, or a lock has none.
        #[error("the locks' holder is empty, or a lock has none")]
        Holder,
    }
}

atomos_error::error! {
    /// An entry refused, by its setting's name, or the file's form.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// The file is no CBOR in the deterministic form within the bound.
        #[error("the image's settings file is no CBOR in the deterministic form")]
        Cbor(#[from] atomos_cbor::Error),
        /// The file's form, or its holder.
        #[error(transparent)]
        File(Fault),
        /// A setting's entry.
        #[error("the setting {name}: {fault}")]
        Setting {
            /// The setting's name, escaped.
            name: String,
            /// What is wrong with its entry.
            fault: Fault,
        },
    }
}

/// What the project decided of one program's settings.
#[derive(Debug, Clone, PartialEq)]
pub struct Image {
    /// Who holds the locks: none where the image carries no settings file
    /// of the program, which then holds no lock.
    holder: Option<Holder>,
    /// The program's definitions.
    definitions: &'static [Definition],
    /// The entries, by their setting's name.
    entries: BTreeMap<&'static str, (&'static Definition, Entry)>,
}

impl Image {
    /// No entry yet, the locks held by `holder`.
    #[must_use]
    pub const fn new(holder: Holder, definitions: &'static [Definition]) -> Self {
        Self {
            holder: Some(holder),
            definitions,
            entries: BTreeMap::new(),
        }
    }

    /// No entry and no lock: what a program reads where the image carries
    /// no settings file of it.
    #[must_use]
    pub const fn none(definitions: &'static [Definition]) -> Self {
        Self {
            holder: None,
            definitions,
            entries: BTreeMap::new(),
        }
    }

    /// Who holds the locks, where the image has a settings file.
    #[must_use]
    pub const fn holder(&self) -> Option<&Holder> {
        self.holder.as_ref()
    }

    /// `entry` set for the setting `name`.
    ///
    /// # Errors
    ///
    /// The [`Fault`] where the entry breaks a rule of the module's text:
    /// nothing is set.
    pub fn set(&mut self, name: &str, entry: Entry) -> Result<(), Fault> {
        let definition = self
            .definitions
            .iter()
            .find(|definition| definition.name == name)
            .ok_or(Fault::Unknown)?;
        held(definition, &entry)?;
        if self.holder.is_none() && matches!(entry.layer, Some(Layer::Locked(_))) {
            return Err(Fault::Holder);
        }
        self.entries.insert(definition.name, (definition, entry));
        Ok(())
    }

    /// The project's entry of `name`, if it decided one.
    #[must_use]
    pub fn entry(&self, name: &str) -> Option<&Entry> {
        self.entries.get(name).map(|(_, entry)| entry)
    }
}

/// Whether `entry` keeps the rules of its setting's level.
fn held(definition: &Definition, entry: &Entry) -> Result<(), Fault> {
    let bounded = match definition.decided_by {
        DecidedBy::Product(_) => return Err(Fault::Fixed),
        DecidedBy::Project(_) => {
            return match (&entry.layer, &entry.offer) {
                (Some(Layer::Project(value)), None) => valued(definition, value),
                (_, Some(_)) => Err(Fault::Offer),
                _ => Err(Fault::Level),
            };
        }
        DecidedBy::Person(person) => {
            if person.private && entry.layer.is_some() {
                return Err(Fault::Private);
            }
            if person.offer.is_some() && entry.offer.is_none() {
                return Err(Fault::Offer);
            }
            person.offer.is_some()
        }
        DecidedBy::Machine(machine) => {
            let several = match (&machine.bound, &entry.offer) {
                (Bound::Offer(_), None) => return Err(Fault::Offer),
                (_, Some(offer)) => offer.len() > 1,
                (Bound::Tzdata, None) => true,
            };
            if several != entry.layer.is_some() {
                return Err(Fault::Choices);
            }
            true
        }
    };
    if let Some(offer) = &entry.offer {
        if !bounded || offer.is_empty() {
            return Err(Fault::Offer);
        }
        for (at, value) in offer.iter().enumerate() {
            valued(definition, value)?;
            if offer[..at].contains(value) {
                return Err(Fault::Offer);
            }
        }
    }
    match &entry.layer {
        Some(Layer::Preset(value) | Layer::Locked(value)) => {
            valued(definition, value)?;
            if entry
                .offer
                .as_ref()
                .is_some_and(|offer| !offer.contains(value))
            {
                return Err(Fault::OutsideOffer);
            }
            Ok(())
        }
        Some(Layer::Project(_)) => Err(Fault::Level),
        None => match (definition.decided_by, &entry.offer) {
            // Where the offer leaves the initial value out, a preset or a
            // lock gives the value in force (decisions-r10 (1)).
            (DecidedBy::Person(person), Some(offer))
                if Value::of(&person.initial).is_none_or(|initial| !offer.contains(&initial)) =>
            {
                Err(Fault::OutsideOffer)
            }
            _ => Ok(()),
        },
    }
}

/// Whether `value` is a value of the setting's kind.
fn valued(definition: &Definition, value: &Value) -> Result<(), Fault> {
    crate::value::refusal(&definition.kind, value)
        .map_or(Ok(()), |refusal| Err(Fault::Value(refusal)))
}

/// The keys of the file and of an entry.
const HOLDER: &str = "holder";
/// The key of the settings' map.
const SETTINGS: &str = "settings";
/// The key of a preset.
const PRESET: &str = "preset";
/// The key of a lock.
const LOCKED: &str = "locked";
/// The key of a project's value.
const VALUE: &str = "value";
/// The key of an offer.
const OFFER: &str = "offer";

/// The file `bytes` held, read against `definitions`.
///
/// # Errors
///
/// [`Refused`]: the file is no CBOR map of the module's form in the
/// deterministic form, its holder is empty, or an entry breaks a rule.
pub fn read(bytes: &[u8], definitions: &'static [Definition]) -> Result<Image, Refused> {
    let decoded = atomos_cbor::read(bytes, &ADMISSION)?;
    let file = decoded.value.as_map().ok_or(Refused::File(Fault::Form))?;
    let (holder, settings) = match file.iter().as_slice() {
        [(holder_key, holder), (settings_key, settings)]
            if *holder_key == text(HOLDER) && *settings_key == text(SETTINGS) =>
        {
            (holder.as_text(), settings.as_map())
        }
        _ => return Err(Refused::File(Fault::Form)),
    };
    let (Some(holder), Some(settings)) = (holder, settings) else {
        return Err(Refused::File(Fault::Form));
    };
    if holder.trim().is_empty() {
        return Err(Refused::File(Fault::Holder));
    }
    let mut image = Image::new(Holder(holder.to_owned()), definitions);
    for (key, entry) in settings {
        let name = key.as_text().ok_or(Refused::File(Fault::Form))?;
        let refused = |fault| Refused::Setting {
            name: name.escape_debug().to_string(),
            fault,
        };
        let definition = definitions
            .iter()
            .find(|definition| definition.name == name)
            .ok_or_else(|| refused(Fault::Unknown))?;
        let entry = entry_read(definition, entry).map_err(refused)?;
        image.set(name, entry).map_err(refused)?;
    }
    Ok(image)
}

/// The entry CBOR's `entry` holds of `definition`.
fn entry_read(definition: &Definition, entry: &atomos_cbor::Value) -> Result<Entry, Fault> {
    let map = entry.as_map().ok_or(Fault::Form)?;
    let mut read = Entry {
        layer: None,
        offer: None,
    };
    for (key, value) in map {
        let value_read = || encoding::read(&definition.kind, value).map_err(Fault::Value);
        match key.as_text() {
            Some(PRESET) if read.layer.is_none() => read.layer = Some(Layer::Preset(value_read()?)),
            Some(LOCKED) if read.layer.is_none() => read.layer = Some(Layer::Locked(value_read()?)),
            Some(VALUE) if read.layer.is_none() => read.layer = Some(Layer::Project(value_read()?)),
            Some(OFFER) => {
                let values = value.as_array().ok_or(Fault::Form)?;
                read.offer = Some(
                    values
                        .iter()
                        .map(|value| encoding::read(&definition.kind, value).map_err(Fault::Value))
                        .collect::<Result<_, _>>()?,
                );
            }
            _ => return Err(Fault::Form),
        }
    }
    Ok(read)
}

/// The file of `image`, in the deterministic form: what the build's
/// compiler writes.
///
/// # Errors
///
/// What the codec answered: no value of a setting holds a tag, so it never
/// does.
pub fn write(image: &Image) -> Result<Vec<u8>, atomos_cbor::Error> {
    let mut settings = Map::new();
    for (name, (definition, entry)) in &image.entries {
        let mut written = Map::new();
        match &entry.layer {
            Some(Layer::Preset(value)) => {
                written.insert(text(PRESET), encoding::written(value, &definition.kind))
            }
            Some(Layer::Locked(value)) => {
                written.insert(text(LOCKED), encoding::written(value, &definition.kind))
            }
            Some(Layer::Project(value)) => {
                written.insert(text(VALUE), encoding::written(value, &definition.kind))
            }
            None => None,
        };
        if let Some(offer) = &entry.offer {
            written.insert(
                text(OFFER),
                atomos_cbor::Value::Array(
                    offer
                        .iter()
                        .map(|value| encoding::written(value, &definition.kind))
                        .collect(),
                ),
            );
        }
        settings.insert(text(name), atomos_cbor::Value::Map(written));
    }
    let mut file = Map::new();
    file.insert(
        text(HOLDER),
        text(image.holder.as_ref().map_or("", Holder::as_str)),
    );
    file.insert(text(SETTINGS), atomos_cbor::Value::Map(settings));
    atomos_cbor::write(&atomos_cbor::Value::Map(file), Form::Deterministic)
}

/// A text, as CBOR holds it.
fn text(text: &str) -> atomos_cbor::Value {
    atomos_cbor::Value::Text(text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{Entry, Fault, Holder, Image, Layer, Refused, read, write};
    use crate::Value;
    use crate::tests::DEFINITIONS;

    /// The fixture's holder.
    fn holder() -> Holder {
        Holder::of(Some("Example Office"), &[]).unwrap_or_else(|| panic!("an organisation holds"))
    }

    /// An entry of `layer` and `offer`.
    fn entry(layer: Option<Layer>, offer: Option<&[&str]>) -> Entry {
        Entry {
            layer,
            offer: offer.map(|offer| offer.iter().map(|&text| text_value(text)).collect()),
        }
    }

    /// A text.
    fn text_value(text: &str) -> Value {
        Value::Text(text.to_owned())
    }

    /// The holder is the project's organisation, else the image's
    /// administrators, and never empty (archreview-r89 R89-14).
    ///
    /// Verifies: REQ-PREFERENCES-6. Technique: partition, with its breaker. Oracle: specification.
    #[test]
    fn the_holder_is_the_organisation_else_the_administrators_never_nobody() {
        assert_eq!(holder().as_str(), "Example Office");
        assert_eq!(
            Holder::of(None, &["ada", "grace"]).map(|holder| holder.to_string()),
            Some("the administrators ada and grace".to_owned())
        );
        assert_eq!(
            Holder::of(Some(" "), &["ada", "grace", "linus"]).map(|holder| holder.to_string()),
            Some("the administrators ada, grace and linus".to_owned())
        );
        assert_eq!(
            Holder::of(None, &["ada"]).map(|holder| holder.to_string()),
            Some("the administrator ada".to_owned())
        );
        assert_eq!(Holder::of(None, &[" "]), None);
        assert_eq!(Holder::of(Some(""), &[]), None);
    }

    /// Each rule of an entry, broken, is refused with its fault, and the
    /// image keeps what it held.
    ///
    /// Verifies: REQ-PREFERENCES-6. Technique: partition, a breaker for each rule. Oracle: specification.
    #[test]
    fn each_rule_of_an_entry_broken_is_refused() {
        let preset = |value| Some(Layer::Preset(value));
        let cases: [(&str, Entry, Fault); 16] = [
            ("nothing", entry(None, None), Fault::Unknown),
            (
                "strict_ciphers",
                entry(preset(Value::Boolean(false)), None),
                Fault::Fixed,
            ),
            (
                "channel",
                entry(preset(Value::Choice("testing".into())), None),
                Fault::Level,
            ),
            ("channel", entry(None, None), Fault::Level),
            (
                "channel",
                entry(
                    Some(Layer::Project(Value::Choice("testing".into()))),
                    Some(&["a"]),
                ),
                Fault::Offer,
            ),
            (
                "camera",
                entry(Some(Layer::Locked(Value::Boolean(false))), None),
                Fault::Private,
            ),
            (
                "dark",
                entry(Some(Layer::Project(Value::Boolean(true))), None),
                Fault::Level,
            ),
            ("dark", entry(None, Some(&[])), Fault::Offer),
            (
                "layout",
                entry(preset(text_value("fr")), Some(&["de", "ch"])),
                Fault::OutsideOffer,
            ),
            ("layout", entry(None, Some(&["de", "de"])), Fault::Offer),
            (
                "layout",
                entry(preset(text_value("de")), None),
                Fault::Offer,
            ),
            (
                "layout",
                entry(None, Some(&["de", "ch"])),
                Fault::OutsideOffer,
            ),
            (
                "keyboard",
                entry(preset(text_value("de")), None),
                Fault::Offer,
            ),
            ("keyboard", entry(None, Some(&["de", "ch"])), Fault::Choices),
            (
                "keyboard",
                entry(preset(text_value("de")), Some(&["de"])),
                Fault::Choices,
            ),
            (
                "keyboard",
                entry(preset(Value::Boolean(true)), Some(&["de", "ch"])),
                Fault::Value(crate::Refusal::Type),
            ),
        ];
        for (name, entry, fault) in cases {
            let mut image = Image::new(holder(), &DEFINITIONS);
            assert_eq!(image.set(name, entry), Err(fault), "{name}");
            assert_eq!(image.entry(name), None);
        }
    }

    /// An image of every level's entries is written and read back as
    /// itself; the file is its golden.
    ///
    /// Verifies: REQ-PREFERENCES-6. Technique: round trip, golden. Oracle: inverse; the approved golden copy, `tests/golden/image-file/every-level.hex`, the file written as hexadecimal.
    #[test]
    fn an_image_of_every_level_reads_back_as_itself() {
        let mut image = Image::new(holder(), &DEFINITIONS);
        let entries = [
            (
                "dark",
                entry(Some(Layer::Locked(Value::Boolean(true))), None),
            ),
            (
                "accent",
                entry(Some(Layer::Preset(Value::Choice("teal".into()))), None),
            ),
            (
                "layout",
                entry(Some(Layer::Preset(text_value("de"))), Some(&["de", "ch"])),
            ),
            (
                "channel",
                entry(Some(Layer::Project(Value::Choice("testing".into()))), None),
            ),
            ("keyboard", entry(None, Some(&["de"]))),
            (
                "time_zone",
                entry(Some(Layer::Preset(text_value("Europe/Berlin"))), None),
            ),
        ];
        for (name, entry) in entries {
            image
                .set(name, entry)
                .unwrap_or_else(|fault| panic!("{name}: {}", atomos_error::said(&fault)));
        }
        let bytes = write(&image).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        atomos_testkit::golden::held(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/golden/image-file/every-level.hex"
            ),
            atomos_hexadecimal::encode(&bytes) + "\n",
        );
        assert_eq!(read(&bytes, &DEFINITIONS), Ok(image));
    }

    /// A file of another form, an empty holder or an entry that breaks a
    /// rule is refused whole, named by its setting.
    ///
    /// Verifies: REQ-PREFERENCES-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_of_another_form_is_refused_whole() {
        let form = Refused::File(Fault::Form);
        let cases: [(&[u8], Refused); 9] = [
            (b"\x80", form.clone()),
            (
                b"\xa2\x66holder\x61x\x68settings\xa1\x66layout\xa1\x65offer\x81\xf5",
                Refused::Setting {
                    name: "layout".into(),
                    fault: Fault::Value(crate::Refusal::Type),
                },
            ),
            (b"\xa1\x66holder\x61x", form.clone()),
            (b"\xa2\x66holder\x01\x68settings\xa0", form.clone()),
            (
                b"\xa2\x66holder\x61 \x68settings\xa0",
                Refused::File(Fault::Holder),
            ),
            (b"\xa2\x66holder\x61x\x68settings\xa1\x01\xa0", form.clone()),
            (
                b"\xa2\x66holder\x61x\x68settings\xa1\x64dark\x80",
                Refused::Setting {
                    name: "dark".into(),
                    fault: Fault::Form,
                },
            ),
            (
                b"\xa2\x66holder\x61x\x68settings\xa1\x64dark\xa1\x61x\xf5",
                Refused::Setting {
                    name: "dark".into(),
                    fault: Fault::Form,
                },
            ),
            (
                b"\xa2\x66holder\x61x\x68settings\xa1\x63n\x0a\x01\xa0",
                Refused::Setting {
                    name: "n\\n\\u{1}".into(),
                    fault: Fault::Unknown,
                },
            ),
        ];
        for (bytes, refused) in cases {
            assert_eq!(read(bytes, &DEFINITIONS), Err(refused), "{bytes:x?}");
        }
        let preset_and_lock =
            b"\xa2\x66holder\x61x\x68settings\xa1\x64dark\xa2\x66locked\xf5\x66preset\xf4";
        assert_eq!(
            read(preset_and_lock, &DEFINITIONS),
            Err(Refused::Setting {
                name: "dark".into(),
                fault: Fault::Form
            })
        );
        let offer_not_a_list = b"\xa2\x66holder\x61x\x68settings\xa1\x66layout\xa1\x65offer\x01";
        assert!(read(offer_not_a_list, &DEFINITIONS).is_err());
        let wrong_value = b"\xa2\x66holder\x61x\x68settings\xa1\x64dark\xa1\x66preset\x01";
        assert_eq!(
            read(wrong_value, &DEFINITIONS),
            Err(Refused::Setting {
                name: "dark".into(),
                fault: Fault::Value(crate::Refusal::Type)
            })
        );
        assert!(matches!(read(b"\xa1", &DEFINITIONS), Err(Refused::Cbor(_))));
    }

    /// An image with no holder takes no lock.
    ///
    /// Verifies: REQ-PREFERENCES-6. Technique: partition. Oracle: R89-14.
    #[test]
    fn an_image_without_a_holder_takes_no_lock() {
        let mut image = Image::none(&DEFINITIONS);
        let locked = Entry {
            layer: Some(Layer::Locked(Value::Boolean(true))),
            offer: None,
        };
        assert_eq!(image.set("dark", locked), Err(Fault::Holder));
        assert_eq!(image.holder(), None);
    }
}

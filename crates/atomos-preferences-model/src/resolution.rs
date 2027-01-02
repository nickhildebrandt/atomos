// SPDX-License-Identifier: Apache-2.0

//! The one resolution of a setting's value, and where the value comes from
//! (decision 0410 point 3; localsettings §4.3; decisions-r10 R10-7 (1)):
//!
//! - a person's setting: locked, the project's value; else the person's
//!   value, where it lies within the project's offer; else the preset;
//!   else its initial value;
//! - a machine's setting: locked, the project's value; else, where the
//!   offer has one entry, that entry; else the machine's selection, where
//!   it lies within the bound; else the preset;
//! - a project's setting: the project's value, else its initial value;
//! - a setting fixed by atomos: its standard.
//!
//! A person's value or a machine's selection under a lock, or outside the
//! offer, is kept by its owner, unread -- dormant --, and the resolution
//! gives it with the reason ([`Dormant`], [`Unread`]), so that every reader
//! says it from the one resolution and none reads the person's file a
//! second time: nothing is rewritten (CONTRIBUTING §11e), and it is in
//! force again once the lock goes or the offer holds it (decision 0410
//! point 3, "kept unread and said").

use std::fmt;

use crate::definition::{Bound, DecidedBy, Definition};
use crate::image_file::{Holder, Image, Layer};
use crate::value::{Value, refusal};

/// Where a setting's value comes from: the one closed list, each said by
/// one word or phrase (manual/terminology.yaml).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The standard atomos fixes.
    Standard,
    /// The setting's initial value, where nothing else gives one.
    InitialValue,
    /// The project's preset.
    Preset,
    /// The one value the project offers.
    OnlyOffered,
    /// The machine's selection.
    Selection,
    /// The person's own value.
    Person,
    /// The project's value of a project's setting.
    Project,
    /// The project's lock, held by its holder.
    Locked(Holder),
}

impl fmt::Display for Source {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard => formatter.write_str("the standard"),
            Self::InitialValue => formatter.write_str("the initial value"),
            Self::Preset => formatter.write_str("the preset"),
            Self::OnlyOffered => formatter.write_str("the only value offered"),
            Self::Selection => formatter.write_str("the selection"),
            Self::Person => formatter.write_str("the person's"),
            Self::Project => formatter.write_str("the project's"),
            Self::Locked(holder) => write!(formatter, "Set by {holder}"),
        }
    }
}

/// Why a person's value or a machine's selection is kept and not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// The project locks the setting.
    UnderLock,
    /// The value lies outside what the project offers.
    OutsideOffer,
}

/// A person's value or a machine's selection that is kept and not in
/// force: dormant, with the reason.
///
/// ```
/// use atomos_preferences_model::{Dormant, Unread, Value};
///
/// // Anna chose the 12-hour clock; her organisation locks 24 hours.
/// let kept = Dormant { value: Value::Text("12h".into()), why: Unread::UnderLock };
/// assert_eq!(kept.why, Unread::UnderLock);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct Dormant {
    /// The value kept, in force again once its reason goes.
    pub value: Value,
    /// Why it is not in force.
    pub why: Unread,
}

/// A setting's value, where it comes from, and what of the person's or
/// the machine's own is kept unread.
#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    /// The value in force.
    pub value: Value,
    /// Where it comes from.
    pub source: Source,
    /// The person's value or the machine's selection kept and not read,
    /// with why, where there is one that is not read.
    pub dormant: Option<Dormant>,
}

/// Why a setting has no value: a machine's setting the image gives
/// neither a lock, a preset nor an offer of one entry, and the machine no
/// selection within its bound -- an image whose settings file was not
/// read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the machine's setting has no value: the image's settings file gives none")]
pub struct Unresolved;

/// The value of `definition`: what the project decided of it in `image`,
/// and `own` -- the person's value of a person's setting, the machine's
/// selection of a machine's, ignored for the others -- resolved as the
/// module's text says.
///
/// # Errors
///
/// [`Unresolved`] for a machine's setting that has no value.
pub fn resolve(
    definition: &Definition,
    image: &Image,
    own: Option<&Value>,
) -> Result<Resolved, Unresolved> {
    let entry = image.entry(definition.name);
    let holder = image.holder();
    let layer = entry.and_then(|entry| entry.layer.as_ref());
    let offer = entry.and_then(|entry| entry.offer.as_deref());
    let resolved = |value: &Value, source| Resolved {
        value: value.clone(),
        source,
        dormant: None,
    };
    let initial =
        |constant| Value::of(constant).map(|value| resolved(&value, Source::InitialValue));
    match definition.decided_by {
        DecidedBy::Product(product) => Value::of(&product.standard)
            .map(|value| resolved(&value, Source::Standard))
            .ok_or(Unresolved),
        DecidedBy::Project(project) => match layer {
            Some(Layer::Project(value)) => Ok(resolved(value, Source::Project)),
            _ => project.initial.as_ref().and_then(initial).ok_or(Unresolved),
        },
        DecidedBy::Person(person) => {
            // As a machine's: an offer the image does not give offers
            // nothing (decisions-r10 (1)).
            let offer = match (person.offer, offer) {
                (Some(_), None) => Some(&[][..]),
                (_, offer) => offer,
            };
            let mut chosen = layered(layer, holder, (own, Source::Person), offer)
                .or_else(|| initial(&person.initial));
            if let Some(chosen) = &mut chosen
                && chosen.source == Source::InitialValue
            {
                chosen.dormant = dormant(own, Unread::OutsideOffer);
            }
            chosen.ok_or(Unresolved)
        }
        DecidedBy::Machine(machine) => {
            // A bound of an offer the image does not give offers nothing; a
            // selection its kind refuses, or that is no zone's name, is
            // outside every bound.
            let offer = match (machine.bound, offer) {
                (Bound::Offer(_), None) => Some(&[][..]),
                (_, offer) => offer,
            };
            let within = own.filter(|own| {
                (machine.bound != Bound::Tzdata || zone_named(own))
                    && refusal(&definition.kind, own).is_none()
            });
            let mut chosen = match (layer, offer) {
                (Some(Layer::Locked(_)), _) | (_, None | Some([_, _, ..])) => {
                    layered(layer, holder, (within, Source::Selection), offer).ok_or(Unresolved)
                }
                (_, Some([only])) => Ok(Resolved {
                    value: only.clone(),
                    source: Source::OnlyOffered,
                    dormant: dormant(own.filter(|own| *own != only), Unread::OutsideOffer),
                }),
                (_, Some([])) => Err(Unresolved),
            };
            if let Ok(chosen) = &mut chosen
                && chosen.dormant.is_none()
                && within.is_none()
            {
                chosen.dormant = dormant(
                    own,
                    if matches!(chosen.source, Source::Locked(_)) {
                        Unread::UnderLock
                    } else {
                        Unread::OutsideOffer
                    },
                );
            }
            chosen
        }
    }
}

/// `own` kept dormant for `why`, where there is one.
fn dormant(own: Option<&Value>, why: Unread) -> Option<Dormant> {
    own.map(|own| Dormant {
        value: own.clone(),
        why,
    })
}

/// Whether `value` is written as the name of a zone of the time zone
/// database: one or more parts separated by `/`, each of ASCII letters,
/// digits and `_`, `-`, `+` and `.`, none empty, `.` or `..`, and none
/// starting with `-`. Whether the machine's tzdata holds the zone is the
/// selection's writer's to know, which reads the installed database.
fn zone_named(value: &Value) -> bool {
    let Value::Text(name) = value else {
        return false;
    };
    name.len() <= 255
        && name.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && !part.starts_with('-')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-+.".contains(&byte))
        })
}

/// A lock, then the own value within the offer -- the person's or the
/// machine's selection, said as `source` --, then the preset: the order a
/// person's and a machine's setting share. None where none gives a value.
fn layered(
    layer: Option<&Layer>,
    holder: Option<&Holder>,
    (own, source): (Option<&Value>, Source),
    offer: Option<&[Value]>,
) -> Option<Resolved> {
    if let (Some(Layer::Locked(value)), Some(holder)) = (layer, holder) {
        return Some(Resolved {
            value: value.clone(),
            source: Source::Locked(holder.clone()),
            dormant: dormant(own, Unread::UnderLock),
        });
    }
    if let Some(own) = own
        && offer.is_none_or(|offer| offer.contains(own))
    {
        return Some(Resolved {
            value: own.clone(),
            source,
            dormant: None,
        });
    }
    match layer {
        Some(Layer::Preset(value)) => Some(Resolved {
            value: value.clone(),
            source: Source::Preset,
            dormant: dormant(own, Unread::OutsideOffer),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Strategy, any, proptest};
    use proptest::{option, sample::select};

    use super::{Dormant, Resolved, Source, Unread, Unresolved, resolve};
    use crate::Value;
    use crate::image_file::{Entry, Fault, Holder, Image, Layer};
    use crate::tests::{DEFINITIONS, definition};

    /// The fixture's holder.
    fn holder() -> Holder {
        Holder::of(None, &["ada"]).unwrap_or_else(|| panic!("an administrator holds"))
    }

    /// The image of the one entry `entry` of `name`, held by [`holder`].
    fn image_of(name: &str, entry: Entry) -> Image {
        let mut image = Image::new(holder(), &DEFINITIONS);
        image
            .set(name, entry)
            .unwrap_or_else(|fault| panic!("{name}: {}", atomos_error::said(&fault)));
        image
    }

    /// A text.
    fn text(text: &str) -> Value {
        Value::Text(text.to_owned())
    }

    /// What a row expects: the value in force, its source, and why the
    /// own value is kept unread, where it is.
    type Expected = (Value, Source, Option<Unread>);

    /// `value` from `source`, the own value kept unread for `unread`.
    fn resolved(value: Value, source: Source, unread: Option<Unread>) -> Expected {
        (value, source, unread)
    }

    /// The resolution `expected` says, `own` dormant where it names why.
    fn with_own((value, source, unread): Expected, own: Option<&Value>) -> Resolved {
        Resolved {
            value,
            source,
            dormant: own
                .cloned()
                .zip(unread)
                .map(|(value, why)| Dormant { value, why }),
        }
    }

    /// `value` from `source`, nothing kept unread.
    fn in_force(value: Value, source: Source) -> Resolved {
        with_own((value, source, None), None)
    }

    /// A row of the machine's decision table: lock, bound, selection and
    /// what resolves.
    type Row = (bool, &'static str, Option<&'static str>, Expected);

    /// The machine's decision table where the image offers its values.
    fn offered_table(locked: &Source) -> Vec<Row> {
        vec![
            (
                false,
                "one",
                None,
                resolved(text("de"), Source::OnlyOffered, None),
            ),
            (
                false,
                "one",
                Some("de"),
                resolved(text("de"), Source::OnlyOffered, None),
            ),
            (
                false,
                "one",
                Some("fr"),
                resolved(text("de"), Source::OnlyOffered, Some(Unread::OutsideOffer)),
            ),
            (
                false,
                "several",
                None,
                resolved(text("ch"), Source::Preset, None),
            ),
            (
                false,
                "several",
                Some("de"),
                resolved(text("de"), Source::Selection, None),
            ),
            (
                false,
                "several",
                Some("fr"),
                resolved(text("ch"), Source::Preset, Some(Unread::OutsideOffer)),
            ),
            (
                true,
                "several",
                None,
                resolved(text("ch"), locked.clone(), None),
            ),
            (
                true,
                "several",
                Some("de"),
                resolved(text("ch"), locked.clone(), Some(Unread::UnderLock)),
            ),
            (
                true,
                "several",
                Some("fr"),
                resolved(text("ch"), locked.clone(), Some(Unread::UnderLock)),
            ),
        ]
    }

    /// The machine's decision table where tzdata bounds its values.
    fn zone_table(locked: &Source) -> Vec<Row> {
        vec![
            (
                false,
                "all",
                None,
                resolved(text("UTC"), Source::Preset, None),
            ),
            (
                false,
                "all",
                Some("Europe/Zurich"),
                resolved(text("Europe/Zurich"), Source::Selection, None),
            ),
            (
                true,
                "all",
                Some("Europe/Zurich"),
                resolved(text("UTC"), locked.clone(), Some(Unread::UnderLock)),
            ),
            (
                true,
                "all",
                None,
                resolved(text("UTC"), locked.clone(), None),
            ),
            (
                true,
                "all",
                Some("../passwd"),
                resolved(text("UTC"), locked.clone(), Some(Unread::UnderLock)),
            ),
            (
                false,
                "all",
                Some("../passwd"),
                resolved(text("UTC"), Source::Preset, Some(Unread::OutsideOffer)),
            ),
            (
                false,
                "all",
                Some("-c"),
                resolved(text("UTC"), Source::Preset, Some(Unread::OutsideOffer)),
            ),
        ]
    }

    /// A machine's setting over every lock, bound and selection, against
    /// localsettings §4.3's list: locked, the lock; an offer of one entry,
    /// it; a selection within the bound, it; one outside, the preset and a
    /// warning; none, the preset.
    ///
    /// Verifies: REQ-PREFERENCES-8, REQ-PREFERENCES-9. Technique: decision table, lock {none, set} x bound {one entry, several, all} x selection {none, inside, outside}. Oracle: localsettings §4.3's list, as decision 0410 point 3 records it.
    #[test]
    fn a_machine_s_setting_resolves_by_lock_bound_and_selection() {
        let holder = holder();
        let keyboard = definition("keyboard");
        let zone = definition("time_zone");
        let locked = Source::Locked(holder.clone());
        let several = Some(vec![text("de"), text("ch")]);
        let one = Some(vec![text("de")]);
        for (lock, bound, selection, expected) in offered_table(&locked)
            .into_iter()
            .chain(zone_table(&locked))
        {
            let (definition, offer, value) = match bound {
                "one" => (keyboard, one.clone(), text("de")),
                "several" => (keyboard, several.clone(), text("ch")),
                _ => (zone, None, text("UTC")),
            };
            let layer = match (lock, offer.as_ref().map(Vec::len)) {
                (_, Some(1)) => None,
                (true, _) => Some(Layer::Locked(value)),
                (false, _) => Some(Layer::Preset(value)),
            };
            let image = image_of(definition.name, Entry { layer, offer });
            let selection = selection.map(text);
            assert_eq!(
                resolve(definition, &image, selection.as_ref()),
                Ok(with_own(expected, selection.as_ref())),
                "{lock} {bound} {selection:?}"
            );
        }
        let none = Image::none(&DEFINITIONS);
        assert_eq!(resolve(zone, &none, None), Err(Unresolved));
        assert_eq!(resolve(keyboard, &none, Some(&text("de"))), Err(Unresolved));
        assert_eq!(
            resolve(zone, &none, Some(&Value::Boolean(true))),
            Err(Unresolved)
        );
        assert_eq!(
            resolve(zone, &none, Some(&text("UTC"))),
            Ok(in_force(text("UTC"), Source::Selection))
        );
    }

    /// A setting fixed by atomos is its standard, a project's its value or
    /// its initial value, whatever the person's or the machine's own.
    ///
    /// Verifies: REQ-PREFERENCES-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_fixed_and_a_project_s_setting_are_the_standard_and_the_project_s_value() {
        let none = Image::none(&DEFINITIONS);
        let own = Value::Boolean(false);
        assert_eq!(
            resolve(definition("strict_ciphers"), &none, Some(&own)),
            Ok(in_force(Value::Boolean(true), Source::Standard))
        );
        let channel = definition("channel");
        assert_eq!(
            resolve(channel, &none, None),
            Ok(in_force(
                Value::Choice("stable".into()),
                Source::InitialValue
            ))
        );
        let testing = Entry {
            layer: Some(Layer::Project(Value::Choice("testing".into()))),
            offer: None,
        };
        assert_eq!(
            resolve(channel, &image_of("channel", testing), None),
            Ok(in_force(Value::Choice("testing".into()), Source::Project))
        );
    }

    /// A person's setting bounded by an offer the image does not give is
    /// offered nothing, as a machine's is: the person's value is kept
    /// unread and the initial value is in force.
    ///
    /// Verifies: REQ-PREFERENCES-7, REQ-PREFERENCES-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_person_s_setting_without_its_offer_is_offered_nothing() {
        let none = Image::none(&DEFINITIONS);
        let layout = definition("layout");
        assert_eq!(
            resolve(layout, &none, Some(&text("de"))),
            Ok(Resolved {
                value: text("us"),
                source: Source::InitialValue,
                dormant: Some(Dormant {
                    value: text("de"),
                    why: Unread::OutsideOffer
                }),
            })
        );
        assert_eq!(
            resolve(layout, &none, None),
            Ok(in_force(text("us"), Source::InitialValue))
        );
    }

    /// A machine's selection its own kind refuses -- a zone's name of the
    /// database's form longer than the setting's text -- is outside its
    /// bound: kept unread, the preset in force.
    ///
    /// Verifies: REQ-PREFERENCES-8, REQ-PREFERENCES-9. Technique: boundary, a name at the kind's length and one past it. Oracle: specification.
    #[test]
    fn a_selection_its_kind_refuses_is_outside_the_bound() {
        let zone = definition("time_zone");
        let image = image_of(
            "time_zone",
            Entry {
                layer: Some(Layer::Preset(text("UTC"))),
                offer: None,
            },
        );
        let long = text(&"a".repeat(200));
        assert_eq!(
            resolve(zone, &image, Some(&long)),
            Ok(with_own(
                resolved(text("UTC"), Source::Preset, Some(Unread::OutsideOffer)),
                Some(&long)
            ))
        );
        let at_length = text(&"a".repeat(64));
        assert_eq!(
            resolve(zone, &image, Some(&at_length)),
            Ok(in_force(at_length.clone(), Source::Selection))
        );
    }

    /// A person's value under a lock is returned dormant, with the lock's
    /// reason, and outside the offer with the offer's; none is dormant
    /// where she set none; and with the lock gone her value is in force
    /// again -- Anna's 12-hour clock under her organisation's 24 hours
    /// (decisions-r103 R103-1).
    ///
    /// Verifies: REQ-PREFERENCES-9. Technique: decision table, own value {none, set} x layer {locked, preset, none} x offer {holds it, leaves it out}. Oracle: decision 0410 point 3, "kept unread and said".
    #[test]
    fn a_person_s_value_under_a_lock_or_outside_the_offer_is_dormant() {
        let accent = definition("accent");
        let own = Value::Choice("teal".into());
        let locked = |value: &str| Entry {
            layer: Some(Layer::Locked(Value::Choice(value.into()))),
            offer: None,
        };
        let under_lock = image_of("accent", locked("green"));
        assert_eq!(
            resolve(accent, &under_lock, Some(&own)),
            Ok(Resolved {
                value: Value::Choice("green".into()),
                source: Source::Locked(holder()),
                dormant: Some(Dormant {
                    value: own.clone(),
                    why: Unread::UnderLock,
                }),
            })
        );
        assert_eq!(
            resolve(accent, &under_lock, None),
            Ok(in_force(
                Value::Choice("green".into()),
                Source::Locked(holder())
            ))
        );
        let preset = Entry {
            layer: Some(Layer::Preset(Value::Choice("green".into()))),
            offer: None,
        };
        assert_eq!(
            resolve(accent, &image_of("accent", preset), Some(&own)),
            Ok(in_force(own.clone(), Source::Person))
        );
        let layout = definition("layout");
        let narrow = Entry {
            layer: Some(Layer::Preset(text("ch"))),
            offer: Some(vec![text("ch")]),
        };
        assert_eq!(
            resolve(layout, &image_of("layout", narrow), Some(&text("de"))),
            Ok(Resolved {
                value: text("ch"),
                source: Source::Preset,
                dormant: Some(Dormant {
                    value: text("de"),
                    why: Unread::OutsideOffer,
                }),
            })
        );
        let none = Image::none(&DEFINITIONS);
        assert_eq!(
            resolve(accent, &none, Some(&own)),
            Ok(in_force(own, Source::Person))
        );
    }

    /// Each source is said by its one phrase, a lock with its holder.
    ///
    /// Verifies: REQ-PREFERENCES-19. Technique: partition, every source. Oracle: manual/terminology.yaml.
    #[test]
    fn each_source_is_said_by_its_one_phrase() {
        let said: Vec<String> = [
            Source::Standard,
            Source::InitialValue,
            Source::Preset,
            Source::OnlyOffered,
            Source::Selection,
            Source::Person,
            Source::Project,
            Source::Locked(holder()),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "the standard",
                "the initial value",
                "the preset",
                "the only value offered",
                "the selection",
                "the person's",
                "the project's",
                "Set by the administrator ada",
            ]
        );
    }

    /// The order a person's setting resolves in, drawn: a lock, the
    /// person's value within the offer, the preset, the initial value.
    fn person_oracle(
        lock: Option<&Value>,
        own: Option<&Value>,
        preset: Option<&Value>,
        offer: Option<&[Value]>,
    ) -> Expected {
        let holder = holder();
        if let Some(lock) = lock {
            return (
                lock.clone(),
                Source::Locked(holder),
                own.map(|_| Unread::UnderLock),
            );
        }
        match own {
            Some(own) if offer.is_none_or(|offer| offer.contains(own)) => {
                (own.clone(), Source::Person, None)
            }
            Some(_) => preset.map_or(
                (text("us"), Source::InitialValue, Some(Unread::OutsideOffer)),
                |preset| (preset.clone(), Source::Preset, Some(Unread::OutsideOffer)),
            ),
            None => preset.map_or((text("us"), Source::InitialValue, None), |preset| {
                (preset.clone(), Source::Preset, None)
            }),
        }
    }

    /// A layout drawn from a few.
    fn layout() -> impl Strategy<Value = Value> {
        select(&["de", "ch", "fr", "us"][..]).prop_map(text)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// A person's setting resolves as its order says over drawn locks,
        /// presets, offers and values of the person's.
        ///
        /// Verifies: REQ-PREFERENCES-7, REQ-PREFERENCES-9. Technique: property over random person, preset, lock and offer sets. Oracle: the order of decision 0410 point 3, written again in the test.
        #[test]
        fn a_person_s_setting_resolves_in_its_order(
            own in option::of(layout()),
            layer in option::of((layout(), any::<bool>())),
            offered in option::of(proptest::collection::vec(layout(), 1..4)),
        ) {
            let offer = offered.map(|offer| {
                let mut distinct: Vec<Value> = Vec::new();
                for value in offer {
                    if !distinct.contains(&value) {
                        distinct.push(value);
                    }
                }
                distinct
            });
            let layer = layer
                .filter(|(value, _)| offer.as_ref().is_none_or(|offer| offer.contains(value)));
            let (lock, preset) = match &layer {
                Some((value, true)) => (Some(value), None),
                Some((value, false)) => (None, Some(value)),
                None => (None, None),
            };
            let entry = Entry {
                layer: layer.clone().map(|(value, locked)| {
                    if locked { Layer::Locked(value) } else { Layer::Preset(value) }
                }),
                offer: offer.clone(),
            };
            let mut image = Image::new(holder(), &DEFINITIONS);
            let set = image.set("layout", entry);
            let (lock, preset) = if offer.is_none() {
                // A setting bounded by an offer is given one, or no entry:
                // the image then offers it nothing.
                assert_eq!(set, Err(Fault::Offer));
                (None, None)
            } else if layer.is_none() && offer.as_ref().is_some_and(|offer| !offer.contains(&text("us"))) {
                // An offer that leaves the initial value out needs a preset.
                assert_eq!(set, Err(Fault::OutsideOffer));
                return Ok(());
            } else {
                set.unwrap_or_else(|fault| panic!("{}", atomos_error::said(&fault)));
                (lock, preset)
            };
            let resolved = resolve(definition("layout"), &image, own.as_ref())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let expected =
                person_oracle(lock, own.as_ref(), preset, Some(offer.as_deref().unwrap_or(&[])));
            assert_eq!(resolved, with_own(expected, own.as_ref()));
        }

        /// No person's value is lost to a narrowed offer: kept unread
        /// while outside it, it is in force again once offered.
        ///
        /// Verifies: REQ-PREFERENCES-9. Technique: property, metamorphic over a narrowed and a widened offer. Oracle: relation.
        #[test]
        fn a_narrowed_offer_drops_no_person_s_value(own in layout(), narrowed in layout()) {
            let layout = definition("layout");
            let preset = Some(Layer::Preset(narrowed.clone()));
            let narrow = Entry { layer: preset.clone(), offer: Some(vec![narrowed.clone()]) };
            let outside = resolve(layout, &image_of("layout", narrow), Some(&own))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(
                outside.dormant,
                (own != narrowed).then(|| Dormant { value: own.clone(), why: Unread::OutsideOffer })
            );
            let mut offer = vec![narrowed, own.clone()];
            offer.dedup();
            let widened = Entry { layer: preset, offer: Some(offer) };
            let again = resolve(layout, &image_of("layout", widened), Some(&own))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(again, in_force(own, Source::Person));
        }
    }
}

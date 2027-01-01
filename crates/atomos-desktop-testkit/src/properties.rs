// SPDX-License-Identifier: Apache-2.0

//! The properties atomos declares, held to the rulebook's R6.6 on an app's
//! live objects: a property flagged `explicit_notify` is told by its own
//! setter alone -- GObject sends no `notify` for it -- so each is changed
//! on the objects the app holds and its notifications counted: one for
//! each change, none where nothing changed. GObject holds the
//! notifications of one set in its queue, each property once, so a change
//! told is told exactly once.
//!
//! The objects are the window, every widget under it, the items of every
//! list model one of them holds (a list view's, a drop-down's), and every
//! object of a type atomos declares that one of them holds in a property,
//! each once. A property is checked where its type is one atomos declares
//! (`Atomos<App><Type>`, the rulebook's §17) -- GTK's and libadwaita's are
//! theirs -- and it can be read and written after construction, on the
//! first object of its type the check finds: the setter is the type's. It
//! is changed to another value of its kind within its range, the window
//! draws a frame, as after a person's change, and it is set back and the
//! window draws again; at each step the set's own notifications are
//! counted, not those of what the frame brings -- a service answering the
//! change, which sets the value again, is the app's. What the app does on
//! a change, a layout or a service's answer, so happens before the change
//! is set back, as it does for a person's. What GLib or GTK warns of while
//! a property is changed and set back is said with the property, and a
//! frame the window does not draw ends the check. It runs last of an app's
//! conformance checks, so that the others meet the window as it opens.
//!
//! The kinds a value is made of are those `glib::Properties` declares for
//! Rust's scalars: booleans, integers of 8, 32 and 64 bits, Unicode scalar
//! values, floating-point numbers, strings, enumerations and flags. An
//! object, a boxed value or a pointer is not made up by the check, and
//! such a property, as an object the window does not reach, is left to its
//! type's own tests.

use std::cell::Cell;
use std::collections::{BTreeSet, VecDeque};
use std::rc::Rc;
use std::time::Duration;

use atomos_testkit::timeout::Timeout;
use gtk::glib;
use gtk::prelude::*;

use crate::warnings;
use crate::widgets::descendants;

/// How every `GType` name atomos declares begins (the rulebook's §17).
const ATOMOS: &str = "Atomos";

/// What breaks R6.6 among the live objects of `window`, one sentence each,
/// and what GLib or GTK warned of as one of its properties changed; empty
/// where nothing does.
#[must_use]
pub fn violations(window: &impl IsA<gtk::Window>) -> Vec<String> {
    violations_within(window, Timeout::Answer.duration())
}

/// [`violations`], the window given `bound` to draw each frame in: the
/// first frame it does not draw is said, and ends the check.
#[must_use]
pub fn violations_within(window: &impl IsA<gtk::Window>, bound: Duration) -> Vec<String> {
    let window = window.as_ref();
    // What was logged before is the other checks'.
    let _ = warnings::taken();
    let mut checked = BTreeSet::new();
    let mut found = Vec::new();
    for object in live(window.upcast_ref()) {
        for property in &object.list_properties() {
            if held_to_the_rule(property)
                && checked.insert((property.owner_type(), property.name().to_owned()))
            {
                match told(window, &object, property, bound) {
                    Told::Drawn(said) => found.extend(said),
                    Told::Undrawn(said) => {
                        found.push(said);
                        return found;
                    }
                }
            }
        }
    }
    found
}

/// The objects of `root` the check reads: `root`, every widget under it,
/// and what they hold ([`held`]), each once, in the order they are found.
fn live(root: &gtk::Widget) -> Vec<glib::Object> {
    let mut pending: VecDeque<glib::Object> = std::iter::once(root.clone())
        .chain(descendants(root))
        .map(Cast::upcast)
        .collect();
    // Each object by its address, which orders nothing from run to run:
    // asked whether it was seen, never walked.
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    while let Some(object) = pending.pop_front() {
        if seen.insert(object.clone()) {
            pending.extend(held(&object));
            found.push(object);
        }
    }
    found
}

/// What `object` holds that the check reads too: the items of every list
/// model it holds in a property, and every object of a type atomos
/// declares it holds in one.
fn held(object: &glib::Object) -> Vec<glib::Object> {
    let mut found = Vec::new();
    for property in &object.list_properties() {
        if !property.flags().contains(glib::ParamFlags::READABLE) {
            continue;
        }
        let kind = property.value_type();
        if kind.is_a(gtk::gio::ListModel::static_type()) {
            let model = object.property_value(property.name());
            if let Ok(Some(model)) = model.get::<Option<gtk::gio::ListModel>>() {
                found.extend((0..model.n_items()).filter_map(|index| model.item(index)));
            }
        } else if kind.is_a(glib::Object::static_type()) {
            let value = object.property_value(property.name());
            if let Ok(Some(value)) = value.get::<Option<glib::Object>>()
                && declared(value.type_())
            {
                found.push(value);
            }
        }
    }
    found
}

/// Whether atomos declares `kind` (§17).
fn declared(kind: glib::Type) -> bool {
    kind.name().starts_with(ATOMOS)
}

/// Whether `property` is one the check holds to R6.6: declared by a type
/// of atomos, flagged `explicit_notify`, read and written after
/// construction.
fn held_to_the_rule(property: &glib::ParamSpec) -> bool {
    let flags = property.flags();
    flags.contains(
        glib::ParamFlags::EXPLICIT_NOTIFY | glib::ParamFlags::READABLE | glib::ParamFlags::WRITABLE,
    ) && !flags.contains(glib::ParamFlags::CONSTRUCT_ONLY)
        && declared(property.owner_type())
}

/// What a property's change and its setting back came to.
enum Told {
    /// Each step drawn: what breaks R6.6, and what GLib or GTK warned of,
    /// a sentence each.
    Drawn(Vec<String>),
    /// A frame the window did not draw, said: the check ends there.
    Undrawn(String),
}

/// What breaks R6.6 as `property` of `object`, in `window`, is changed and
/// set back, where a value of its kind can be made: the change, then the
/// setting back, each told by its set where it changed the value and never
/// where it did not, and each followed by a frame drawn within `bound`;
/// then what GLib or GTK warned of meanwhile.
fn told(
    window: &gtk::Window,
    object: &glib::Object,
    property: &glib::ParamSpec,
    bound: Duration,
) -> Told {
    let name = property.name();
    let owner = property.owner_type().name();
    let before = object.property_value(name);
    let Some(other) = varied(property, &before) else {
        return Told::Drawn(Vec::new());
    };
    let count = Rc::new(Cell::new(0_u32));
    let handler = object.connect_notify_local(Some(name), {
        let count = Rc::clone(&count);
        move |_, _| count.set(count.get() + 1)
    });
    // The setter is judged by the set alone: what the frame after it
    // brings -- a service's answer that sets the value again -- is the
    // app's, and not counted.
    let step = |value: &glib::Value| {
        let was = scalar(&object.property_value(name));
        object.set_property_from_value(name, value);
        let judged = (
            was != scalar(&object.property_value(name)),
            count.replace(0),
        );
        let drawn = framed(window, bound);
        count.set(0);
        (judged, drawn)
    };
    let (change, drawn) = step(&other);
    let (back, drawn_back) = step(&before);
    object.disconnect(handler);
    if !(drawn && drawn_back) {
        return Told::Undrawn(format!(
            "the window drew no frame within {bound:?} after {owner}'s {name} changed"
        ));
    }
    let mut found: Vec<String> = [change, back]
        .into_iter()
        .find_map(|(changed, times)| said(owner, name, changed, times))
        .into_iter()
        .collect();
    for warning in warnings::taken() {
        let sentence = format!("{owner}'s {name}, changed and set back, made it warn: {warning}");
        if !found.contains(&sentence) {
            found.push(sentence);
        }
    }
    Told::Drawn(found)
}

/// Runs the main loop until `window` has drawn a frame, within `bound`;
/// whether it did. A window without a frame clock draws none, and is not
/// waited for.
fn framed(window: &gtk::Window, bound: Duration) -> bool {
    window.frame_clock().is_none_or(|_| {
        let context = glib::MainContext::default();
        let limit = crate::wait::Bound::on(&context, bound);
        crate::picture::painted(window, &context, &limit)
    })
}

/// The sentence for a step of `owner`'s `name` that `changed` its value or
/// not and was told `times`, where that breaks R6.6. A property is told at
/// most once for one set however often its setter tells it: GObject holds
/// a set's notifications in its queue, each property once.
fn said(owner: &str, name: &str, changed: bool, times: u32) -> Option<String> {
    match (changed, times) {
        (true, 0) => Some(format!(
            "{owner}'s {name} changes untold: a property flagged explicit_notify is told by its own setter, where it changes (R6.6)"
        )),
        (false, 1..) => Some(format!(
            "{owner}'s {name} is told where it did not change: its setter tells a change only (R6.6)"
        )),
        _ => None,
    }
}

/// The kinds of value the check makes: those `glib::Properties` declares
/// for Rust's scalars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `bool`.
    Boolean,
    /// `i8`.
    I8,
    /// `u8`.
    U8,
    /// `i32`.
    I32,
    /// `u32`, and `char`, a Unicode scalar value.
    U32,
    /// `i64`.
    I64,
    /// `u64`.
    U64,
    /// `f32`.
    F32,
    /// `f64`.
    F64,
    /// A string.
    Text,
    /// An enumeration.
    Enumeration,
    /// Flags.
    Flags,
}

/// The kind of a value of the type `value_type`, where the check makes
/// one.
fn kind(value_type: glib::Type) -> Option<Kind> {
    [
        (glib::Type::BOOL, Kind::Boolean),
        (glib::Type::I8, Kind::I8),
        (glib::Type::U8, Kind::U8),
        (glib::Type::I32, Kind::I32),
        (glib::Type::U32, Kind::U32),
        (glib::Type::I64, Kind::I64),
        (glib::Type::U64, Kind::U64),
        (glib::Type::F32, Kind::F32),
        (glib::Type::F64, Kind::F64),
        (glib::Type::STRING, Kind::Text),
        (glib::Type::ENUM, Kind::Enumeration),
        (glib::Type::FLAGS, Kind::Flags),
    ]
    .into_iter()
    .find(|(fundamental, _)| value_type.is_a(*fundamental))
    .map(|(_, kind)| kind)
}

/// A value of a kind the check makes, held for comparison.
#[derive(Debug, PartialEq, Eq)]
enum Scalar {
    /// A boolean.
    Boolean(bool),
    /// An integer of any width or sign, an enumeration's or flags' value.
    Integer(i128),
    /// A floating-point number, bit for bit.
    Real(u64),
    /// A string, or none.
    Text(Option<String>),
}

/// `value` as a [`Scalar`], where it is of a kind the check makes.
fn scalar(value: &glib::Value) -> Option<Scalar> {
    let integer = |number: i128| Some(Scalar::Integer(number));
    match kind(value.type_())? {
        Kind::Boolean => value.get::<bool>().ok().map(Scalar::Boolean),
        Kind::I8 => integer(value.get::<i8>().ok()?.into()),
        Kind::U8 => integer(value.get::<u8>().ok()?.into()),
        Kind::I32 => integer(value.get::<i32>().ok()?.into()),
        Kind::U32 => integer(value.get::<u32>().ok()?.into()),
        Kind::I64 => integer(value.get::<i64>().ok()?.into()),
        Kind::U64 => integer(value.get::<u64>().ok()?.into()),
        Kind::F32 => Some(Scalar::Real(f64::from(value.get::<f32>().ok()?).to_bits())),
        Kind::F64 => Some(Scalar::Real(value.get::<f64>().ok()?.to_bits())),
        Kind::Text => value.get::<Option<String>>().ok().map(Scalar::Text),
        Kind::Enumeration => integer(glib::EnumValue::from_value(value)?.1.value().into()),
        Kind::Flags => integer(flag_bits(value)?.into()),
    }
}

/// The bits of a flags value.
fn flag_bits(value: &glib::Value) -> Option<u32> {
    let (_, set) = glib::FlagsValue::from_value(value)?;
    Some(set.iter().fold(0, |bits, flag| bits | flag.value()))
}

/// Another value of `property`'s kind than `value`, within its range;
/// none of a kind the check does not make, or where its range holds one
/// value alone.
fn varied(property: &glib::ParamSpec, value: &glib::Value) -> Option<glib::Value> {
    let kind = kind(value.type_())?;
    match (kind, scalar(value)?) {
        (_, Scalar::Boolean(current)) => Some((!current).to_value()),
        (_, Scalar::Text(current)) => Some(format!("{}x", current.unwrap_or_default()).to_value()),
        (_, Scalar::Real(bits)) => real_varied(property, f64::from_bits(bits)),
        (Kind::Enumeration, _) => {
            let (class, current) = glib::EnumValue::from_value(value)?;
            let other = class
                .values()
                .iter()
                .find(|candidate| candidate.value() != current.value())?;
            Some(other.to_value(&class))
        }
        (Kind::Flags, _) => {
            let class = glib::FlagsClass::with_type(value.type_())?;
            let flag = class
                .values()
                .iter()
                .map(glib::FlagsValue::value)
                .find(|flag| *flag != 0)?;
            class.to_value(flag_bits(value)? ^ flag)
        }
        (_, Scalar::Integer(current))
            if property.downcast_ref::<glib::ParamSpecUnichar>().is_some() =>
        {
            let current = u32::try_from(current).ok()?;
            let next = [current.checked_add(1), current.checked_sub(1)]
                .into_iter()
                .flatten()
                .find_map(char::from_u32)?;
            Some(u32::from(next).to_value())
        }
        (kind, Scalar::Integer(current)) => {
            let (minimum, maximum) = range(property)?;
            integer_value(kind, stepped(current, minimum, maximum)?)
        }
    }
}

/// The range of an integer property.
fn range(property: &glib::ParamSpec) -> Option<(i128, i128)> {
    let bounds = |minimum: i128, maximum: i128| Some((minimum, maximum));
    if let Some(spec) = property.downcast_ref::<glib::ParamSpecChar>() {
        bounds(spec.minimum().into(), spec.maximum().into())
    } else if let Some(spec) = property.downcast_ref::<glib::ParamSpecUChar>() {
        bounds(spec.minimum().into(), spec.maximum().into())
    } else if let Some(spec) = property.downcast_ref::<glib::ParamSpecInt>() {
        bounds(spec.minimum().into(), spec.maximum().into())
    } else if let Some(spec) = property.downcast_ref::<glib::ParamSpecUInt>() {
        bounds(spec.minimum().into(), spec.maximum().into())
    } else if let Some(spec) = property.downcast_ref::<glib::ParamSpecInt64>() {
        bounds(spec.minimum().into(), spec.maximum().into())
    } else {
        let spec = property.downcast_ref::<glib::ParamSpecUInt64>()?;
        bounds(spec.minimum().into(), spec.maximum().into())
    }
}

/// `number` as a value of the integer kind `kind`.
fn integer_value(kind: Kind, number: i128) -> Option<glib::Value> {
    Some(match kind {
        Kind::I8 => i8::try_from(number).ok()?.to_value(),
        Kind::U8 => u8::try_from(number).ok()?.to_value(),
        Kind::I32 => i32::try_from(number).ok()?.to_value(),
        Kind::U32 => u32::try_from(number).ok()?.to_value(),
        Kind::I64 => i64::try_from(number).ok()?.to_value(),
        _ => u64::try_from(number).ok()?.to_value(),
    })
}

/// Another floating-point value than `current` for `property`, within its
/// range and in its precision.
fn real_varied(property: &glib::ParamSpec, current: f64) -> Option<glib::Value> {
    if let Some(spec) = property.downcast_ref::<glib::ParamSpecDouble>() {
        return Some(real(current, spec.minimum(), spec.maximum(), |number| number)?.to_value());
    }
    let spec = property.downcast_ref::<glib::ParamSpecFloat>()?;
    let next = real(
        current,
        spec.minimum().into(),
        spec.maximum().into(),
        |number| f64::from(single(number)),
    )?;
    Some(single(next).to_value())
}

/// `number`, within the range of an `f32`, rounded to the nearest one.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a number between two f32 bounds, rounded to the nearest f32"
)]
fn single(number: f64) -> f32 {
    number as f32
}

/// An integer one from `current` within `minimum` and `maximum`.
fn stepped(current: i128, minimum: i128, maximum: i128) -> Option<i128> {
    if current < maximum {
        Some(current + 1)
    } else if current > minimum {
        Some(current - 1)
    } else {
        None
    }
}

/// A number other than `current` within `minimum` and `maximum`, as the
/// property's precision `rounded` holds it: one more or one less where the
/// range allows, else its middle or a bound.
fn real(current: f64, minimum: f64, maximum: f64, rounded: impl Fn(f64) -> f64) -> Option<f64> {
    [
        current + 1.0,
        current - 1.0,
        f64::midpoint(minimum, maximum),
        minimum,
        maximum,
    ]
    .into_iter()
    .map(rounded)
    .find(|candidate| {
        (minimum..=maximum).contains(candidate) && candidate.to_bits() != current.to_bits()
    })
}

#[cfg(test)]
mod tests {
    use gtk::glib;

    use super::{real, real_varied, said, stepped};

    #[test]
    fn an_integer_steps_up_down_or_not_at_all() {
        assert_eq!(stepped(1, 0, 10), Some(2));
        assert_eq!(stepped(10, 0, 10), Some(9));
        assert_eq!(stepped(3, 3, 3), None);
    }

    #[test]
    fn a_number_moves_within_its_range() {
        let exact = |number: f64| number;
        assert_eq!(real(0.0, 0.0, 10.0, exact), Some(1.0));
        assert_eq!(real(10.0, 0.0, 10.0, exact), Some(9.0));
        assert_eq!(real(0.0, 0.0, 1.0, exact), Some(1.0));
        assert_eq!(real(0.5, 0.0, 1.0, exact), Some(0.0));
        assert_eq!(real(0.25, 0.0, 0.5, exact), Some(0.0));
        assert_eq!(real(2.0, 2.0, 2.0, exact), None);
    }

    #[test]
    fn a_floating_point_property_of_one_value_is_not_varied() {
        let spec = glib::ParamSpecFloat::builder("fixed")
            .minimum(2.0)
            .maximum(2.0)
            .default_value(2.0)
            .build();
        assert!(real_varied(&spec, 2.0).is_none());
        let spec = glib::ParamSpecDouble::builder("fixed")
            .minimum(2.0)
            .maximum(2.0)
            .default_value(2.0)
            .build();
        assert!(real_varied(&spec, 2.0).is_none());
    }

    #[test]
    fn a_number_moves_as_far_as_its_precision_shows() {
        // 1e9 and one more are one f32: the middle of the range is not.
        let single = |number: f64| f64::from(super::single(number));
        let (minimum, maximum) = (f64::from(f32::MIN), f64::from(f32::MAX));
        assert_eq!(real(1e9, minimum, maximum, single), Some(0.0));
    }

    #[test]
    fn each_step_is_told_where_it_changes_and_never_where_not() {
        assert_eq!(said("T", "p", true, 1), None);
        assert_eq!(said("T", "p", false, 0), None);
        assert_eq!(
            said("T", "p", true, 0).as_deref(),
            Some(
                "T's p changes untold: a property flagged explicit_notify is told by its own setter, where it changes (R6.6)"
            )
        );
        assert_eq!(
            said("T", "p", false, 1).as_deref(),
            Some("T's p is told where it did not change: its setter tells a change only (R6.6)")
        );
    }
}

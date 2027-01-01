// SPDX-License-Identifier: Apache-2.0

//! An answer's attributes read by their types: the readers of a printer's
//! description and of a job share them, so that an attribute of the wrong
//! type is refused one way.

use crate::Unusable;
use crate::message::{Attribute, Group, Message, Tag, Value};
use crate::status::Status;

/// The status `message` carries, where it says the request was done.
pub(crate) fn done(message: &Message) -> Result<Status, Unusable> {
    let status = Status(message.code);
    if status.is_done() {
        Ok(status)
    } else {
        Err(Unusable::Refused { status })
    }
}

/// The names of the attributes the printer could not honour, from the
/// answer's unsupported-attributes group, in the order it sent them.
pub(crate) fn ignored(message: &Message) -> Vec<String> {
    message
        .groups
        .iter()
        .filter(|group| group.tag == Tag::Unsupported)
        .flat_map(|group| {
            group
                .attributes
                .iter()
                .map(|attribute| attribute.name.clone())
        })
        .collect()
}

/// `name` in `group`, where it is there and has a value: an attribute
/// whose one value is out of band -- `unknown`, `no-value` -- says it has
/// none, which RFC 8010 section 3.5.2 lets a printer say of any attribute,
/// and is read as absent by every reader here alike.
fn present<'a>(group: &'a Group, name: &str) -> Option<&'a Attribute> {
    group
        .get(name)
        .filter(|attribute| !matches!(attribute.values[..], [Value::OutOfBand(_)]))
}

/// The values of `name` in `group`, as strings; none where it is not
/// there, or says it has no value.
pub(crate) fn strings(group: &Group, name: &'static str) -> Result<Vec<String>, Unusable> {
    let Some(attribute) = present(group, name) else {
        return Ok(Vec::new());
    };
    attribute
        .values
        .iter()
        .map(|value| {
            value
                .string()
                .map(str::to_owned)
                .ok_or(Unusable::Invalid { attribute: name })
        })
        .collect()
}

/// The values of `name` in `group` as strings, one at least.
pub(crate) fn required_strings(group: &Group, name: &'static str) -> Result<Vec<String>, Unusable> {
    let values = strings(group, name)?;
    if values.is_empty() {
        return Err(Unusable::Missing { attribute: name });
    }
    Ok(values)
}

/// The one value of `name` in `group` as a string, where it has one.
pub(crate) fn string(group: &Group, name: &'static str) -> Result<Option<String>, Unusable> {
    let mut values = strings(group, name)?;
    match values.len() {
        0 => Ok(None),
        1 => Ok(values.pop()),
        _ => Err(Unusable::Invalid { attribute: name }),
    }
}

/// The one value of `name` in `group` as a number -- an integer's or an
/// enum's -- where it has one.
pub(crate) fn number(group: &Group, name: &'static str) -> Result<Option<i32>, Unusable> {
    match numbers(group, name)?.as_deref() {
        None => Ok(None),
        Some([number]) => Ok(Some(*number)),
        Some(_) => Err(Unusable::Invalid { attribute: name }),
    }
}

/// The values of `name` in `group` as numbers, where it is there and has
/// a value.
pub(crate) fn numbers(group: &Group, name: &'static str) -> Result<Option<Vec<i32>>, Unusable> {
    let Some(attribute) = present(group, name) else {
        return Ok(None);
    };
    attribute
        .values
        .iter()
        .map(|value| value.number().ok_or(Unusable::Invalid { attribute: name }))
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// The one value of `name` in `group` as a boolean, where it has one.
pub(crate) fn boolean(group: &Group, name: &'static str) -> Result<Option<bool>, Unusable> {
    let Some(attribute) = present(group, name) else {
        return Ok(None);
    };
    match attribute.values[..] {
        [Value::Boolean(value)] => Ok(Some(value)),
        _ => Err(Unusable::Invalid { attribute: name }),
    }
}

/// The values of `name` in `group` as resolutions; none where it is not
/// there, or says it has no value.
pub(crate) fn resolutions(
    group: &Group,
    name: &'static str,
) -> Result<Vec<crate::message::Resolution>, Unusable> {
    let Some(attribute) = present(group, name) else {
        return Ok(Vec::new());
    };
    attribute
        .values
        .iter()
        .map(|value| match value {
            Value::Resolution(resolution) => Ok(*resolution),
            _ => Err(Unusable::Invalid { attribute: name }),
        })
        .collect()
}

/// The one value of `name` in `group` as a range, where it has one.
pub(crate) fn range(group: &Group, name: &'static str) -> Result<Option<(i32, i32)>, Unusable> {
    let Some(attribute) = present(group, name) else {
        return Ok(None);
    };
    match attribute.values[..] {
        [Value::Range(lower, upper)] => Ok(Some((lower, upper))),
        _ => Err(Unusable::Invalid { attribute: name }),
    }
}

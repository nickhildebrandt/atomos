// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `ocg` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the usage application dictionaries applied by the purpose, and the
// visibility expressions bounded in depth, are atomos's own.

//! Optional content (ISO 32000-2 section 8.11): which groups are on, by
//! the document's default configuration (`/OCProperties /D`: its
//! `/BaseState`, `/ON` and `/OFF`) and its usage application
//! dictionaries (`/AS`) for the event of the purpose -- `View` on the
//! screen, `Print` on paper (section 8.11.4.4) --, and whether a group or
//! a membership dictionary (`/OCMD`, its `/P` policy or `/VE` expression)
//! makes content visible.
//!
//! The purpose is the only switch (D-20261227-2102): no other setting
//! changes what optional content shows.

use std::collections::HashSet;

use atomos_pdf_syntax::cross_reference::CrossReference;
use atomos_pdf_syntax::object::{Array, Dictionary, Name, Object, ObjectIdentifier};

use crate::Purpose;

/// The most levels of a visibility expression read (section 8.11.2.2):
/// one deeper is visible, as a membership that cannot be read is.
pub(crate) const EXPRESSION_DEPTH: usize = 32;

/// The groups that are off for one purpose.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Configuration {
    off: HashSet<ObjectIdentifier>,
}

impl Configuration {
    /// The configuration of `cross_reference`'s document for `purpose`:
    /// the default configuration, then its usage application
    /// dictionaries for the purpose's event.
    pub(crate) fn read(cross_reference: &CrossReference, purpose: Purpose) -> Self {
        let mut off = HashSet::new();
        let Some(properties) = cross_reference
            .get::<Dictionary<'_>>(cross_reference.catalogue())
            .and_then(|catalogue| catalogue.get::<Dictionary<'_>>(b"OCProperties"))
        else {
            return Self { off };
        };
        let groups = references(properties.get::<Array<'_>>(b"OCGs"));
        let default = properties.get::<Dictionary<'_>>(b"D").unwrap_or_default();
        // `/BaseState` `/OFF` turns every group off first; `/Unchanged`
        // in the default configuration is `/ON` (section 8.11.4.3).
        if default
            .get::<Name<'_>>(b"BaseState")
            .is_some_and(|state| state.as_ref() == b"OFF")
        {
            off.extend(groups.iter().copied());
        }
        for group in references(default.get::<Array<'_>>(b"ON")) {
            off.remove(&group);
        }
        off.extend(references(default.get::<Array<'_>>(b"OFF")));
        let (event, category, usage, state) = match purpose {
            Purpose::Display => (&b"View"[..], &b"View"[..], &b"View"[..], &b"ViewState"[..]),
            Purpose::Print => (
                &b"Print"[..],
                &b"Print"[..],
                &b"Print"[..],
                &b"PrintState"[..],
            ),
        };
        let applications = default.get::<Array<'_>>(b"AS").unwrap_or_default();
        for application in applications.iter::<Dictionary<'_>>() {
            let event_matches = application
                .get::<Name<'_>>(b"Event")
                .is_some_and(|name| name.as_ref() == event);
            let category_matches =
                application
                    .get::<Array<'_>>(b"Category")
                    .is_some_and(|categories| {
                        categories
                            .iter::<Name<'_>>()
                            .any(|name| name.as_ref() == category)
                    });
            if !(event_matches && category_matches) {
                continue;
            }
            for group in references(application.get::<Array<'_>>(b"OCGs")) {
                let said = cross_reference
                    .get::<Dictionary<'_>>(group)
                    .and_then(|dictionary| dictionary.get::<Dictionary<'_>>(b"Usage"))
                    .and_then(|usages| usages.get::<Dictionary<'_>>(usage))
                    .and_then(|usage| usage.get::<Name<'_>>(state));
                match said.as_ref().map(AsRef::as_ref) {
                    Some(b"ON") => {
                        off.remove(&group);
                    }
                    Some(b"OFF") => {
                        off.insert(group);
                    }
                    _ => {}
                }
            }
        }
        Self { off }
    }

    /// Whether the optional content group or membership dictionary
    /// `object` of `cross_reference` makes its content visible.
    pub(crate) fn visible(
        &self,
        cross_reference: &CrossReference,
        object: ObjectIdentifier,
    ) -> bool {
        let Some(dictionary) = cross_reference.get::<Dictionary<'_>>(object) else {
            return true;
        };
        if dictionary
            .get::<Name<'_>>(b"Type")
            .is_some_and(|kind| kind.as_ref() == b"OCMD")
        {
            return self.membership(&dictionary);
        }
        !self.off.contains(&object)
    }

    /// Whether a membership dictionary makes its content visible: by its
    /// visibility expression where it has one, else by its policy over its
    /// groups (section 8.11.2.2, Table 97).
    fn membership(&self, dictionary: &Dictionary<'_>) -> bool {
        if let Some(expression) = dictionary.get::<Array<'_>>(b"VE") {
            return self.expression(&expression, 0).unwrap_or(true);
        }
        let groups = match dictionary.get::<Object<'_>>(b"OCGs") {
            Some(Object::Array(array)) => references(Some(array)),
            _ => dictionary.reference(b"OCGs").into_iter().collect(),
        };
        if groups.is_empty() {
            return true;
        }
        let on = |group: &ObjectIdentifier| !self.off.contains(group);
        match dictionary.get::<Name<'_>>(b"P").as_ref().map(AsRef::as_ref) {
            Some(b"AllOn") => groups.iter().all(on),
            Some(b"AnyOff") => !groups.iter().all(on),
            Some(b"AllOff") => !groups.iter().any(on),
            _ => groups.iter().any(on),
        }
    }

    /// A visibility expression's value, `depth` levels deep; none where it
    /// cannot be read or nests past [`EXPRESSION_DEPTH`].
    fn expression(&self, expression: &Array<'_>, depth: usize) -> Option<bool> {
        if depth >= EXPRESSION_DEPTH {
            return None;
        }
        let operator = expression.items().next_as::<Name<'_>>()?;
        let references = expression.items().skip(1).map(|item| item.reference());
        let objects = expression.iter::<Object<'_>>().skip(1);
        let mut values = Vec::new();
        for (reference, object) in references.zip(objects) {
            let value = match (reference, object) {
                (Some(group), _) => !self.off.contains(&group),
                (None, Object::Array(inner)) => self.expression(&inner, depth + 1)?,
                (None, _) => return None,
            };
            values.push(value);
        }
        match operator.as_ref() {
            b"And" => Some(values.iter().all(|value| *value)),
            b"Or" => Some(values.iter().any(|value| *value)),
            b"Not" => values.first().map(|value| !value),
            _ => None,
        }
    }
}

/// The indirect references of `array`.
fn references(array: Option<Array<'_>>) -> Vec<ObjectIdentifier> {
    array.map_or_else(Vec::new, |array| {
        array.items().filter_map(|item| item.reference()).collect()
    })
}

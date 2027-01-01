// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the run-time lookup's tests build alike: an entry of a catalogue,
//! a catalogue of a header and its entries, and a session's list of
//! locales read by their names -- shared by the domain's scenario
//! (`tests/translation.rs`) and the C library's oracle (`tests/libc.rs`).

use atomos_gettext::locale::{self, Locale};
use atomos_gettext::{Catalogue, Entry};

/// An entry translating `identifier`, in `context` and with `plural`
/// where given, into `forms`.
pub(crate) fn entry(
    context: Option<&str>,
    identifier: &str,
    plural: Option<&str>,
    forms: &[&str],
) -> Entry {
    Entry {
        context: context.map(str::to_owned),
        identifier: identifier.to_owned(),
        plural: plural.map(str::to_owned),
        translations: forms.iter().map(|form| (*form).to_owned()).collect(),
        ..Entry::default()
    }
}

/// A catalogue of the header `header` and `entries` after it.
pub(crate) fn catalogue(header: &str, entries: Vec<Entry>) -> Catalogue {
    let mut all = vec![entry(None, "", None, &[header])];
    all.extend(entries);
    Catalogue { entries: all }
}

/// The locales `names` names, each read, or a failure naming the one that
/// does not read.
pub(crate) fn locales(names: &[&str]) -> Vec<Locale> {
    names
        .iter()
        .map(|name| {
            locale::read(name)
                .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
        })
        .collect()
}

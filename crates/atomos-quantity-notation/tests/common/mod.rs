// SPDX-License-Identifier: Apache-2.0

//! What the crate's test targets share.

use std::path::Path;

/// The domain's catalogue of `language`, read from the crate's `po/`: a
/// translation of the domain's messages, `atomos_gettext::Catalogue`'s.
pub(crate) fn catalogue(language: &str) -> atomos_gettext::Catalogue {
    let po = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("po")
        .join(format!("{language}.po"));
    atomos_desktop_testkit::translations::read(&po)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

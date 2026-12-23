// SPDX-License-Identifier: Apache-2.0

//! How the kit's test targets that show their messages in German bind
//! them, for the harness to bind the installed catalogues again after such
//! a test failed ([`atomos_desktop_testkit::harness::Harness::language`]):
//! a module apart from `common`, so that a target that binds none compiles
//! none of it (CONTRIBUTING 5d rule 30).

use std::path::Path;

use atomos_desktop_kit::translation;

/// Binds the messages of `domain` to the catalogues under `directory`.
pub(crate) fn bound(domain: &str, directory: &Path) {
    translation::bind(domain, directory)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

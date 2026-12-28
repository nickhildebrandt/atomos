// SPDX-License-Identifier: GPL-3.0-or-later

//! The papers a crop is named by, the one catalogue's (§5d rule 55).

use atomos_quantity_notation::paper::Paper;

/// The paper of the catalogue named `name` (PWG 5101.1).
pub(crate) fn catalogued(name: &str) -> Paper {
    Paper::named(name).unwrap_or_else(|| panic!("{name} is in the catalogue"))
}

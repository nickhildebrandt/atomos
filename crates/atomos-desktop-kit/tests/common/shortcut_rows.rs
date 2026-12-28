// SPDX-License-Identifier: Apache-2.0

//! The common rows of the kit's shortcut table as the targets that check an
//! app's keys read them, a module apart from `common` so that a target that
//! checks no keys compiles none of it (CONTRIBUTING 5d rule 30).

use atomos_desktop_kit::program::Program;
use atomos_desktop_kit::shortcuts;
use atomos_desktop_vocabulary::key::Key;

/// The actions of `program`'s common rows with their keys: the rows of
/// `shortcuts::common` that name an action.
pub(crate) fn actions_with_keys(program: &Program) -> Vec<(&'static str, &'static [Key])> {
    shortcuts::common(program)
        .into_iter()
        .filter_map(|row| row.action.map(|action| (action, row.keys)))
        .collect()
}
